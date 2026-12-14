using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using KeePass.Plugins;
using KeePass.UI;
using KeePassLib;
using KeePassLib.Utility;

namespace HaveIBeenPwnedPlugin
{
    public sealed class HaveIBeenPwnedPluginExt : Plugin
    {
        private IPluginHost _pluginHost = null;
        private bool _checkPasswordOnEntryTouched = true;
        private bool _isIgnoreExpiredEntriesEnabled = true;
        private bool _isShowGoodNewsOnManualEntryCheckEnabled = false;
        private bool _isModifyPwEntryDatesEnabled = false;
        private bool _includeRecycleBinEntries;
        private const string Option_CheckPasswordOnEntryTouched = "HaveIBeenPwnedPlugin_Option_CheckPasswordOnEntryTouched";
        private const string Option_IgnoreExpiredEntries = "HaveIBeenPwnedPlugin_Option_IgnoreExpiredEntries";
        private const string Option_ShowGoodNewsOnManualEntryCheck = "HaveIBeenPwnedPlugin_Option_ShowGoodNewsOnManualEntryCheck";
        private const string Option_ModifyPwEntryDates = "HaveIBeenPwnedPlugin_Option_ModifyPwEntryDates";
        private const string Option_IncludeRecycleBinEntries = "HaveIBeenPwnedPlugin_Option_IncludeRecycleBinEntries";
        private const string BreachedTag = "pwned";
        private const string IgnorePwnedTag = "pwned-ignore";
        private const string BreachCountCustomDataName = "pwned-count";
        private const string Message_NoEntrySelected = "No entry selected!";
        private readonly HIBP _hibp;
        private readonly CancellationTokenSource _shutdown = new CancellationTokenSource();
        private CancellationTokenSource _session;
        private CancellationTokenSource _bulkScan;
        private PwDatabase _sessionDatabase;
        private PwGroup _sessionRoot;
        private readonly Dictionary<PwEntry, EntryCheckContext> _entriesBeingChecked = new Dictionary<PwEntry, EntryCheckContext>();
        private bool _isBulkCheckRunning;
        private bool _terminated;
        private bool _hasReportedHibpError;
        private bool _automaticChecksSuspended;
        private readonly Dictionary<PwEntry, EntryCheckContext> _pendingAutomaticChecks = new Dictionary<PwEntry, EntryCheckContext>();
        private bool _automaticDrainScheduled;
        private bool _isAutomaticDrainRunning;
        private int _automaticQueueGeneration;
        private bool _entryListRefreshPending;
        private bool _entryListDetailsPending;
        private PwDatabase _entryListRefreshDatabase;
        private Action _refreshEntryList;
        private readonly List<ToolStripMenuItem> _menus = new List<ToolStripMenuItem>();
        private Action<string[]> _showWarning;
        private Action<PwGroup> _displayEntryGroup;
        private SynchronizationContext _uiContext;
        private int _uiThreadId;

        public HaveIBeenPwnedPluginExt()
        {
            _hibp = new HIBP();
            _showWarning = messages => ShowResult(messages, true);
            _refreshEntryList = () => _pluginHost.MainWindow?.RefreshEntriesList();
            _displayEntryGroup = group => _pluginHost.MainWindow?.UpdateUI(false, null, false, null, true, group, false);
        }

        private void ShowResult(string[] messages, bool warning = false, bool summary = false)
        {
            if (_terminated || messages == null || messages.Length == 0) return;
            var owner = GlobalWindowManager.TopWindow ?? _pluginHost?.MainWindow;
            if (owner == null || owner.IsDisposed || owner.Disposing) return;
            using (var dialog = new PasswordCheckDialog(messages, warning, summary))
                dialog.ShowDialog(owner);
        }

        // Updates are manual through the fork's releases; no automatic update manifest is used.
        public override string UpdateUrl => null;

        /// <summary>
        /// Initialization of the plugin
        /// </summary>
        /// <param name="pluginHost">Plugin host interface. Access the KeePass main window, the currently opened database, etc.</param>
        /// <returns><c>true</c> if plugin should be loaded within KeePass, otherwise <c>false</c></returns>
        public override bool Initialize(IPluginHost pluginHost)
        {
            if (pluginHost == null)
            {
                return false;
            }

            _pluginHost = pluginHost;
            _uiThreadId = Thread.CurrentThread.ManagedThreadId;
            _uiContext = SynchronizationContext.Current;
            if (_uiContext == null && pluginHost.MainWindow != null)
                _uiContext = new WindowsFormsSynchronizationContext();

            InitializeCustomConfigSettings();
            InitializeEvents();

            return true;
        }

        private void InitializeEvents()
        {
            PwEntry.EntryTouched += PwEntry_TouchedAsync;
            if (_pluginHost.MainWindow != null)
            {
                _pluginHost.MainWindow.UIStateUpdated += DatabaseStateChanged;
                _pluginHost.MainWindow.FileClosed += DatabaseStateChanged;
            }
        }

        private CancellationToken GetSessionToken(PwDatabase database)
        {
            DatabaseStateChanged(null, EventArgs.Empty);
            if (_session == null)
            {
                _sessionDatabase = database;
                _sessionRoot = database.RootGroup;
                _session = CancellationTokenSource.CreateLinkedTokenSource(_shutdown.Token);
            }
            return _session.Token;
        }

        private void DatabaseStateChanged(object sender, EventArgs e)
        {
            if (_session == null) return;
            if (!_terminated && ReferenceEquals(_sessionDatabase, _pluginHost.Database) &&
                _sessionDatabase.IsOpen && ReferenceEquals(_sessionRoot, _sessionDatabase.RootGroup)) return;

            var obsolete = _session;
            _session = null;
            _sessionDatabase = null;
            _sessionRoot = null;
            DiscardQueuedAutomaticChecks();
            obsolete.Cancel();
            obsolete.Dispose();
        }

        private void InitializeCustomConfigSettings()
        {
            _checkPasswordOnEntryTouched = _pluginHost.CustomConfig.GetBool(Option_CheckPasswordOnEntryTouched, true);
            _isIgnoreExpiredEntriesEnabled = _pluginHost.CustomConfig.GetBool(Option_IgnoreExpiredEntries, true);
            _isShowGoodNewsOnManualEntryCheckEnabled = _pluginHost.CustomConfig.GetBool(Option_ShowGoodNewsOnManualEntryCheck, false);
            _isModifyPwEntryDatesEnabled = _pluginHost.CustomConfig.GetBool(Option_ModifyPwEntryDates, false);
            _includeRecycleBinEntries = _pluginHost.CustomConfig.GetBool(Option_IncludeRecycleBinEntries, false);
        }

        private void PwEntry_TouchedAsync(object o, ObjectTouchedEventArgs e)
        {
            if (_terminated) return;
            // Other plugins can touch entries from worker threads. Keep database access,
            // request bookkeeping and WinForms continuations on KeePass's UI thread.
            if (Thread.CurrentThread.ManagedThreadId != _uiThreadId)
            {
                try { _uiContext?.Post(_ => PwEntry_TouchedAsync(o, e), null); }
                catch (InvalidAsynchronousStateException) { } // UI thread has exited.
                catch (InvalidOperationException) { } // Dispatch control has closed.
                return;
            }

            if (_terminated || !_checkPasswordOnEntryTouched || _automaticChecksSuspended)
            {
                return;
            }

            if (e.Modified && e.Object is PwEntry pwEntry)
            {
                // EntryTouched also fires for editor/history clones. Only check live entries.
                var context = new EntryCheckContext(_pluginHost.Database, pwEntry);
                if (!context.IsCurrent(_pluginHost.Database) ||
                    CheckEntryIgnoreConditions(pwEntry) != PwEntryIgnoreState.None)
                {
                    return;
                }

                // One latest pending context per live entry; one automatic request at
                // a time. Posting the drain coalesces a burst of companion-plugin touches.
                if (_entriesBeingChecked.TryGetValue(pwEntry, out EntryCheckContext inFlight) && inFlight.IsCurrent(_pluginHost.Database)) return;
                // Bind even an as-yet undispatched queue to this open database session.
                GetSessionToken(_pluginHost.Database);
                _pendingAutomaticChecks[pwEntry] = context;
                ScheduleAutomaticDrain();
            }
        }

        /// <summary>
        /// Checks whether the entry should be ignored or not
        /// Any other <c>PwEntryIgnoreState</c> than <c>PwEntryIgnoreState.None</c> will be ignored
        /// </summary>
        /// <param name="pwEntry">The password entry</param>
        /// <returns>The <c>PwEntryIgnoreState</c> with the ignore reason</returns>
        private PwEntryIgnoreState CheckEntryIgnoreConditions(PwEntry pwEntry)
        {
            if (IsExcludedRecycleBinEntry(_pluginHost.Database, pwEntry)) return PwEntryIgnoreState.IsIgnored;
            if (_isIgnoreExpiredEntriesEnabled && pwEntry.IsExpired())
            {
                return PwEntryIgnoreState.IsExpired;
            }

            if (pwEntry.HasTag(IgnorePwnedTag) || pwEntry.HasInheritedTag(IgnorePwnedTag))
            {
                return PwEntryIgnoreState.IsIgnored;
            }

            if (pwEntry.Strings.GetSafe(PwDefs.PasswordField).IsEmpty)
            {
                return PwEntryIgnoreState.IsEmptyPassword;
            }

            return PwEntryIgnoreState.None;
        }

        private bool IsExcludedRecycleBinEntry(PwDatabase database, PwEntry entry)
        {
            if (_includeRecycleBinEntries || database == null || database.RecycleBinUuid.IsZero) return false;
            for (var group = entry.ParentGroup; group != null; group = group.ParentGroup)
                if (group.Uuid.Equals(database.RecycleBinUuid)) return true;
            return false;
        }

        private bool HasExcludedReferenceDependency(PwDatabase database, EntryCheckContext context)
        {
            return context.Dependencies.Any(entry => IsExcludedRecycleBinEntry(database, entry));
        }

        private PwEntryIgnoreState CheckContextIgnoreConditions(EntryCheckContext context)
        {
            foreach (var entry in context.Dependencies)
            {
                var state = CheckEntryIgnoreConditions(entry);
                if (state != PwEntryIgnoreState.None) return state;
            }
            return PwEntryIgnoreState.None;
        }

        private static string[] EntryResultMessages(PwEntry entry, string result)
        {
            return new[] { result,
                "Entry: " + entry.Strings.ReadSafe(PwDefs.TitleField),
                "Group: " + (entry.ParentGroup == null ? "" : entry.ParentGroup.Name),
                "Source: https://haveibeenpwned.com" };
        }

        private async Task CheckHaveIBeenPwnedForEntry(PwEntry pwEntry, Action executesWhenEntryIsGood = null, bool automatic = false)
        {
            if (pwEntry == null)
            {
                throw new ArgumentNullException(nameof(pwEntry));
            }

            // Empty and unsupported passwords use the same skip notification for manual checks.
            var context = new EntryCheckContext(_pluginHost.Database, pwEntry);
            if (_terminated || _isBulkCheckRunning || !context.IsCurrent(_pluginHost.Database)) return;
            if (HasExcludedReferenceDependency(_pluginHost.Database, context))
            {
                if (!automatic) _showWarning(new[] { "Password check skipped.",
                    "The entry or a referenced password is in the excluded Recycle Bin. Existing breach information has been preserved." });
                return;
            }
            if (!context.HasCheckablePassword)
            {
                if (!automatic) _showWarning(new[] { "Password check skipped.",
                    "The password is empty or uses an unsupported, dynamic or unresolved reference. Existing breach information has been preserved." });
                return;
            }
            if (automatic && CheckContextIgnoreConditions(context) != PwEntryIgnoreState.None) return;
            if (_entriesBeingChecked.TryGetValue(pwEntry, out EntryCheckContext pending) && pending.IsCurrent(_pluginHost.Database)) return;
            _entriesBeingChecked[pwEntry] = context;
            var sessionToken = GetSessionToken(_pluginHost.Database);
            RefreshMenus();
            try
            {
                using (SHA1 sha1 = SHA1.Create())
                {
                    var (isBreached, breachCount) = await _hibp.CheckRangeAsync(ComputeSha1HexPartsFromContext(context, sha1), sessionToken);
                    if (sessionToken.IsCancellationRequested || _terminated || !context.IsCurrent(_pluginHost.Database) ||
                        HasExcludedReferenceDependency(_pluginHost.Database, context) ||
                        (automatic && (!_checkPasswordOnEntryTouched || CheckContextIgnoreConditions(context) != PwEntryIgnoreState.None))) return;

                    bool entryModified = false;
                    if (isBreached)
                    {
                        entryModified = UpdateEntryWithBreachInformation(pwEntry, breachCount);
                        UpdateUI_EntryList(entryModified);

                        if (sessionToken.IsCancellationRequested || _terminated || !context.IsCurrent(_pluginHost.Database)) return;
                        _showWarning(EntryResultMessages(pwEntry, $"This password appears in breach data {breachCount} times."));
                    }
                    else
                    {
                        entryModified = UpdateEntryRemoveBreachInformation(pwEntry);
                        UpdateUI_EntryList(entryModified);
                        if (sessionToken.IsCancellationRequested || _terminated || !context.IsCurrent(_pluginHost.Database)) return;
                        executesWhenEntryIsGood?.Invoke();
                    }
                }
            }
            catch (HttpRequestException)
            {
                if (!sessionToken.IsCancellationRequested && !_terminated && context.IsCurrent(_pluginHost.Database)) SetHibpErrorState(automatic);
            }
            catch (OperationCanceledException)
            {
                // HttpClient timeouts also arrive as cancellation on .NET Framework.
                if (!sessionToken.IsCancellationRequested && !_terminated && context.IsCurrent(_pluginHost.Database)) SetHibpErrorState(automatic);
            }
            finally
            {
                if (_entriesBeingChecked.TryGetValue(pwEntry, out EntryCheckContext current) && ReferenceEquals(current, context))
                    _entriesBeingChecked.Remove(pwEntry);
                RefreshMenus();
            }
        }

        private void SetHibpErrorState(bool automatic = true)
        {
            _automaticChecksSuspended = _checkPasswordOnEntryTouched;
            FlushPendingEntryListRefresh();
            DiscardQueuedAutomaticChecks();
            RefreshMenus();
            if (_terminated || (automatic && _hasReportedHibpError)) return;
            _hasReportedHibpError = _automaticChecksSuspended;
            _showWarning(new[] { "The HIBP password check failed (connection, timeout or invalid response).",
                "No clean result was obtained. Existing breach information has been preserved.",
                _automaticChecksSuspended ? "Use Resume automatic checks in the Have I Been Pwned menu to try again." :
                    "Try the manual check again later." });
        }

        private void ResumeAutomaticChecks(object sender, EventArgs e)
        {
            if (_terminated || !_automaticChecksSuspended || !_checkPasswordOnEntryTouched) return;
            _automaticChecksSuspended = false;
            _hasReportedHibpError = false;
            RefreshMenus();
        }

        private void CancelBulkScan(object sender, EventArgs e)
        {
            _bulkScan?.Cancel();
            RefreshMenus();
        }

        private async Task DrainPendingAutomaticChecksAsync()
        {
            if (_isAutomaticDrainRunning || _isBulkCheckRunning) return;
            int generation = _automaticQueueGeneration;
            _isAutomaticDrainRunning = true;
            RefreshMenus();
            try
            {
                int completed = 0;
                while (_pendingAutomaticChecks.Count > 0 && generation == _automaticQueueGeneration &&
                    !_terminated && !_automaticChecksSuspended && _checkPasswordOnEntryTouched && !_isBulkCheckRunning)
                {
                    var item = _pendingAutomaticChecks.First();
                    _pendingAutomaticChecks.Remove(item.Key);
                    if (item.Value.IsCurrent(_pluginHost.Database) && CheckEntryIgnoreConditions(item.Key) == PwEntryIgnoreState.None)
                        await CheckHaveIBeenPwnedForEntry(item.Key, automatic: true);
                    // Keep the UI responsive even when responses complete synchronously.
                    if (++completed % 16 == 0)
                    {
                        FlushPendingEntryListRefresh();
                        await Task.Yield();
                    }
                }
            }
            finally
            {
                _isAutomaticDrainRunning = false;
                FlushPendingEntryListRefresh();
                RefreshMenus();
                ScheduleAutomaticDrain();
            }
        }

        private void ScheduleAutomaticDrain()
        {
            if (_terminated || _automaticChecksSuspended || !_checkPasswordOnEntryTouched || _isBulkCheckRunning ||
                _isAutomaticDrainRunning || _automaticDrainScheduled || _pendingAutomaticChecks.Count == 0) return;
            int generation = _automaticQueueGeneration;
            _automaticDrainScheduled = true;
            RefreshMenus();
            if (_uiContext == null)
            {
                RunScheduledAutomaticDrain(generation);
                return;
            }
            try
            {
                _uiContext.Post(_ => RunScheduledAutomaticDrain(generation), null);
            }
            catch (InvalidAsynchronousStateException) { DiscardQueuedAutomaticChecks(); }
            catch (InvalidOperationException) { DiscardQueuedAutomaticChecks(); }
        }

        private async void RunScheduledAutomaticDrain(int generation)
        {
            if (generation != _automaticQueueGeneration) return;
            _automaticDrainScheduled = false;
            await DrainPendingAutomaticChecksAsync();
        }

        private void DiscardQueuedAutomaticChecks()
        {
            ++_automaticQueueGeneration;
            _pendingAutomaticChecks.Clear();
            _automaticDrainScheduled = false;
            _entryListRefreshPending = false;
            _entryListDetailsPending = false;
            _entryListRefreshDatabase = null;
        }

        private bool IsBusy => _isBulkCheckRunning || _isAutomaticDrainRunning || _automaticDrainScheduled || _entriesBeingChecked.Count > 0;

        private void RefreshMenus()
        {
            _menus.RemoveAll(menu => menu.IsDisposed);
            bool busy = IsBusy;
            foreach (var menu in _menus)
            {
                foreach (ToolStripItem item in menu.DropDownItems)
                {
                    var option = item as ToolStripMenuItem;
                    if (option == null) continue;
                    if (option.Name == Option_CheckPasswordOnEntryTouched)
                    {
                        option.Checked = _checkPasswordOnEntryTouched;
                        option.Text = _automaticChecksSuspended ? "Check modified entries automatically (paused)" : "Check modified entries automatically";
                    }
                    else if (option.Name == "ResumeAutomatic") option.Enabled = !_terminated && _automaticChecksSuspended && _checkPasswordOnEntryTouched;
                    else if (option.Name == "CancelScan") option.Enabled = !_terminated && _bulkScan != null && !_bulkScan.IsCancellationRequested;
                    else if (option.Name == Option_IgnoreExpiredEntries) option.Checked = _isIgnoreExpiredEntriesEnabled;
                    else if (option.Name == Option_ShowGoodNewsOnManualEntryCheck) option.Checked = _isShowGoodNewsOnManualEntryCheckEnabled;
                    else if (option.Name == Option_ModifyPwEntryDates) option.Checked = _isModifyPwEntryDatesEnabled;
                    else if (option.Name == Option_IncludeRecycleBinEntries) option.Checked = _includeRecycleBinEntries;
                    else if (option.Name == "CheckCurrent" || option.Name == "CheckAll" || option.Name == "ShowAffectedAccounts")
                        option.Enabled = !_terminated && !busy && _pluginHost != null && IsDatabaseOpen();
                }
            }
        }

        /// <summary>
        /// Removes breach tag from entry
        /// </summary>
        /// <param name="pwEntry"></param>
        /// <returns><c>true</c>, if any breach tag has been removed, otherwise false</returns>
        private bool UpdateEntryRemoveBreachInformation(PwEntry pwEntry)
        {
            bool modified = pwEntry.RemoveTag(BreachedTag);
            if (pwEntry.CustomData.Exists(BreachCountCustomDataName))
            {
                pwEntry.CustomData.Remove(BreachCountCustomDataName);
                modified = true;
            }
            if (modified) UpdatePwEntryDates(pwEntry);
            return modified;
        }

        private void UpdatePwEntryDates(PwEntry pwEntry)
        {
            if (_isModifyPwEntryDatesEnabled)
            {
                pwEntry.LastModificationTime = DateTime.UtcNow;
                pwEntry.LastAccessTime = DateTime.UtcNow;
            }
        }

        /// <summary>
        /// Adds breach tag to entry
        /// </summary>
        /// <param name="pwEntry"></param>
        /// <param name="breachCount"></param>
        /// <returns><c>true</c>, if breach metadata has changed, otherwise <c>false</c></returns>
        private bool UpdateEntryWithBreachInformation(PwEntry pwEntry, long breachCount)
        {
            bool modified = pwEntry.AddTag(BreachedTag);
            string count = breachCount.ToString(CultureInfo.InvariantCulture);
            if (pwEntry.CustomData.Get(BreachCountCustomDataName) != count)
            {
                pwEntry.CustomData.Set(BreachCountCustomDataName, count);
                modified = true;
            }
            if (modified) UpdatePwEntryDates(pwEntry);
            return modified;
        }

        public override void Terminate()
        {
            if (_terminated) return;
            _terminated = true;
            DatabaseStateChanged(null, EventArgs.Empty);
            DiscardQueuedAutomaticChecks();
            RefreshMenus();
            UnsubscribeEvents();
            _shutdown.Cancel();
            if (_pluginHost != null) SaveCurrentCustomConfigSettings();
            _hibp.Dispose();
            _shutdown.Dispose();
        }

        private void UnsubscribeEvents()
        {
            PwEntry.EntryTouched -= PwEntry_TouchedAsync;
            if (_pluginHost?.MainWindow != null)
            {
                _pluginHost.MainWindow.UIStateUpdated -= DatabaseStateChanged;
                _pluginHost.MainWindow.FileClosed -= DatabaseStateChanged;
            }
        }

        private void SaveCurrentCustomConfigSettings()
        {
            _pluginHost.CustomConfig.SetBool(Option_CheckPasswordOnEntryTouched, _checkPasswordOnEntryTouched);
            _pluginHost.CustomConfig.SetBool(Option_IgnoreExpiredEntries, _isIgnoreExpiredEntriesEnabled);
            _pluginHost.CustomConfig.SetBool(Option_ShowGoodNewsOnManualEntryCheck, _isShowGoodNewsOnManualEntryCheckEnabled);
            _pluginHost.CustomConfig.SetBool(Option_ModifyPwEntryDates, _isModifyPwEntryDatesEnabled);
            _pluginHost.CustomConfig.SetBool(Option_IncludeRecycleBinEntries, _includeRecycleBinEntries);
        }

        public override ToolStripMenuItem GetMenuItem(PluginMenuType t)
        {
            // Don't add menu items to tray
            if (t == PluginMenuType.Tray)
            {
                return null;
            }

            ToolStripMenuItem pluginRootMenuItem = new ToolStripMenuItem("Have I Been Pwned");

            ToolStripMenuItem checkCurrentPasswordMenuItem = new ToolStripMenuItem
            {
                Name = "CheckCurrent",
                Text = "Check current password"
            };
            checkCurrentPasswordMenuItem.Click += CheckCurrentPasswordMenuItem_ClickAsync;
            pluginRootMenuItem.DropDownItems.Add(checkCurrentPasswordMenuItem);

            ToolStripMenuItem checkAllPasswordsMenuItem = new ToolStripMenuItem
            {
                Name = "CheckAll",
                Text = "Check all passwords"
            };
            checkAllPasswordsMenuItem.Click += CheckAllPasswordsMenuItem_ClickAsync;
            pluginRootMenuItem.DropDownItems.Add(checkAllPasswordsMenuItem);
            pluginRootMenuItem.DropDownItems.Add(new ToolStripMenuItem("Cancel scan", null, CancelBulkScan) { Name = "CancelScan" });

            ToolStripMenuItem showAffectedAccountsMenuItem = new ToolStripMenuItem
            {
                Name = "ShowAffectedAccounts",
                Text = "Show accounts with breached passwords",
                ToolTipText = "Show entries tagged pwned from previous checks. Skipped or changed entries may retain older results."
            };
            showAffectedAccountsMenuItem.Click += (sender, args) =>
            {
                if (_terminated || IsBusy || !IsDatabaseOpen()) return;
                var database = _pluginHost.Database;
                ShowAffectedAccounts(database, database.RootGroup);
            };
            pluginRootMenuItem.DropDownItems.Add(showAffectedAccountsMenuItem);

            pluginRootMenuItem.DropDownItems.Add(new ToolStripSeparator());

            if (t == PluginMenuType.Entry)
            {
                ToolStripMenuItem toggleCurrentPasswordIgnoreStateMenuItem = new ToolStripMenuItem
                {
                    Text = "Toggle ignore state"
                };
                toggleCurrentPasswordIgnoreStateMenuItem.Click += ToggleCurrentPasswordIgnoreStateMenuItem_Click;
                pluginRootMenuItem.DropDownItems.Add(toggleCurrentPasswordIgnoreStateMenuItem);

                pluginRootMenuItem.DropDownItems.Add(new ToolStripSeparator());
            }

            ToolStripMenuItem checkBoxMenuItem_Option_CheckPasswordOnEntryTouched = new ToolStripMenuItem
            {
                Name = Option_CheckPasswordOnEntryTouched,
                Text = "Check modified entries automatically",
                Checked = _checkPasswordOnEntryTouched
            };
            checkBoxMenuItem_Option_CheckPasswordOnEntryTouched.Click += CheckBoxMenuItem_Option_CheckPasswordOnEntryTouched_Click;
            pluginRootMenuItem.DropDownItems.Add(checkBoxMenuItem_Option_CheckPasswordOnEntryTouched);
            pluginRootMenuItem.DropDownItems.Add(new ToolStripMenuItem("Resume automatic checks", null, ResumeAutomaticChecks) { Name = "ResumeAutomatic" });

            ToolStripMenuItem checkBoxMenuItem_Option_SkipExpiredEntries = new ToolStripMenuItem
            {
                Name = Option_IgnoreExpiredEntries,
                Text = "Skip expired entries",
                Checked = _isIgnoreExpiredEntriesEnabled
            };
            checkBoxMenuItem_Option_SkipExpiredEntries.Click += CheckBoxMenuItem_Option_SkipExpiredEntries_Click;
            pluginRootMenuItem.DropDownItems.Add(checkBoxMenuItem_Option_SkipExpiredEntries);

            var includeRecycleBin = new ToolStripMenuItem
            {
                Name = Option_IncludeRecycleBinEntries,
                Text = "Include Recycle Bin entries",
                ToolTipText = "Include deleted entries in password checks and the affected-account list.",
                Checked = _includeRecycleBinEntries
            };
            includeRecycleBin.Click += (sender, args) =>
            {
                _includeRecycleBinEntries = !_includeRecycleBinEntries;
                RefreshMenus();
            };
            pluginRootMenuItem.DropDownItems.Add(includeRecycleBin);

            ToolStripMenuItem checkBoxMenuItem_Option_ShowGoodNewsOnManualEntryCheck = new ToolStripMenuItem
            {
                Name = Option_ShowGoodNewsOnManualEntryCheck,
                Text = "Show confirmation when no breach is found",
                Checked = _isShowGoodNewsOnManualEntryCheckEnabled
            };
            checkBoxMenuItem_Option_ShowGoodNewsOnManualEntryCheck.Click += CheckBoxMenuItem_Option_ShowGoodNewsOnManualEntryCheck_Click;
            pluginRootMenuItem.DropDownItems.Add(checkBoxMenuItem_Option_ShowGoodNewsOnManualEntryCheck);

            ToolStripMenuItem checkBoxMenuItem_Option_ModifyPwEntryDates = new ToolStripMenuItem
            {
                Name = Option_ModifyPwEntryDates,
                Text = "Update entry timestamps when breach information changes",
                ToolTipText = "Recommended for synchronised databases: without a newer entry timestamp, KeePass may not propagate changed breach tags and counts. This also changes the entry's modification and access dates.",
                Checked = _isModifyPwEntryDatesEnabled
            };
            checkBoxMenuItem_Option_ModifyPwEntryDates.Click += CheckBoxMenuItem_Option_ModifyPwEntryDates_Click;
            pluginRootMenuItem.DropDownItems.Add(checkBoxMenuItem_Option_ModifyPwEntryDates);

            _menus.Add(pluginRootMenuItem);
            pluginRootMenuItem.DropDownOpening += (sender, args) => RefreshMenus();
            RefreshMenus();
            return pluginRootMenuItem;
        }

        private void CheckBoxMenuItem_Option_ModifyPwEntryDates_Click(object sender, EventArgs e)
        {
            _isModifyPwEntryDatesEnabled = !_isModifyPwEntryDatesEnabled;
            UIUtil.SetChecked(sender as ToolStripMenuItem, _isModifyPwEntryDatesEnabled);
            RefreshMenus();
        }

        private void CheckBoxMenuItem_Option_ShowGoodNewsOnManualEntryCheck_Click(object sender, EventArgs e)
        {
            _isShowGoodNewsOnManualEntryCheckEnabled = !_isShowGoodNewsOnManualEntryCheckEnabled;
            UIUtil.SetChecked(sender as ToolStripMenuItem, _isShowGoodNewsOnManualEntryCheckEnabled);
            RefreshMenus();
        }

        private void CheckBoxMenuItem_Option_SkipExpiredEntries_Click(object sender, EventArgs e)
        {
            _isIgnoreExpiredEntriesEnabled = !_isIgnoreExpiredEntriesEnabled;
            UIUtil.SetChecked(sender as ToolStripMenuItem, _isIgnoreExpiredEntriesEnabled);
            RefreshMenus();
        }

        private async void CheckCurrentPasswordMenuItem_ClickAsync(object sender, EventArgs e)
        {
            if (TryGetCurrentSelectedPwEntry(out PwEntry selectedEntry))
            {
                await CheckHaveIBeenPwnedForEntry(selectedEntry, () =>
                {
                    if (_isShowGoodNewsOnManualEntryCheckEnabled)
                    {
                        ShowResult(EntryResultMessages(selectedEntry, "This password was not found in HIBP breach data."));
                    }
                });
            }
            else
            {
                ShowResult(new[] { Message_NoEntrySelected });
            }
        }

        private void ToggleCurrentPasswordIgnoreStateMenuItem_Click(object sender, EventArgs e)
        {
            if (TryGetCurrentSelectedPwEntry(out PwEntry selectedEntry))
            {
                if (selectedEntry.HasTag(IgnorePwnedTag))
                {
                    selectedEntry.RemoveTag(IgnorePwnedTag);
                }
                else
                {
                    selectedEntry.AddTag(IgnorePwnedTag);
                }

                UpdateUI_EntryList(true);
            }
            else
            {
                ShowResult(new[] { Message_NoEntrySelected });
            }
        }

        private bool TryGetCurrentSelectedPwEntry(out PwEntry currentSelectedPwEntry)
        {
            currentSelectedPwEntry = null;

            if (IsDatabaseOpen())
            {
                currentSelectedPwEntry = _pluginHost.MainWindow.GetSelectedEntry(true, false);

                if (currentSelectedPwEntry != null)
                {
                    return true;
                }
            }

            return false;
        }

        private async void CheckAllPasswordsMenuItem_ClickAsync(object sender, EventArgs e)
        {
            if (_terminated || IsBusy || !IsDatabaseOpen()) return;

            var database = _pluginHost.Database;
            var sessionToken = GetSessionToken(database);
            var messages = await CheckAllPasswordsAsync(database, _pluginHost.MainWindow.CreateStatusBarLogger());
            if (!_terminated && !sessionToken.IsCancellationRequested && ReferenceEquals(database, _pluginHost.Database) && database.IsOpen)
                ShowResult(messages, summary: true);
        }

        private bool ShowAffectedAccounts(PwDatabase database, PwGroup rootGroup)
        {
            int ignored;
            return DisplayAffectedAccounts(database, rootGroup, out ignored);
        }

        private bool DisplayAffectedAccounts(PwDatabase database, PwGroup rootGroup, out int displayedCount)
        {
            displayedCount = 0;
            if (_terminated || database == null || !database.IsOpen || rootGroup == null ||
                !ReferenceEquals(database, _pluginHost.Database) || !ReferenceEquals(rootGroup, database.RootGroup)) return false;

            // Like KeePass search results, reference the live entries without moving or cloning them.
            // The normal entry list retains KeePass's masking, editing and lock behaviour.
            var results = new PwGroup(true, true, "Accounts with breached passwords (last recorded results)", PwIcon.EMailSearch)
            {
                IsVirtual = true,
                Notes = "Entries tagged pwned. Skipped or changed entries may retain older results. " +
                    "A password match does not establish that this particular account was breached."
            };
            foreach (var entry in rootGroup.GetEntries(true))
                if (entry.HasTag(BreachedTag) && !IsExcludedRecycleBinEntry(database, entry)) results.AddEntry(entry, false, false);

            _displayEntryGroup(results);
            if (_terminated || !database.IsOpen || !ReferenceEquals(database, _pluginHost.Database) ||
                !ReferenceEquals(rootGroup, database.RootGroup)) return false;
            displayedCount = (int)results.Entries.UCount;
            return true;
        }

        private async Task<string[]> CheckAllPasswordsAsync(PwDatabase database, KeePassLib.Interfaces.IStatusLogger statusBarLogger)
        {
            var rootGroup = database.RootGroup;
            var entries = rootGroup.GetEntries(true).ToList();
            int skippedExpiredEntriesCount = 0;
            int skippedIgnoredEntriesCount = 0;
            int skippedEmptyPasswordEntriesCount = 0;
            int skippedUnresolvedReferencesCount = 0;
            int skippedChangedEntriesCount = 0;
            int skippedRecycleBinEntriesCount = 0;
            int checkedEntriesCount = 0;
            int pwnedEntriesCount = 0;
            int addedPwnedTagCount = 0;
            int removedPwnedTagCount = 0;
            bool modified = false;
            bool interrupted = false;
            var sessionToken = GetSessionToken(database);
            var scan = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
            var scanToken = scan.Token;
            var rangeCache = new HIBP.RangeCache();
            _bulkScan = scan;
            _isBulkCheckRunning = true;
            RefreshMenus();
            try
            {
                statusBarLogger.StartLogging("Checking passwords against HIBP...", false);
                using (SHA1 sha1 = SHA1.Create())
                {
                    for (int i = 0; i < entries.Count; i++)
                    {
                        scanToken.ThrowIfCancellationRequested();
                        if (_terminated || !database.IsOpen || !ReferenceEquals(database, _pluginHost.Database) ||
                            !ReferenceEquals(rootGroup, database.RootGroup))
                        {
                            interrupted = true;
                            break;
                        }
                        PwEntry entry = entries[i];
                        var context = new EntryCheckContext(database, entry);
                        var ignoreState = CheckContextIgnoreConditions(context);
                        if (HasExcludedReferenceDependency(database, context)) skippedRecycleBinEntriesCount++;
                        else if (ignoreState == PwEntryIgnoreState.IsExpired) skippedExpiredEntriesCount++;
                        else if (ignoreState == PwEntryIgnoreState.IsIgnored) skippedIgnoredEntriesCount++;
                        else if (ignoreState == PwEntryIgnoreState.IsEmptyPassword) skippedEmptyPasswordEntriesCount++;
                        else if (!context.IsCurrent(_pluginHost.Database)) skippedChangedEntriesCount++;
                        else if (!context.HasCheckablePassword) skippedUnresolvedReferencesCount++;
                        else
                        {
                            var result = await _hibp.CheckRangeAsync(ComputeSha1HexPartsFromContext(context, sha1), scanToken, rangeCache);
                            if (scanToken.IsCancellationRequested || _terminated || !database.IsOpen || !ReferenceEquals(database, _pluginHost.Database) ||
                                !ReferenceEquals(rootGroup, database.RootGroup))
                            {
                                interrupted = true;
                                break;
                            }
                            if (!context.IsCurrent(_pluginHost.Database) || CheckContextIgnoreConditions(context) != PwEntryIgnoreState.None)
                            {
                                skippedChangedEntriesCount++;
                            }
                            else
                            {
                                checkedEntriesCount++;
                                bool wasTagged = entry.HasTag(BreachedTag);
                                bool entryModified;
                                if (result.isBreached)
                                {
                                    entryModified = UpdateEntryWithBreachInformation(entry, result.breachCount);
                                    if (!wasTagged) addedPwnedTagCount++;
                                    pwnedEntriesCount++;
                                }
                                else
                                {
                                    entryModified = UpdateEntryRemoveBreachInformation(entry);
                                    if (wasTagged) removedPwnedTagCount++;
                                }
                                // Mark this database dirty before the next await (it may be saved or locked).
                                modified |= entryModified;
                                if (entryModified) database.Modified = true;
                            }
                        }
                        if (_terminated) break;
                        statusBarLogger.SetText($"Checking passwords against HIBP... {i + 1}/{entries.Count}", KeePassLib.Interfaces.LogStatusType.Info);
                        statusBarLogger.SetProgress((uint)((i + 1) * 100L / entries.Count));
                    }
                }
            }
            catch (HttpRequestException)
            {
                interrupted = true;
                if (!scanToken.IsCancellationRequested && !_terminated && database.IsOpen && ReferenceEquals(database, _pluginHost.Database))
                    SetHibpErrorState(automatic: false);
            }
            catch (OperationCanceledException)
            {
                interrupted = true;
                if (!scanToken.IsCancellationRequested && !_terminated && database.IsOpen && ReferenceEquals(database, _pluginHost.Database))
                    SetHibpErrorState(automatic: false);
            }
            finally
            {
                try { statusBarLogger.EndLogging(); }
                finally
                {
                    rangeCache.Clear();
                    _bulkScan = null;
                    scan.Dispose();
                    _isBulkCheckRunning = false;
                    RefreshMenus();
                }
                if (scanToken.IsCancellationRequested)
                    ScheduleAutomaticDrain();
                else
                    await DrainPendingAutomaticChecksAsync();
            }

            if (_terminated) return new string[0];
            int currentlyFlaggedCount = 0;
            if (!sessionToken.IsCancellationRequested && ReferenceEquals(database, _pluginHost.Database) && database.IsOpen && ReferenceEquals(rootGroup, database.RootGroup))
            {
                UpdateUI_EntryList(false, modified);
                if (sessionToken.IsCancellationRequested ||
                    !DisplayAffectedAccounts(database, rootGroup, out currentlyFlaggedCount)) return new string[0];
                if (sessionToken.IsCancellationRequested) return new string[0];
            }
            return new[] { scanToken.IsCancellationRequested && !sessionToken.IsCancellationRequested ? "Password check cancelled." :
                                    interrupted || sessionToken.IsCancellationRequested ? "Password check incomplete." : "Password check completed.",
                                    $"Checked entries: {checkedEntriesCount}",
                                    $"Breached entries found during the main scan: {pwnedEntriesCount}",
                                    $"Currently flagged accounts (last recorded results): {currentlyFlaggedCount}",
                                    $"New pwned entries: {addedPwnedTagCount}",
                                    $"Entries not pwned anymore: {removedPwnedTagCount}",
                                    $"Skipped expired entries: {skippedExpiredEntriesCount}",
                                    $"Skipped ignored entries: {skippedIgnoredEntriesCount}",
                                    $"Skipped entries with empty passwords: {skippedEmptyPasswordEntriesCount}",
                                    $"Skipped unsupported, dynamic or unresolved password references: {skippedUnresolvedReferencesCount}",
                                    $"Skipped changed or unavailable entries: {skippedChangedEntriesCount}",
                                    $"Skipped Recycle Bin entries: {skippedRecycleBinEntriesCount}",
                                    "Use 'Show accounts with breached passwords' to reopen last recorded results, including skipped entries.",
                                    "A password match does not establish that the account itself was breached." };
        }

        private void UpdateUI_EntryList(bool setModified, bool refreshDetails = false)
        {
            // Quote from KeePass.Forms.MainForm.UpdateEntryList
            // > Note that if you only made small changes (like editing an existing entry), the
            // > RefreshEntriesList function could be a better choice, as it only
            // > updates currently listed items and doesn't rebuild the whole list as
            // > UpdateEntryList.
            if (setModified && IsDatabaseOpen())
            {
                _pluginHost.Database.Modified = true;
            }
            if (_isAutomaticDrainRunning)
            {
                _entryListRefreshPending = true;
                _entryListDetailsPending |= setModified || refreshDetails;
                _entryListRefreshDatabase = _pluginHost.Database;
                return;
            }
            _refreshEntryList();
            // Detail panels may paint live tags without observing date changes.
            // Repaint child controls while preserving entry dates and selection.
            if (setModified || refreshDetails) _pluginHost.MainWindow?.Invalidate(true);
        }

        private void FlushPendingEntryListRefresh()
        {
            bool refresh = _entryListRefreshPending;
            bool details = _entryListDetailsPending;
            var database = _entryListRefreshDatabase;
            _entryListRefreshPending = false;
            _entryListDetailsPending = false;
            _entryListRefreshDatabase = null;
            if (!refresh || _terminated || database == null || !database.IsOpen || !ReferenceEquals(database, _pluginHost.Database)) return;
            _refreshEntryList();
            if (details) _pluginHost.MainWindow?.Invalidate(true);
        }

        private (string sha1Prefix, string sha1Suffix) ComputeSha1HexPartsFromEntry(PwEntry entry, SHA1 sha1)
        {
            byte[] passwordBytes = entry.Strings.GetSafe(PwDefs.PasswordField).ReadUtf8();
            try
            {
                string sha1Hex = BitConverter.ToString(sha1.ComputeHash(passwordBytes)).Replace("-", string.Empty);
                return (sha1Hex.Substring(0, 5), sha1Hex.Substring(5));
            }
            finally
            {
                MemUtil.ZeroByteArray(passwordBytes);
            }
        }

        private (string sha1Prefix, string sha1Suffix) ComputeSha1HexPartsFromContext(EntryCheckContext context, SHA1 sha1)
        {
            byte[] passwordBytes = context.ReadPasswordUtf8();
            try
            {
                string sha1Hex = BitConverter.ToString(sha1.ComputeHash(passwordBytes)).Replace("-", string.Empty);
                return (sha1Hex.Substring(0, 5), sha1Hex.Substring(5));
            }
            finally { MemUtil.ZeroByteArray(passwordBytes); }
        }

        private void CheckBoxMenuItem_Option_CheckPasswordOnEntryTouched_Click(object sender, EventArgs e)
        {
            _checkPasswordOnEntryTouched = !_checkPasswordOnEntryTouched;
            if (!_checkPasswordOnEntryTouched)
            {
                _automaticChecksSuspended = false;
                _hasReportedHibpError = false;
                FlushPendingEntryListRefresh();
                DiscardQueuedAutomaticChecks();
            }
            UIUtil.SetChecked(sender as ToolStripMenuItem, _checkPasswordOnEntryTouched);
            RefreshMenus();
        }

        private bool IsDatabaseOpen()
        {
            PwDatabase database = _pluginHost.Database;

            if (database != null && database.IsOpen)
            {
                return true;
            }

            return false;
        }
    }
}
