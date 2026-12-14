// lang: en-GB
using System;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using HaveIBeenPwnedPlugin;
using KeePass.Plugins;
using KeePassLib;
using KeePassLib.Security;

internal static partial class Program
{
    private static void RunUXTests()
    {
        Run("Recycle Bin exclusion covers nested entries, checks and result membership", () => ReviewFixture((plugin, host, context) =>
        {
            var bin = new PwGroup(true, true, "Synthetic Recycle Bin", PwIcon.TrashBin);
            var nested = new PwGroup(true, true, "Synthetic deleted group", PwIcon.Folder);
            host.Database.RootGroup.AddGroup(bin, true); bin.AddGroup(nested, true);
            host.Database.RecycleBinUuid = bin.Uuid;
            var deleted = Entry(); deleted.AddTag("pwned"); nested.AddEntry(deleted, true);
            var live = Entry(); live.AddTag("pwned"); host.Database.RootGroup.AddEntry(live, true);
            Assert((bool)Invoke(plugin, "IsExcludedRecycleBinEntry", host.Database, deleted));
            PwGroup shown = null; Set(plugin, "_displayEntryGroup", (Action<PwGroup>)(g => shown = g));
            Invoke(plugin, "ShowAffectedAccounts", host.Database, host.Database.RootGroup);
            Assert(shown.Entries.UCount == 1 && ReferenceEquals(shown.Entries.GetAt(0), live));
            var task = (Task<string[]>)Invoke(plugin, "CheckAllPasswordsAsync", host.Database, new FakeLogger());
            context.Until(() => task.IsCompleted); var summary = task.GetAwaiter().GetResult();
            Assert(deleted.HasTag("pwned") && !live.HasTag("pwned"));
            Assert(summary.Contains("Skipped Recycle Bin entries: 1") && summary.Contains("Checked entries: 1"));
            using (var main = plugin.GetMenuItem(PluginMenuType.Main))
            using (var entryMenu = plugin.GetMenuItem(PluginMenuType.Entry))
            {
                const string option = "HaveIBeenPwnedPlugin_Option_IncludeRecycleBinEntries";
                var first = (ToolStripMenuItem)main.DropDownItems[option];
                var second = (ToolStripMenuItem)entryMenu.DropDownItems[option];
                Assert(!first.Checked && !second.Checked); first.PerformClick();
                Assert(first.Checked && second.Checked);
                Assert(!(bool)Invoke(plugin, "IsExcludedRecycleBinEntry", host.Database, deleted));
                Invoke(plugin, "ShowAffectedAccounts", host.Database, host.Database.RootGroup);
                Assert(shown.Entries.UCount == 1 && ReferenceEquals(shown.Entries.GetAt(0), deleted));
                task = (Task<string[]>)Invoke(plugin, "CheckAllPasswordsAsync", host.Database, new FakeLogger());
                context.Until(() => task.IsCompleted); summary = task.GetAwaiter().GetResult();
                Assert(!deleted.HasTag("pwned") && summary.Contains("Checked entries: 2"));
                Invoke(plugin, "SaveCurrentCustomConfigSettings");
                Assert(host.CustomConfig.GetBool(option, false));
            }
        }));

        foreach (bool include in new[] { false, true })
        {
            bool captured = include;
            Run("automatic Recycle Bin checks respect include preference " + include, () =>
            {
                var previous = SynchronizationContext.Current; var context = new PumpContext(); SynchronizationContext.SetSynchronizationContext(context);
                var host = new FakeHost { Database = Database() }; int requests = 0;
                var plugin = Plugin(host, new FakeHandler((r, t) => { requests++; return Task.FromResult(Response(new string('F', 35) + ":1")); }));
                try
                {
                    var bin = new PwGroup(true, true, "Synthetic Recycle Bin", PwIcon.TrashBin);
                    host.Database.RootGroup.AddGroup(bin, true); host.Database.RecycleBinUuid = bin.Uuid;
                    var entry = Entry(); bin.AddEntry(entry, true); Set(plugin, "_includeRecycleBinEntries", captured);
                    entry.Touch(true); context.Drain();
                    Assert(requests == (captured ? 1 : 0));
                }
                finally { plugin.Terminate(); host.Database.Close(); SynchronizationContext.SetSynchronizationContext(previous); }
            });
        }

        foreach (bool automatic in new[] { false, true })
        {
            bool captured = automatic;
            Run("delayed result identifies the checked entry locally, automatic=" + automatic, () =>
            {
                var previous = SynchronizationContext.Current; var context = new PumpContext(); SynchronizationContext.SetSynchronizationContext(context);
                var host = new FakeHost { Database = Database() }; var pending = new TaskCompletionSource<HttpResponseMessage>();
                var plugin = Plugin(host, new FakeHandler((r, t) =>
                {
                    Assert(!r.RequestUri.AbsoluteUri.Contains("Synthetic") && r.RequestUri.AbsolutePath.Length == 12);
                    return pending.Task;
                }));
                string[] warning = null; Set(plugin, "_showWarning", (Action<string[]>)(m => warning = m));
                try
                {
                    var entry = Entry(); entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Synthetic checked account"));
                    host.Database.RootGroup.AddEntry(entry, true);
                    var task = CheckEntry(plugin, entry, null, captured);
                    using (var hash = SHA1.Create())
                    {
                        var parts = ((string, string))Invoke(plugin, "ComputeSha1HexPartsFromEntry", entry, hash);
                        pending.SetResult(Response(parts.Item2 + ":7"));
                    }
                    context.Until(() => task.IsCompleted); task.GetAwaiter().GetResult();
                    Assert(warning != null && warning.Contains("Entry: Synthetic checked account"));
                    Assert(warning.Any(m => m.StartsWith("Group: ")) && !warning.Any(m => m.Contains("synthetic-regression-fixture")));
                    var clean = (string[])typeof(HaveIBeenPwnedPluginExt).GetMethod("EntryResultMessages", BindingFlags.Static | BindingFlags.NonPublic)
                        .Invoke(null, new object[] { entry, "This password was not found in HIBP breach data." });
                    Assert(clean.Contains("Entry: Synthetic checked account"));
                }
                finally { plugin.Terminate(); pending.TrySetCanceled(); context.Drain(); host.Database.Close(); SynchronizationContext.SetSynchronizationContext(previous); }
            });
        }

        Run("final flagged count includes changed passwords rechecked after the main scan", () =>
        {
            var previous = SynchronizationContext.Current; var context = new PumpContext(); SynchronizationContext.SetSynchronizationContext(context);
            var host = new FakeHost { Database = Database() }; var first = Entry(); var second = Entry();
            second.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "another-synthetic-queued-fixture"));
            host.Database.RootGroup.AddEntry(first, true); host.Database.RootGroup.AddEntry(second, true);
            int requests = 0; var pending = new TaskCompletionSource<HttpResponseMessage>(); string changedSuffix;
            using (var hash = SHA1.Create()) changedSuffix = BitConverter.ToString(hash.ComputeHash(System.Text.Encoding.UTF8.GetBytes("changed-synthetic-password"))).Replace("-", "").Substring(5);
            var plugin = Plugin(host, new FakeHandler((r, t) =>
            {
                requests++; return requests == 2 ? pending.Task : Task.FromResult(Response(requests == 3 ? changedSuffix + ":11" : new string('F', 35) + ":1"));
            }));
            Set(plugin, "_showWarning", (Action<string[]>)(m => { }));
            try
            {
                var task = (Task<string[]>)Invoke(plugin, "CheckAllPasswordsAsync", host.Database, new FakeLogger());
                context.Until(() => requests == 2);
                first.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "changed-synthetic-password")); first.Touch(true);
                pending.SetResult(Response(new string('F', 35) + ":1"));
                context.Until(() => task.IsCompleted); var summary = task.GetAwaiter().GetResult();
                Assert(requests == 3 && summary.Contains("Breached entries found during the main scan: 0"));
                Assert(summary.Contains("Currently flagged accounts (last recorded results): 1") && first.HasTag("pwned"));
            }
            finally { plugin.Terminate(); pending.TrySetCanceled(); context.Drain(); host.Database.Close(); SynchronizationContext.SetSynchronizationContext(previous); }
        });

        foreach (bool dates in new[] { false, true })
        foreach (bool incomingChanged in new[] { false, true })
        foreach (bool remove in new[] { false, true })
        {
            bool updateDates = dates, changedIsSource = incomingChanged, removing = remove;
            Run("native merge breach metadata: timestamps=" + dates + ", changed source=" + incomingChanged + ", remove=" + remove, () =>
            {
                var changed = Database(); var peer = Database(); var plugin = new HaveIBeenPwnedPluginExt();
                try
                {
                    var entry = Entry(); entry.LastModificationTime = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                    if (removing) { entry.AddTag("pwned"); entry.CustomData.Set("pwned-count", "1"); }
                    changed.RootGroup.AddEntry(entry, true); peer.RootGroup.AddEntry(entry.CloneDeep(), true);
                    Set(plugin, "_isModifyPwEntryDatesEnabled", updateDates);
                    if (removing) Invoke(plugin, "UpdateEntryRemoveBreachInformation", entry); else InvokeCount(plugin, entry, 9);
                    var receiving = changedIsSource ? peer : changed; var source = changedIsSource ? changed : peer;
                    receiving.MergeIn(source, PwMergeMethod.Synchronize);
                    var merged = receiving.RootGroup.FindEntry(entry.Uuid, true);
                    bool freshWins = updateDates || changedIsSource;
                    bool expectedTag = freshWins ? !removing : removing;
                    Assert(merged.HasTag("pwned") == expectedTag);
                    Assert(merged.CustomData.Get("pwned-count") == (expectedTag ? (freshWins ? "9" : "1") : null));
                }
                finally { DisposePlugin(plugin); changed.Close(); peer.Close(); }
            });
        }
    }
}
