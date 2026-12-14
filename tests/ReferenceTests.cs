using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using HaveIBeenPwnedPlugin;
using KeePass.Util.Spr;
using KeePassLib;
using KeePassLib.Security;
using KeePassLib.Utility;

internal static partial class Program
{
    private static void RunReferenceTests()
    {
        Run("whole-field UUID password references use the target password without SPR", () => ReviewFixture((plugin, host, pump) =>
        {
            var target = Entry();
            target.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "synthetic-引用-{ordinary-braces}"));
            var middle = Entry(); middle.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, PasswordReference(target).ToLowerInvariant()));
            var alias = Entry(); alias.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, PasswordReference(middle)));
            host.Database.RootGroup.AddEntry(target, true); host.Database.RootGroup.AddEntry(middle, true); host.Database.RootGroup.AddEntry(alias, true);
            var password = alias.Strings.GetSafe(PwDefs.PasswordField);
            int compiled = 0; EventHandler<SprEventArgs> handler = (sender, args) => compiled++;
            SprEngine.FilterCompilePre += handler; SprEngine.FilterCompile += handler;
            try
            {
                var context = new EntryCheckContext(host.Database, alias);
                Assert(context.HasCheckablePassword && context.Dependencies.Count() == 3 && context.IsCurrent(host.Database));
                Assert(ContextPassword(context) == "synthetic-引用-{ordinary-braces}" && compiled == 0);
                Assert(ReferenceEquals(password, alias.Strings.GetSafe(PwDefs.PasswordField)));
            }
            finally { SprEngine.FilterCompilePre -= handler; SprEngine.FilterCompile -= handler; }
        }));

        foreach (string form in new[] { "mixed-prefix", "mixed-suffix", "mixed-two", "title-search", "other-field", "malformed", "missing", "dynamic-target", "empty-target", "cycle", "deep" })
        {
            string captured = form;
            Run("unsupported reference is skipped without a request or clean result: " + form, () => ReferenceFixture((plugin, host, pump, alias, target, requests) =>
            {
                string reference = PasswordReference(target);
                switch (captured)
                {
                    case "mixed-prefix": reference = "synthetic-prefix" + reference; break;
                    case "mixed-suffix": reference += "synthetic-suffix"; break;
                    case "mixed-two": reference += reference; break;
                    case "title-search": reference = "{REF:P@T:Synthetic account}"; break;
                    case "other-field": reference = reference.Replace("P@I", "U@I"); break;
                    case "malformed": reference = reference.TrimEnd('}'); break;
                    case "missing": reference = "{REF:P@I:" + new PwUuid(true).ToHexString() + "}"; break;
                    case "dynamic-target": target.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "{NEWPASSWORD}")); break;
                    case "empty-target": target.Strings.Set(PwDefs.PasswordField, ProtectedString.Empty); break;
                    case "cycle": target.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, PasswordReference(alias))); break;
                    case "deep":
                        var prior = target;
                        for (int i = 0; i < 14; i++)
                        {
                            var next = Entry(); host.Database.RootGroup.AddEntry(next, true);
                            prior.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, PasswordReference(next))); prior = next;
                        }
                        break;
                }
                alias.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, reference));
                int warnings = 0; bool clean = false;
                Set(plugin, "_showWarning", (Action<string[]>)(messages => { warnings++; Assert(!string.Join(" ", messages).Contains(reference)); }));
                var task = CheckEntry(plugin, alias, () => clean = true, false);
                pump.Until(() => task.IsCompleted); task.GetAwaiter().GetResult();
                Assert(requests() == 0 && warnings == 1 && !clean && alias.HasTag("pwned") && !host.Database.Modified);
            }));
        }

        foreach (string placeholder in new[] { "{USERNAME}", "{S:Synthetic}", "{TIMEOTP}", "{CMD:synthetic}", "%SYNTHETIC_VARIABLE%", "%ProgramFiles(x86)%", "{SYNTHETIC_ACTIVE}" })
        {
            string captured = placeholder;
            Run("recognised dynamic target is never compiled or hashed: " + placeholder, () => ReferenceFixture((plugin, host, pump, alias, target, requests) =>
            {
                const string hint = "{SYNTHETIC_ACTIVE}";
                SprEngine.FilterPlaceholderHints.Add(hint);
                try
                {
                    target.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, captured));
                    Assert(!new EntryCheckContext(host.Database, alias).HasCheckablePassword);
                    var task = CheckEntry(plugin, alias, null, true); pump.Until(() => task.IsCompleted); task.GetAwaiter().GetResult();
                    Assert(requests() == 0 && alias.HasTag("pwned") && !host.Database.Modified);
                }
                finally { SprEngine.FilterPlaceholderHints.Remove(hint); }
            }));
        }

        Run("manual empty password checks explain the skip without sending a request", () => ReferenceFixture((plugin, host, pump, alias, target, requests) =>
        {
            alias.Strings.Set(PwDefs.PasswordField, ProtectedString.Empty);
            int warnings = 0;
            Set(plugin, "_showWarning", (Action<string[]>)(lines => warnings++));
            foreach (bool automatic in new[] { true, false })
            {
                var task = CheckEntry(plugin, alias, null, automatic);
                pump.Until(() => task.IsCompleted);
                task.GetAwaiter().GetResult();
                Assert(warnings == (automatic ? 0 : 1) && requests() == 0 && alias.HasTag("pwned") && !host.Database.Modified);
            }
        }));

        Run("a registered Unicode placeholder is skipped without altering breach data", () => ReferenceFixture((plugin, host, pump, alias, target, requests) =>
        {
            const string hint = "{\u00dcNICODE}";
            SprEngine.FilterPlaceholderHints.Add(hint);
            try
            {
                target.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "prefix-{\u00fcnicode}"));
                var task = CheckEntry(plugin, alias, null, true);
                pump.Until(() => task.IsCompleted);
                task.GetAwaiter().GetResult();
                Assert(requests() == 0 && alias.HasTag("pwned") && !host.Database.Modified);
            }
            finally { SprEngine.FilterPlaceholderHints.Remove(hint); }
        }));

        foreach (string change in new[] { "target-password", "target-removed", "target-replaced", "target-uuid", "source-password", "root", "locked" })
        {
            string captured = change;
            Run("reference context rejects a changed dependency: " + change, () => ReferenceFixture((plugin, host, pump, alias, target, requests) =>
            {
                var context = new EntryCheckContext(host.Database, alias); Assert(context.HasCheckablePassword);
                switch (captured)
                {
                    case "target-password": target.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "changed-synthetic-password")); break;
                    case "target-removed": host.Database.RootGroup.Entries.Remove(target); break;
                    case "target-replaced": host.Database.RootGroup.Entries.Remove(target); host.Database.RootGroup.AddEntry(target.CloneDeep(), true); break;
                    case "target-uuid": target.Uuid = new PwUuid(true); break;
                    case "source-password": alias.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "changed-synthetic-password")); break;
                    case "root": host.Database.RootGroup = new PwGroup(true, true); break;
                    case "locked": host.Database.Close(); break;
                }
                Assert(!context.IsCurrent(host.Database));
                Throws<InvalidOperationException>(() => context.ReadPasswordUtf8());
            }));
        }

        Run("manual alias request hashes the resolved password and rejects a late target change", () =>
        {
            var previous = SynchronizationContext.Current; var pump = new PumpContext(); SynchronizationContext.SetSynchronizationContext(pump);
            var host = new FakeHost { Database = Database() }; var target = Entry(); var alias = Entry();
            host.Database.RootGroup.AddEntry(target, true); host.Database.RootGroup.AddEntry(alias, true);
            alias.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, PasswordReference(target))); alias.AddTag("pwned");
            var response = new TaskCompletionSource<System.Net.Http.HttpResponseMessage>(); int requests = 0;
            var plugin = Plugin(host, new FakeHandler((request, token) =>
            {
                requests++;
                using (var sha = SHA1.Create())
                {
                    string expected = BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes("synthetic-regression-fixture"))).Replace("-", "");
                    Assert(request.RequestUri.AbsolutePath == "/range/" + expected.Substring(0, 5));
                }
                return response.Task;
            }));
            try
            {
                bool clean = false; var task = CheckEntry(plugin, alias, () => clean = true, false); pump.Until(() => requests == 1);
                target.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "changed-synthetic-password"));
                response.SetResult(Response(new string('F', 35) + ":1")); pump.Until(() => task.IsCompleted); task.GetAwaiter().GetResult();
                Assert(alias.HasTag("pwned") && !clean && !host.Database.Modified);
            }
            finally { plugin.Terminate(); response.TrySetCanceled(); pump.Drain(); host.Database.Close(); SynchronizationContext.SetSynchronizationContext(previous); }
        });

        Run("bulk unresolved references are counted and keep recorded results", () => ReferenceFixture((plugin, host, pump, alias, target, requests) =>
        {
            alias.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "prefix" + PasswordReference(target)));
            target.AddTag("pwned-ignore");
            var task = (Task<string[]>)Invoke(plugin, "CheckAllPasswordsAsync", host.Database, new FakeLogger());
            pump.Until(() => task.IsCompleted); var summary = task.GetAwaiter().GetResult();
            Assert(requests() == 0 && alias.HasTag("pwned") && !host.Database.Modified);
            Assert(summary.Contains("Skipped unsupported, dynamic or unresolved password references: 1"));
        }));

        Run("automatic and bulk aliases respect ignored target dependencies while manual override remains", () => ReferenceFixture((plugin, host, pump, alias, target, requests) =>
        {
            target.AddTag("pwned-ignore");
            var task = CheckEntry(plugin, alias, null, true); pump.Until(() => task.IsCompleted); task.GetAwaiter().GetResult();
            Assert(requests() == 0);
            var bulk = (Task<string[]>)Invoke(plugin, "CheckAllPasswordsAsync", host.Database, new FakeLogger());
            pump.Until(() => bulk.IsCompleted); bulk.GetAwaiter().GetResult(); Assert(requests() == 0 && alias.HasTag("pwned"));
            task = CheckEntry(plugin, alias, null, false); pump.Until(() => task.IsCompleted); task.GetAwaiter().GetResult();
            Assert(requests() == 1 && !alias.HasTag("pwned"));
        }));

        Run("manual and automatic aliases do not bypass excluded Recycle Bin targets", () => ReferenceFixture((plugin, host, pump, alias, target, requests) =>
        {
            var bin = new PwGroup(true, true, "Synthetic bin", PwIcon.TrashBin); host.Database.RootGroup.AddGroup(bin, true);
            host.Database.RecycleBinUuid = bin.Uuid; host.Database.RootGroup.Entries.Remove(target); bin.AddEntry(target, true);
            foreach (bool automatic in new[] { false, true })
            {
                var task = CheckEntry(plugin, alias, null, automatic); pump.Until(() => task.IsCompleted); task.GetAwaiter().GetResult();
            }
            var bulk = (Task<string[]>)Invoke(plugin, "CheckAllPasswordsAsync", host.Database, new FakeLogger());
            pump.Until(() => bulk.IsCompleted); var summary = bulk.GetAwaiter().GetResult();
            Assert(requests() == 0 && alias.HasTag("pwned") && !host.Database.Modified && summary.Contains("Skipped Recycle Bin entries: 2"));
        }));
    }

    private static string PasswordReference(PwEntry target) => "{REF:P@I:" + target.Uuid.ToHexString() + "}";

    private static string ContextPassword(EntryCheckContext context)
    {
        byte[] bytes = context.ReadPasswordUtf8();
        try { return Encoding.UTF8.GetString(bytes); }
        finally { MemUtil.ZeroByteArray(bytes); }
    }

    private static void ReferenceFixture(Action<HaveIBeenPwnedPluginExt, FakeHost, PumpContext, PwEntry, PwEntry, Func<int>> test)
    {
        var previous = SynchronizationContext.Current; var pump = new PumpContext(); SynchronizationContext.SetSynchronizationContext(pump);
        var host = new FakeHost { Database = Database() }; var target = Entry(); var alias = Entry();
        host.Database.RootGroup.AddEntry(target, true); host.Database.RootGroup.AddEntry(alias, true);
        alias.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, PasswordReference(target))); alias.AddTag("pwned");
        int requests = 0; var plugin = Plugin(host, new FakeHandler((request, token) => { requests++; return Task.FromResult(Response(new string('F', 35) + ":1")); }));
        try { test(plugin, host, pump, alias, target, () => requests); }
        finally { plugin.Terminate(); pump.Drain(); host.Database.Close(); SynchronizationContext.SetSynchronizationContext(previous); }
    }
}
