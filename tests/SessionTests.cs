using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using KeePass.Plugins;
using KeePassLib;

internal static partial class Program
{
    private static void RunSessionTests()
    {
        foreach (string action in new[] { "cancel", "close", "switch back" })
        {
            string scenario = action;
            Run("bulk request cancelled on " + scenario, () => TestSessionCancellation(scenario));
        }
        Run("automatic checks resume after an outage without duplicate subscriptions", TestResumeAfterOutage);
    }

    private static void TestSessionCancellation(string action)
    {
        var previous = SynchronizationContext.Current;
        var pump = new PumpContext();
        SynchronizationContext.SetSynchronizationContext(pump);
        var database = Database();
        var host = new FakeHost { Database = database };
        var entry = Entry();
        database.RootGroup.AddEntry(entry, true);
        entry.AddTag("pwned");
        var pending = new TaskCompletionSource<HttpResponseMessage>();
        CancellationToken request = default(CancellationToken);
        var plugin = Plugin(host, new FakeHandler((message, token) =>
        {
            request = token;
            token.Register(() => pending.TrySetCanceled());
            return pending.Task;
        }));
        int warnings = 0, displays = 0;
        Set(plugin, "_showWarning", (Action<string[]>)(lines => warnings++));
        Set(plugin, "_displayEntryGroup", (Action<PwGroup>)(group => displays++));
        try
        {
            using (var menu = plugin.GetMenuItem(PluginMenuType.Main))
            {
                var cancel = (ToolStripMenuItem)menu.DropDownItems["CancelScan"];
                Assert(!cancel.Enabled);
                var task = (Task<string[]>)Invoke(plugin, "CheckAllPasswordsAsync", database, new FakeLogger());
                pump.Until(() => request.CanBeCanceled);
                Assert(cancel.Enabled);
                if (action == "cancel") cancel.PerformClick();
                else
                {
                    if (action == "close") database.Close();
                    else host.Database = Database();
                    Invoke(plugin, "DatabaseStateChanged", null, EventArgs.Empty);
                    if (action == "switch back")
                    {
                        host.Database.Close();
                        host.Database = database;
                        Invoke(plugin, "DatabaseStateChanged", null, EventArgs.Empty);
                    }
                }
                pump.Until(() => task.IsCompleted);
                var summary = task.GetAwaiter().GetResult();
                Assert(request.IsCancellationRequested && !cancel.Enabled && warnings == 0 && entry.HasTag("pwned"));
                if (action == "cancel") Assert(summary[0].Contains("cancelled"));
                else Assert(displays == 0);
                Assert(!menu.DropDownItems["ResumeAutomatic"].Enabled);
            }
        }
        finally
        {
            plugin.Terminate(); pending.TrySetCanceled(); pump.Drain(); database.Close();
            SynchronizationContext.SetSynchronizationContext(previous);
        }
    }

    private static void TestResumeAfterOutage()
    {
        var previous = SynchronizationContext.Current;
        var pump = new PumpContext(); SynchronizationContext.SetSynchronizationContext(pump);
        var host = new FakeHost { Database = Database() };
        var entry = Entry(); host.Database.RootGroup.AddEntry(entry, true);
        int requests = 0, warnings = 0;
        var plugin = Plugin(host, new FakeHandler((message, token) =>
            Task.FromResult(Response(++requests == 1 ? "invalid" : new string('F', 35) + ":1"))));
        Set(plugin, "_showWarning", (Action<string[]>)(lines => warnings++));
        try
        {
            using (var menu = plugin.GetMenuItem(PluginMenuType.Main))
            {
                var resume = (ToolStripMenuItem)menu.DropDownItems["ResumeAutomatic"];
                entry.Touch(true); pump.Until(() => resume.Enabled);
                entry.Touch(true); pump.Drain();
                Assert(requests == 1 && warnings == 1);
                resume.PerformClick();
                entry.Touch(true); pump.Until(() => requests == 2); pump.Drain();
                Assert(requests == 2 && warnings == 1 && !resume.Enabled);
            }
        }
        finally
        {
            plugin.Terminate(); pump.Drain(); host.Database.Close();
            SynchronizationContext.SetSynchronizationContext(previous);
        }
    }
}
