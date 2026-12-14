using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using HaveIBeenPwnedPlugin;
using KeePassLib;
using KeePassLib.Security;

internal static partial class Program
{
    private static void RunEfficiencyTests()
    {
        Run("bulk range cache reuses a prefix while checking each suffix", () =>
        {
            int requests = 0;
            string other = new string('B', 35);
            var cache = new HIBP.RangeCache();
            using (var client = NewClient(new FakeHandler((r, t) =>
            {
                requests++;
                return Task.FromResult(Response(Suffix + ":4\n" + other + ":9"));
            })))
            {
                Assert(client.CheckRangeAsync("21BD1", Suffix, CancellationToken.None, cache).GetAwaiter().GetResult().breachCount == 4);
                Assert(client.CheckRangeAsync("21bd1", other, CancellationToken.None, cache).GetAwaiter().GetResult().breachCount == 9);
                Assert(!client.CheckRangeAsync("21BD1", new string('C', 35), CancellationToken.None, cache).GetAwaiter().GetResult().isBreached);
                Assert(requests == 1);
                using (var cancelled = new CancellationTokenSource())
                {
                    cancelled.Cancel();
                    try { client.CheckRangeAsync("21BD1", Suffix, cancelled.Token, cache).GetAwaiter().GetResult(); throw new Exception("Expected cancellation"); }
                    catch (OperationCanceledException) { }
                }
                cache.Clear();
                client.CheckRangeAsync("21BD1", Suffix, CancellationToken.None, cache).GetAwaiter().GetResult();
                Assert(requests == 2);
            }
        });
        Run("invalid trailing range row is never cached", () =>
        {
            int requests = 0;
            var cache = new HIBP.RangeCache();
            using (var client = NewClient(new FakeHandler((r, t) =>
            {
                requests++;
                return Task.FromResult(Response(requests == 1 ? Suffix + ":4\ninvalid" : Suffix + ":7"));
            })))
            {
                try { client.CheckRangeAsync("21BD1", Suffix, CancellationToken.None, cache).GetAwaiter().GetResult(); throw new Exception("Expected invalid response"); }
                catch (HttpRequestException) { }
                Assert(client.CheckRangeAsync("21BD1", Suffix, CancellationToken.None, cache).GetAwaiter().GetResult().breachCount == 7);
                Assert(requests == 2);
            }
        });
        Run("range cache bounds both prefix count and retained text", () =>
        {
            var cache = new HIBP.RangeCache();
            for (int i = 0; i < 33; i++) cache.Add(i.ToString("X5", CultureInfo.InvariantCulture), "synthetic");
            Assert(!cache.TryGet("00000", out _) && cache.TryGet("00020", out _));
            cache.Clear();
            string response = new string('A', 1500000);
            cache.Add("00001", response); cache.Add("00002", response); cache.Add("00003", response);
            Assert(!cache.TryGet("00001", out _) && cache.TryGet("00002", out _) && cache.TryGet("00003", out _));
            cache.Clear(); Assert(!cache.TryGet("00003", out _));
        });
        Run("automatic touch bursts are serial, coalesced and repaint once", AutomaticQueueEfficiency);
        Run("discarded scheduled automatic work cannot run in another session", () => ReviewFixture((plugin, host, context) =>
        {
            var entry = Entry(); entry.AddTag("pwned"); host.Database.RootGroup.AddEntry(entry, true);
            int refreshes = 0; Set(plugin, "_refreshEntryList", (Action)(() => refreshes++));
            entry.Touch(true);
            Invoke(plugin, "DiscardQueuedAutomaticChecks");
            context.Drain();
            Assert(entry.HasTag("pwned") && refreshes == 0);
        }));
    }

    private static void AutomaticQueueEfficiency()
    {
        var previous = SynchronizationContext.Current; var context = new PumpContext(); SynchronizationContext.SetSynchronizationContext(context);
        var host = new FakeHost { Database = Database() };
        var responses = new List<TaskCompletionSource<HttpResponseMessage>>();
        var entries = new List<PwEntry>();
        var plugin = Plugin(host, new FakeHandler((r, t) =>
        {
            var response = new TaskCompletionSource<HttpResponseMessage>(); responses.Add(response); return response.Task;
        }));
        int refreshes = 0; Set(plugin, "_refreshEntryList", (Action)(() => refreshes++));
        try
        {
            for (int i = 0; i < 8; i++)
            {
                var entry = Entry(); entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "queue-synthetic-" + i));
                entry.AddTag("pwned"); host.Database.RootGroup.AddEntry(entry, true); entries.Add(entry);
                entry.Touch(true); entry.Touch(true);
            }
            Assert(responses.Count == 0);
            context.Drain(); Assert(responses.Count == 1);
            // Another metadata-only touch during the active request must not queue it again.
            entries[0].Touch(true);
            for (int i = 0; i < entries.Count; i++)
            {
                int expected = i + 1;
                context.Until(() => responses.Count == expected);
                Assert(responses.Count == expected && refreshes == 0);
                responses[i].SetResult(Response(new string('F', 35) + ":1"));
                if (i + 1 < entries.Count) context.Until(() => responses.Count == expected + 1);
            }
            context.Until(() => !(bool)typeof(HaveIBeenPwnedPluginExt).GetField("_isAutomaticDrainRunning", Private).GetValue(plugin));
            Assert(responses.Count == entries.Count && refreshes == 1);
            foreach (var entry in entries) Assert(!entry.HasTag("pwned"));
        }
        finally
        {
            plugin.Terminate(); foreach (var response in responses) response.TrySetCanceled(); context.Drain();
            host.Database.Close(); SynchronizationContext.SetSynchronizationContext(previous);
        }
    }
}
