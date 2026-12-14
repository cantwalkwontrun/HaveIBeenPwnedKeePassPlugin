using System;
using System.Drawing;
using System.Reflection;
using System.Windows.Forms;
using HaveIBeenPwnedPlugin;
using KeePassLib;
using KeePass.UI;
using System.Linq;

internal static partial class Program
{
    private static void RunFluentTests(string assemblyPath)
    {
        var assembly = Assembly.LoadFrom(System.IO.Path.GetFullPath(assemblyPath));
        Assert(assembly.GetName().Name == "FluentTheme");
        Run("Fluent Theme " + assembly.GetName().Version + " password results, live theme changes and cleanup",
            () => FluentResults(assembly));
        foreach (bool dark in new[] { false, true })
        {
            bool captured = dark;
            Run("Fluent Theme " + assembly.GetName().Version + " tag repaint, " + (dark ? "dark" : "light"), () => FluentTags(assembly, captured));
        }
    }

    private static void FluentResults(Assembly assembly)
    {
        uint initial = GlobalWindowManager.WindowCount;
        Type stylerType = assembly.GetType("FluentTheme.DialogStyler", true);
        Type paletteType = assembly.GetType("FluentTheme.Palette", true);
        using (var main = new Form())
        {
            object styler = Activator.CreateInstance(stylerType, new object[] { main });
            stylerType.GetMethod("Attach").Invoke(styler, null);
            try
            {
                foreach (bool warning in new[] { false, true })
                {
                    string[] message = warning ? new[] { "Password found in breach data.", "Entry: A&B: 17", "Group: Test", "Source: https://haveibeenpwned.com" }
                        : new[] { "Password check completed.", "Checked entries: 47", "Flagged accounts: 2", "Skipped: 1", "Test summary" };
                    using (var dialog = new PasswordCheckDialog(message, warning, summary: !warning))
                    {
                        bool loaded = false;
                        foreach (bool dark in new[] { true, false, true })
                        {
                            object palette = paletteType.GetMethod("Create").Invoke(null, new object[] { dark, Color.CornflowerBlue });
                            stylerType.GetMethod("Update").Invoke(styler, new object[] { palette, 1f });
                            if (!loaded)
                            {
                                var handle = dialog.Handle;
                                typeof(Form).GetMethod("OnLoad", Private).Invoke(dialog, new object[] { EventArgs.Empty });
                                loaded = true;
                            }
                            Assert(GlobalWindowManager.WindowCount == initial + 1 && GlobalWindowManager.TopWindow == dialog);
                            Assert(GlobalWindowManager.CanCloseAllWindows);
                            Assert(dialog.BackColor.ToArgb() == ((Color)paletteType.GetField("Bg").GetValue(palette)).ToArgb());
                            var rows = dialog.Controls.OfType<Panel>().Single(p => p.AutoScroll).Controls.OfType<TableLayoutPanel>().Single();
                            var labels = rows.Controls.OfType<Label>().ToArray();
                            Assert(labels.All(label => !label.UseMnemonic && label.ForeColor.ToArgb() == ((Color)paletteType.GetField("Text").GetValue(palette)).ToArgb()));
                            Assert(labels.Any(label => label.Text == (warning ? "Entry: A&B: 17" : "47")));
                        }
                        // Also exercise KeePass's lock path with a synthetic window.
                        // Leave the other case to test disposal without FormClosed.
                        if (warning && initial == 0)
                        {
                            GlobalWindowManager.CloseAllWindows();
                            Assert(GlobalWindowManager.WindowCount == 0);
                        }
                    }
                    Assert(GlobalWindowManager.WindowCount == initial);
                }
            }
            finally { stylerType.GetMethod("Detach").Invoke(styler, null); }
        }
    }

    private static void FluentTags(Assembly assembly, bool dark)
    {
        var database = Database(); var entry = Entry(); database.RootGroup.AddEntry(entry, true);
        var host = new FakeHost { Database = database };
        var plugin = new HaveIBeenPwnedPluginExt();
        Type panelType = assembly.GetType("FluentTheme.DetailsPanel", true);
        Type paletteType = assembly.GetType("FluentTheme.Palette", true);
        using (var list = new ListView())
        using (var panel = (Control)Activator.CreateInstance(panelType, new object[] { host, list, null }))
        {
            try
            {
                panel.Size = new Size(1000, 600);
                object palette = paletteType.GetMethod("Create").Invoke(null, new object[] { dark, Color.CornflowerBlue });
                panelType.GetMethod("SetPalette").Invoke(panel, new object[] { palette, 1f });
                panelType.GetField("m_entry", Private).SetValue(panel, entry);
                DateTime before = entry.LastModificationTime;
                DrawTheme(panel);
                int initialHits = TagHitCount(panelType, panel);
                InvokeCount(plugin, entry, 42);
                DrawTheme(panel);
                Assert(TagHitCount(panelType, panel) == initialHits + 1 && entry.LastModificationTime == before);
                Assert(entry.CustomData.Get("pwned-count") == "42");
                Invoke(plugin, "UpdateEntryRemoveBreachInformation", entry);
                DrawTheme(panel);
                Assert(TagHitCount(panelType, panel) == initialHits && entry.LastModificationTime == before);
            }
            finally { DisposePlugin(plugin); database.Close(); }
        }
    }

    private static void DrawTheme(Control panel)
    {
        // Off-screen synthetic rendering only; no application window is shown.
        using (var image = new Bitmap(panel.Width, panel.Height)) panel.DrawToBitmap(image, panel.ClientRectangle);
    }

    private static int TagHitCount(Type panelType, object panel)
    {
        object hits = panelType.GetField("m_hits", Private).GetValue(panel);
        int count = 0;
        foreach (object hit in (System.Collections.IEnumerable)hits)
        {
            // The header tag creates a distinct navigation action. Count the tooltip
            // containing the synthetic pwned tag, without relying on translated text.
            foreach (var field in hit.GetType().GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                if (field.FieldType == typeof(string) && (field.GetValue(hit) as string)?.Contains("pwned") == true) count++;
        }
        return count;
    }
}
