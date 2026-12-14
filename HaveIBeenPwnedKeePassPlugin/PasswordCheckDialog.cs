using System;
using System.Drawing;
using System.Windows.Forms;
using KeePass.UI;

namespace HaveIBeenPwnedPlugin
{
    // Use KeePass's window lifecycle so the active theme can style the dialog
    // immediately and KeePass can dismiss it before locking the database.
    internal sealed class PasswordCheckDialog : Form, IGwmWindow
    {
        private bool _registered;
        private readonly Font _headingFont;

        public bool CanCloseWithoutDataLoss => true;

        internal PasswordCheckDialog(string[] messages, bool warning, bool summary = false)
        {
            Text = warning ? "Have I Been Pwned — Warning" : "Have I Been Pwned";
            Icon = warning ? SystemIcons.Warning : SystemIcons.Information;
            ShowInTaskbar = MinimizeBox = MaximizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            Font = SystemFonts.MessageBoxFont;
            AutoScaleMode = AutoScaleMode.Font;
            _headingFont = new Font(Font.FontFamily, Font.SizeInPoints + 2, FontStyle.Bold);

            var scroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(18, 14, 18, 4) };
            var content = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, RowCount = messages.Length };
            content.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            content.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            for (int i = 0; i < messages.Length; ++i)
            {
                string line = messages[i];
                // Only the scan summary has counters. Entry and group names are
                // literal text, including ampersands, colons and numeric suffixes.
                int split = summary ? line.LastIndexOf(": ", StringComparison.Ordinal) : -1;
                int count;
                bool counter = split > 0 && int.TryParse(line.Substring(split + 2), out count);
                var label = RowLabel(counter ? line.Substring(0, split) : line);
                if (i == 0)
                {
                    label.Font = _headingFont;
                    label.Margin = new Padding(0, 0, 0, 12);
                }
                content.Controls.Add(label, 0, i);
                if (counter)
                {
                    var value = RowLabel(line.Substring(split + 2));
                    value.TextAlign = ContentAlignment.MiddleRight;
                    value.Margin = new Padding(14, 4, 4, 4);
                    content.Controls.Add(value, 1, i);
                }
                else content.SetColumnSpan(label, 2);
            }
            scroll.Controls.Add(content);
            var actions = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.RightToLeft,
                Dock = DockStyle.Bottom, Padding = new Padding(12, 8, 14, 10) };
            var close = new Button { Text = "Close", DialogResult = DialogResult.OK, AutoSize = true, MinimumSize = new Size(94, 30) };
            actions.Controls.Add(close);
            Controls.Add(scroll);
            Controls.Add(actions);
            AcceptButton = CancelButton = close;
            ClientSize = new Size(summary ? 580 : 500, 240);
            MinimumSize = new Size(320, 164);
            Load += (sender, args) =>
            {
                if (_registered) return;
                _registered = true;
                GlobalWindowManager.AddWindow(this, this);
                var area = Screen.FromControl(Owner ?? this).WorkingArea;
                int width = Math.Min(ClientSize.Width, area.Width * 9 / 10);
                int height = content.GetPreferredSize(new Size(width - scroll.Padding.Horizontal, 0)).Height +
                    scroll.Padding.Vertical + actions.PreferredSize.Height + 8;
                ClientSize = new Size(width, Math.Min(area.Height * 4 / 5, height));
            };
            FormClosed += (sender, args) => Unregister();
        }

        private static Label RowLabel(string text) => new Label
        {
            Text = text, UseMnemonic = false, AutoSize = true, Dock = DockStyle.Fill,
            Margin = new Padding(0, 4, 4, 4), TextAlign = ContentAlignment.MiddleLeft
        };

        private void Unregister()
        {
            if (!_registered) return;
            _registered = false;
            GlobalWindowManager.RemoveWindow(this);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) Unregister();
            base.Dispose(disposing);
            if (disposing) _headingFont?.Dispose();
        }
    }
}
