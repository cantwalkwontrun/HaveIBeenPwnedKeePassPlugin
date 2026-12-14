using System;
using System.Collections.Generic;
using System.Text;
using KeePass.Util.Spr;
using KeePassLib;
using KeePassLib.Security;
using KeePassLib.Utility;

namespace HaveIBeenPwnedPlugin
{
    internal sealed class EntryCheckContext
    {
        private readonly PwDatabase _database;
        private readonly PwGroup _rootGroup;
        private readonly PwEntry _entry;
        private readonly PwUuid _entryUuid;
        private readonly ProtectedString _password;
        private readonly List<Dependency> _dependencies = new List<Dependency>();
        private ProtectedString _resolvedPassword;
        private bool _resolutionAttempted;

        private sealed class Dependency
        {
            internal PwEntry Entry;
            internal PwUuid Uuid;
            internal ProtectedString Password;
        }

        internal bool HasCheckablePassword
        {
            get { EnsureResolved(); return _resolvedPassword != null; }
        }

        internal IEnumerable<PwEntry> Dependencies
        {
            get
            {
                EnsureResolved();
                yield return _entry;
                foreach (var dependency in _dependencies) yield return dependency.Entry;
            }
        }

        internal EntryCheckContext(PwDatabase database, PwEntry entry)
        {
            _database = database;
            _rootGroup = database?.RootGroup;
            _entry = entry ?? throw new ArgumentNullException(nameof(entry));
            _entryUuid = entry.Uuid;
            _password = entry.Strings.GetSafe(PwDefs.PasswordField);
        }

        internal bool IsCurrent(PwDatabase activeDatabase)
        {
            if (!(_database != null && _database.IsOpen && ReferenceEquals(_database, activeDatabase) &&
                _rootGroup != null && ReferenceEquals(_rootGroup, _database.RootGroup) &&
                ReferenceEquals(_rootGroup.FindEntry(_entryUuid, true), _entry) &&
                ReferenceEquals(_password, _entry.Strings.GetSafe(PwDefs.PasswordField)))) return false;
            foreach (var dependency in _dependencies)
                if (!ReferenceEquals(_rootGroup.FindEntry(dependency.Uuid, true), dependency.Entry) ||
                    !ReferenceEquals(dependency.Password, dependency.Entry.Strings.GetSafe(PwDefs.PasswordField))) return false;
            return true;
        }

        internal byte[] ReadPasswordUtf8()
        {
            if (!HasCheckablePassword || !IsCurrent(_database))
                throw new InvalidOperationException("The password reference is unavailable or has changed.");
            return _resolvedPassword.ReadUtf8();
        }

        private void EnsureResolved()
        {
            if (_resolutionAttempted) return;
            _resolutionAttempted = true;
            if (_rootGroup == null || _database == null || !_database.IsOpen ||
                !ReferenceEquals(_rootGroup, _database.RootGroup)) return;
            var visited = new HashSet<PwUuid>();
            PwEntry entry = _entry;
            // Only whole-field UUID password references are supported. Never invoke SPR:
            // it can execute commands, change passwords, generate OTPs or access clipboard data.
            for (int depth = 0; depth <= 12; depth++)
            {
                if (!visited.Add(entry.Uuid)) return;
                ProtectedString password = depth == 0 ? _password : entry.Strings.GetSafe(PwDefs.PasswordField);
                if (depth > 0) _dependencies.Add(new Dependency { Entry = entry, Uuid = entry.Uuid, Password = password });
                if (password.Length > 65536) return;
                byte[] bytes = password.ReadUtf8();
                try
                {
                    if (bytes.Length == 0 || bytes.Length > 65536) return;
                    if (ContainsAscii(bytes, "{REF"))
                    {
                        if (bytes.Length != 42 || !StartsWithAscii(bytes, "{REF:P@I:") || bytes[41] != '}') return;
                        byte[] uuid = new byte[16];
                        for (int i = 0; i < uuid.Length; i++)
                        {
                            int high = HexValue(bytes[9 + i * 2]), low = HexValue(bytes[10 + i * 2]);
                            if (high < 0 || low < 0) return;
                            uuid[i] = (byte)((high << 4) | low);
                        }
                        entry = _rootGroup.FindEntry(new PwUuid(uuid), true);
                        if (entry == null) return;
                    }
                    else
                    {
                        if (ContainsDynamicPlaceholder(bytes)) return;
                        _resolvedPassword = password;
                        return;
                    }
                }
                finally { MemUtil.ZeroByteArray(bytes); }
            }
        }

        private static bool ContainsDynamicPlaceholder(byte[] bytes)
        {
            string[] placeholders = { "{TITLE}", "{USERNAME}", "{PASSWORD}", "{URL}", "{URL:", "{NOTES}", "{S:",
                "{T-", "{CMD:", "{NEWPASSWORD", "{HMACOTP", "{TIMEOTP", "{TOTP", "{OTP", "{PICK", "{CLIPBOARD",
                "{UUID}", "{PASSWORD_ENC}", "{APPDIR}", "{ENV_", "{DOCDIR}", "{DB_", "{GROUP", "{DT_", "{BASE", "{C:",
                "{INTERNETEXPLORER}", "{FIREFOX}", "{GOOGLECHROME}", "{CHROME}", "{OPERA}", "{SAFARI}", "{EDGE}" };
            foreach (string placeholder in placeholders)
                if (ContainsAscii(bytes, placeholder)) return true;
            // Hints are inert names supplied by other plugins, not compilation callbacks.
            if (SprEngine.FilterPlaceholderHints.Count != 0 && ContainsPluginHint(bytes)) return true;
            // Environment-variable placeholders must not be evaluated or hashed as literals.
            for (int start = 0; start < bytes.Length; start++)
            {
                if (bytes[start] != '%') continue;
                for (int end = start + 2; end < bytes.Length; end++)
                    if (bytes[end] == '%') return true;
            }
            return false;
        }

        private static bool ContainsPluginHint(byte[] bytes)
        {
            // Hints may use non-ASCII characters. Keep decoded text in a buffer
            // that we can clear, without creating a managed password string.
            char[] chars = Encoding.UTF8.GetChars(bytes);
            try
            {
                foreach (string hint in SprEngine.FilterPlaceholderHints)
                {
                    if (string.IsNullOrEmpty(hint)) continue;
                    for (int start = 0; start <= chars.Length - hint.Length; start++)
                    {
                        int i = 0;
                        while (i < hint.Length && char.ToUpperInvariant(chars[start + i]) == char.ToUpperInvariant(hint[i])) i++;
                        if (i == hint.Length) return true;
                    }
                }
                return false;
            }
            finally { Array.Clear(chars, 0, chars.Length); }
        }

        private static bool StartsWithAscii(byte[] bytes, string value)
        {
            if (bytes.Length < value.Length) return false;
            for (int i = 0; i < value.Length; i++)
                if (UpperAscii(bytes[i]) != UpperAscii(value[i])) return false;
            return true;
        }

        private static bool ContainsAscii(byte[] bytes, string value)
        {
            for (int start = 0; start <= bytes.Length - value.Length; start++)
            {
                bool match = true;
                for (int i = 0; i < value.Length; i++)
                    if (UpperAscii(bytes[start + i]) != UpperAscii(value[i])) { match = false; break; }
                if (match) return true;
            }
            return false;
        }

        private static int UpperAscii(int value) => value >= 'a' && value <= 'z' ? value - 32 : value;

        private static int HexValue(byte value)
        {
            if (value >= '0' && value <= '9') return value - '0';
            int upper = UpperAscii(value);
            return upper >= 'A' && upper <= 'F' ? upper - 'A' + 10 : -1;
        }
    }
}
