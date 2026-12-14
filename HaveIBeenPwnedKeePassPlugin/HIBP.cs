using System;
using System.Globalization;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace HaveIBeenPwnedPlugin
{
    internal sealed class HIBP : IDisposable
    {
        private const string HIBP_RangeApiUrl = "https://api.pwnedpasswords.com/range/";
        private readonly HttpClient _httpClient;

        // A scan owns this cache and clears it on completion/cancellation. These are
        // public range responses, never passwords or per-entry check results.
        internal sealed class RangeCache
        {
            private const long MaximumCharacters = 4 * 1024 * 1024; // At most 8 MiB of UTF-16 text.
            private const int MaximumPrefixes = 32;
            private readonly Dictionary<string, string> _responses = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            private readonly Queue<string> _order = new Queue<string>();
            private long _characters;

            internal bool TryGet(string prefix, out string response) => _responses.TryGetValue(prefix, out response);

            internal void Add(string prefix, string response)
            {
                if (response.Length > MaximumCharacters || _responses.ContainsKey(prefix)) return;
                while (_responses.Count >= MaximumPrefixes || _characters + response.Length > MaximumCharacters)
                {
                    string oldest = _order.Dequeue();
                    _characters -= _responses[oldest].Length;
                    _responses.Remove(oldest);
                }
                _responses.Add(prefix, response);
                _order.Enqueue(prefix);
                _characters += response.Length;
            }

            internal void Clear()
            {
                _responses.Clear();
                _order.Clear();
                _characters = 0;
            }
        }

        public HIBP() : this(new HttpClient(new HttpClientHandler
        {
            // Keep TLS policy local to this plugin instead of changing KeePass globally.
            SslProtocols = SslProtocols.Tls12 | (SslProtocols)12288,
            AllowAutoRedirect = false
        }))
        {
        }

        internal HIBP(HttpClient httpClient)
        {
            _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
            _httpClient.Timeout = TimeSpan.FromSeconds(30);
            _httpClient.MaxResponseContentBufferSize = 2 * 1024 * 1024;
            _httpClient.DefaultRequestHeaders.Add("User-Agent", $"KeePass Plugin {nameof(HaveIBeenPwnedPlugin)}");
            _httpClient.DefaultRequestHeaders.Add("Add-Padding", "true");
        }

        public Task<(bool isBreached, long breachCount)> CheckRangeAsync(string sha1Prefix, string sha1Suffix,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            return CheckRangeAsync(sha1Prefix, sha1Suffix, cancellationToken, null);
        }

        internal async Task<(bool isBreached, long breachCount)> CheckRangeAsync(string sha1Prefix, string sha1Suffix,
            CancellationToken cancellationToken, RangeCache cache)
        {
            if (!IsHex(sha1Prefix, 5)) throw new ArgumentException("Expected five SHA-1 hexadecimal characters.", nameof(sha1Prefix));
            if (!IsHex(sha1Suffix, 35)) throw new ArgumentException("Expected 35 SHA-1 hexadecimal characters.", nameof(sha1Suffix));
            cancellationToken.ThrowIfCancellationRequested();
            if (cache != null && cache.TryGet(sha1Prefix, out string cachedResponse))
                return ParseRange(cachedResponse, sha1Suffix);
            using (var response = await _httpClient.GetAsync(HIBP_RangeApiUrl + sha1Prefix, cancellationToken).ConfigureAwait(false))
            {
                // A partial range can contain valid rows while omitting a matching suffix.
                if (response.StatusCode != System.Net.HttpStatusCode.OK || response.Content == null ||
                    response.Content.Headers.ContentRange != null)
                    throw new HttpRequestException("Expected a complete HIBP range response.");
                string text;
                try { text = await response.Content.ReadAsStringAsync().ConfigureAwait(false); }
                catch (Exception ex) when (ex is InvalidOperationException || ex is ArgumentException)
                {
                    throw new HttpRequestException("Invalid HIBP response encoding.", ex);
                }
                var result = ParseRange(text, sha1Suffix); // Validate every row before caching any result.
                cancellationToken.ThrowIfCancellationRequested();
                cache?.Add(sha1Prefix, text);
                return result;
            }
        }

        internal static (bool isBreached, long breachCount) ParseRange(string response, string sha1Suffix)
        {
            bool foundRow = false;
            long breachCount = 0;
            using (var reader = new StringReader(response))
            {
                string row;
                while ((row = reader.ReadLine()) != null)
                {
                    if (row.Length == 0) continue;
                    // Invalid responses must never clear a breach tag.
                    if (row.Length < 37 || row[35] != ':' || !IsHex(row.Substring(0, 35), 35) ||
                        !long.TryParse(row.Substring(36), NumberStyles.None, CultureInfo.InvariantCulture, out long count))
                    {
                        throw new HttpRequestException("Invalid HIBP range response.");
                    }

                    foundRow = true;
                    if (string.Equals(row.Substring(0, 35), sha1Suffix, StringComparison.OrdinalIgnoreCase))
                    {
                        breachCount = Math.Max(breachCount, count);
                    }
                }
            }

            if (!foundRow) throw new HttpRequestException("Empty HIBP range response.");
            return (breachCount > 0, breachCount);
        }

        private static bool IsHex(string value, int length)
        {
            if (value == null || value.Length != length) return false;
            foreach (char c in value)
            {
                if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) return false;
            }
            return true;
        }

        public Task<(bool isBreached, long breachCount)> CheckRangeAsync((string sha1Prefix, string sha1Suffix) sha1Values,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            return CheckRangeAsync(sha1Values.sha1Prefix, sha1Values.sha1Suffix, cancellationToken);
        }

        internal Task<(bool isBreached, long breachCount)> CheckRangeAsync((string sha1Prefix, string sha1Suffix) sha1Values,
            CancellationToken cancellationToken, RangeCache cache)
        {
            return CheckRangeAsync(sha1Values.sha1Prefix, sha1Values.sha1Suffix, cancellationToken, cache);
        }

        public void Dispose() => _httpClient.Dispose();
    }
}
