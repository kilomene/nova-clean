using System.Net;

namespace NovaClean.Service;

/// <summary>
/// Phase 7 section 1: the ONLINE definitions update source.
///
/// The owner may configure ONE source URL (setting definitionsUpdateUrl,
/// set only from the local UI over privileged IPC). A check downloads the
/// signed definitions PACKAGE from that URL and hands the bytes to the
/// engine, which alone decides trust: Ed25519 signature, content hash,
/// expiration and the monotonic counter are all verified engine side, and
/// activation is atomic with one step rollback. This class never trusts,
/// never applies, and never downloads anything but that one package: no
/// program binary is ever fetched by an update check.
///
/// Transport policy (fail closed):
///   * HTTPS only, except plain HTTP to a LOOPBACK host (127.0.0.0/8,
///     ::1, localhost), which exists so the channel can be exercised
///     against a local mock in tests and the release gate. A public
///     plain HTTP source is refused before any byte moves.
///   * No URL user info, no fragment, bounded length.
///   * 30 second total timeout, 16 MiB response cap enforced WHILE
///     streaming (an oversized response is aborted, never buffered).
///   * Redirects are NOT followed: a redirect is reported, not chased,
///     so the configured origin is the only origin ever contacted.
/// </summary>
public static class OnlineUpdateSource
{
    public const int MaxPackageBytes = 16 * 1024 * 1024;
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    /// <summary>Validates a candidate source URL. Returns the URL kind:
    /// "https" | "loopback-http" (empty when invalid).</summary>
    public static bool Validate(string? url, out string kind, out string error)
    {
        kind = "";
        error = "";
        if (string.IsNullOrWhiteSpace(url)) { error = "no definitions update source is configured"; return false; }
        url = url.Trim();
        if (url.Length > 2048) { error = "definitions update URL is too long (max 2048 chars)"; return false; }
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) { error = "definitions update URL is not a valid absolute URL"; return false; }
        if (!string.IsNullOrEmpty(uri.UserInfo)) { error = "definitions update URL must not carry user info"; return false; }
        if (!string.IsNullOrEmpty(uri.Fragment)) { error = "definitions update URL must not carry a fragment"; return false; }
        if (uri.Scheme == Uri.UriSchemeHttps) { kind = "https"; return true; }
        if (uri.Scheme == Uri.UriSchemeHttp && IsLoopbackHost(uri.Host)) { kind = "loopback-http"; return true; }
        error = "definitions update URL must be HTTPS (plain HTTP is accepted only for a loopback host)";
        return false;
    }

    internal static bool IsLoopbackHost(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
        if (System.Net.IPAddress.TryParse(host, out var ip)) return System.Net.IPAddress.IsLoopback(ip);
        return false;
    }
}

/// <summary>Downloads the definitions package under the transport policy.
/// Throws <see cref="UpdateDownloadException"/> with an honest state word
/// ("update-server-unavailable" | "check-failed") on any failure; the
/// caller's active definitions are never touched by a failure here.</summary>
public sealed class DefinitionsPackageDownloader
{
    private readonly HttpClient _client;

    public DefinitionsPackageDownloader() : this(new HttpClient(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.None
    }))
    { }

    /// <summary>Test seam: a caller supplied client (its handler must also
    /// refuse redirects; the status check below enforces it regardless).</summary>
    public DefinitionsPackageDownloader(HttpClient client)
    {
        _client = client;
    }

    public async Task<byte[]> DownloadAsync(Uri uri, CancellationToken ct = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(OnlineUpdateSource.Timeout);
        try
        {
            using var response = await _client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
            if (response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found
                or HttpStatusCode.SeeOther or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect)
                throw new UpdateDownloadException("check-failed",
                    "The update source answered with a redirect (" + (int)response.StatusCode + "); redirects are not followed, so nothing was downloaded or applied.");
            if (!response.IsSuccessStatusCode)
                throw new UpdateDownloadException("update-server-unavailable",
                    "The update source answered HTTP " + (int)response.StatusCode + " (" + response.ReasonPhrase + "); nothing was downloaded or applied.");
            if (response.Content.Headers.ContentLength is long declared && declared > OnlineUpdateSource.MaxPackageBytes)
                throw new UpdateDownloadException("check-failed",
                    "The update source declared a package of " + declared + " bytes, over the " + OnlineUpdateSource.MaxPackageBytes + " byte cap; refused before download.");
            await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
            using var ms = new MemoryStream();
            byte[] buffer = new byte[8192];
            while (true)
            {
                int n = await stream.ReadAsync(buffer, 0, buffer.Length, timeout.Token).ConfigureAwait(false);
                if (n == 0) break;
                if (ms.Length + n > OnlineUpdateSource.MaxPackageBytes)
                    throw new UpdateDownloadException("check-failed",
                        "The update package exceeded the " + OnlineUpdateSource.MaxPackageBytes + " byte cap while streaming; download aborted, nothing applied.");
                ms.Write(buffer, 0, n);
            }
            if (ms.Length == 0)
                throw new UpdateDownloadException("update-server-unavailable",
                    "The update source returned an empty response; nothing was downloaded or applied.");
            return ms.ToArray();
        }
        catch (UpdateDownloadException) { throw; }
        catch (OperationCanceledException)
        {
            throw new UpdateDownloadException("update-server-unavailable",
                "The update source did not answer within " + (int)OnlineUpdateSource.Timeout.TotalSeconds + " seconds; local definitions are unchanged.");
        }
        catch (Exception ex)
        {
            throw new UpdateDownloadException("update-server-unavailable",
                "The update source could not be reached (" + ex.GetType().Name + ": " + ex.Message + "); local definitions are unchanged.");
        }
    }
}

/// <summary>A download failure carrying the honest UpdatesCheck state word.</summary>
public sealed class UpdateDownloadException : Exception
{
    public string State { get; }
    public UpdateDownloadException(string state, string message) : base(message) { State = state; }
}
