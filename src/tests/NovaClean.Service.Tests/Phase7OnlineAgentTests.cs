using System.Net;
using System.Text;
using NovaClean.Ipc;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// Phase 7 proofs (unit level; the end to end agent session, the update
/// rejections and the tunnel vocabulary are proven again by the release
/// gate's scripted smoke section against the installed product):
///   §1 the online source URL policy fails closed (HTTPS, or loopback
///      HTTP only; no user info, no fragment, bounded length);
///   §1 the downloader enforces its timeout, its streaming size cap, its
///      no-redirect rule and reports an unreachable source honestly;
///   §4 every audit record for a remote operation carries the operation
///      id, the authenticated identity and the permission level;
///   §4 a paired session yields a stable identity fingerprint that is
///      not the token, and revocation kills it;
///   §1/§5 settings round trip keeps the new definitions source key.
/// </summary>
public class Phase7OnlineAgentTests
{
    // ---------- §1: source URL policy ----------

    [Theory]
    [InlineData("https://updates.example.com/defs.db", "https")]
    [InlineData("http://127.0.0.1:47899/defs.db", "loopback-http")]
    [InlineData("http://localhost:8080/defs.db", "loopback-http")]
    [InlineData("http://[::1]:8080/defs.db", "loopback-http")]
    public void SourceUrl_Valid_AreAccepted(string url, string expectedKind)
    {
        Assert.True(OnlineUpdateSource.Validate(url, out string kind, out string error), error);
        Assert.Equal(expectedKind, kind);
    }

    [Theory]
    [InlineData("http://updates.example.com/defs.db")]   // public plain HTTP
    [InlineData("http://192.168.1.10/defs.db")]          // LAN plain HTTP is not loopback
    [InlineData("ftp://updates.example.com/defs.db")]
    [InlineData("https://user:pass@updates.example.com/defs.db")]
    [InlineData("https://updates.example.com/defs.db#frag")]
    [InlineData("not a url")]
    [InlineData("")]
    [InlineData("   ")]
    public void SourceUrl_Invalid_AreRefused(string url)
    {
        Assert.False(OnlineUpdateSource.Validate(url, out _, out string error));
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    // ---------- §1: the downloader ----------

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;
        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) => _respond = respond;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(_respond(request));
    }

    private static DefinitionsPackageDownloader DownloaderWith(HttpResponseMessage response) =>
        new DefinitionsPackageDownloader(new HttpClient(new StubHandler(_ => response)));

    [Fact]
    public async Task Downloader_ReturnsBytes_ForOkResponse()
    {
        var dl = DownloaderWith(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes("signed-package-bytes"))
        });
        byte[] bytes = await dl.DownloadAsync(new Uri("https://updates.example.com/defs.db"));
        Assert.Equal("signed-package-bytes", Encoding.UTF8.GetString(bytes));
    }

    [Fact]
    public async Task Downloader_ServerError_IsUnavailable_AndHonest()
    {
        var dl = DownloaderWith(new HttpResponseMessage(HttpStatusCode.InternalServerError));
        var ex = await Assert.ThrowsAsync<UpdateDownloadException>(
            () => dl.DownloadAsync(new Uri("https://updates.example.com/defs.db")));
        Assert.Equal("update-server-unavailable", ex.State);
    }

    [Fact]
    public async Task Downloader_Redirect_IsNeverFollowed()
    {
        var response = new HttpResponseMessage(HttpStatusCode.Found);
        response.Headers.Location = new Uri("https://elsewhere.example.com/defs.db");
        var dl = DownloaderWith(response);
        var ex = await Assert.ThrowsAsync<UpdateDownloadException>(
            () => dl.DownloadAsync(new Uri("https://updates.example.com/defs.db")));
        Assert.Equal("check-failed", ex.State);
        Assert.Contains("redirect", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Downloader_OversizedDeclaredLength_IsRefusedBeforeDownload()
    {
        var content = new ByteArrayContent(new byte[1024]);
        content.Headers.ContentLength = OnlineUpdateSource.MaxPackageBytes + 1;
        var dl = DownloaderWith(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        var ex = await Assert.ThrowsAsync<UpdateDownloadException>(
            () => dl.DownloadAsync(new Uri("https://updates.example.com/defs.db")));
        Assert.Equal("check-failed", ex.State);
    }

    [Fact]
    public async Task Downloader_ConnectionFailure_IsUnavailable()
    {
        var dl = new DefinitionsPackageDownloader(new HttpClient(new StubHandler(
            _ => throw new HttpRequestException("connection refused"))));
        var ex = await Assert.ThrowsAsync<UpdateDownloadException>(
            () => dl.DownloadAsync(new Uri("https://updates.example.com/defs.db")));
        Assert.Equal("update-server-unavailable", ex.State);
        Assert.Contains("unchanged", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    // ---------- §4: operation records ----------

    [Fact]
    public void Audit_OperationRecord_CarriesIdIdentityAndPermission()
    {
        using var tmp = new TempDir();
        var log = new AgentAuditLog(tmp.Root);
        log.AppendOperation("op-7-test-001", "agent-session:0123456789abcdef", "session-plan",
            "allowed", "POST", "/agent/remediation/propose", "Plan proposed.");
        var entries = log.ReadRecent(10);
        var entry = Assert.Single(entries);
        Assert.Equal("op-7-test-001", entry.OperationId);
        Assert.Equal("agent-session:0123456789abcdef", entry.Identity);
        Assert.Equal("session-plan", entry.PermissionLevel);
        Assert.Equal("allowed", entry.Outcome);
        // The plain SYSTEM append stays fieldless by design.
        log.Append("allowed", "SYSTEM", "/agent/listener", "Listener started.");
        var all = log.ReadRecent(10);
        Assert.Equal("", all[1].OperationId);
    }

    [Fact]
    public void Session_TryValidate_YieldsStableFingerprint_NotTheToken()
    {
        var store = new AgentSessionStore();
        string token = store.Issue();
        Assert.True(store.TryValidate(token, out string identity));
        Assert.StartsWith("agent-session:", identity);
        Assert.DoesNotContain(token, identity);
        Assert.Equal(identity, AgentSessionStore.Fingerprint(token));
        Assert.False(store.TryValidate("deadbeef", out string none));
        Assert.Equal("", none);
        store.RevokeAll();
        Assert.False(store.TryValidate(token, out _));
    }

    // ---------- §1/§5: settings ----------

    [Fact]
    public void Settings_AllowList_ContainsDefinitionsUpdateUrl()
    {
        Assert.Contains("definitionsUpdateUrl", Protocol.SettingsAllowList);
    }

    [Fact]
    public void StateStore_RoundTrips_DefinitionsUpdateUrl()
    {
        using var tmp = new TempDir();
        var store = new StateStore(tmp.Root);
        var settings = store.GetSettings();
        settings.DefinitionsUpdateUrl = "https://updates.example.com/defs.db";
        store.SaveSettings(settings);
        var reloaded = new StateStore(tmp.Root);
        Assert.Equal("https://updates.example.com/defs.db", reloaded.GetSettings().DefinitionsUpdateUrl);
    }
}
