using NovaClean.Ipc;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// Phase 8 release-qualification security proofs (unit level; the same
/// scenarios are proven again end to end by the release gate's Phase 8
/// smoke section against the installed product):
///   * Token theft: the per-install pairing token authenticates ONLY
///     the pairing exchange — it is never a session; a stolen session
///     dies the moment sessions are revoked in bulk (token rotation,
///     kill switch, listener stop all funnel into RevokeAll); a
///     near-miss token is refused; session expiry is recorded and
///     bounded at 24 hours.
///   * Rotation: the old pairing token stops validating the instant
///     the token store rotates — there is no grace window in which a
///     stolen install token still pairs.
/// </summary>
public class Phase8SecurityTests
{
    // ---------- Token theft: pairing token is not a session ----------

    [Fact]
    public void PairingToken_ValidatesForPairing_ButIsNeverASession()
    {
        using var dir = new TempDir();
        var tokens = new AgentTokenStore(dir.Root);
        var sessions = new AgentSessionStore();
        string session = sessions.Issue();

        // The pairing token is genuine for its one purpose...
        Assert.True(tokens.Validate(tokens.Current));
        // ...but presented as a session bearer it is worthless, even
        // while a real session exists in the store.
        Assert.False(sessions.Validate(tokens.Current));
        Assert.True(sessions.Validate(session));
    }

    [Fact]
    public void RotatedPairingToken_OldValueStopsValidatingImmediately()
    {
        using var dir = new TempDir();
        var tokens = new AgentTokenStore(dir.Root);
        string stolen = tokens.Current;
        Assert.True(tokens.Validate(stolen));

        tokens.Rotate();

        Assert.False(tokens.Validate(stolen));
        Assert.NotEqual(stolen, tokens.Current);
        Assert.True(tokens.Validate(tokens.Current));
    }

    [Fact]
    public void StolenSession_AfterBulkRevocation_IsRefused()
    {
        var sessions = new AgentSessionStore();
        string stolen = sessions.Issue();
        Assert.True(sessions.Validate(stolen));

        // Token rotation, the kill switch and listener stop all revoke
        // in bulk (ServiceCore / IpcServer handlers); a session captured
        // before that moment must be dead afterwards.
        sessions.RevokeAll();

        Assert.False(sessions.Validate(stolen));
        Assert.Equal(0, sessions.ActiveCount);
    }

    [Fact]
    public void SessionValidation_RejectsNearMissAndGarbage()
    {
        var sessions = new AgentSessionStore();
        string token = sessions.Issue();

        // One flipped hex character — the classic near-miss a thief or a
        // fuzzing client would present.
        char last = token[token.Length - 1];
        string nearMiss = token.Substring(0, token.Length - 1) + (last == '0' ? '1' : '0');
        Assert.False(sessions.Validate(nearMiss));
        Assert.False(sessions.Validate(null));
        Assert.False(sessions.Validate(""));
        Assert.False(sessions.Validate("not-a-token"));
        Assert.False(sessions.Validate(token.Substring(0, 32))); // truncated
        Assert.True(sessions.Validate(token)); // the real one still works
    }

    [Fact]
    public void SessionExpiry_IsRecorded_AndBoundedAt24Hours()
    {
        var sessions = new AgentSessionStore();
        string token = sessions.Issue();
        DateTimeOffset before = DateTimeOffset.UtcNow;

        DateTimeOffset? expiry = sessions.ExpiryOf(token);

        Assert.NotNull(expiry);
        Assert.True(expiry!.Value > before);
        Assert.True(expiry.Value <= before.AddHours(24).AddSeconds(5));
        Assert.Null(sessions.ExpiryOf("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    }
}
