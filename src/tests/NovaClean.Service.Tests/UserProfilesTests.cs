using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// §10 proof: "multiple user profiles monitored correctly" (P1-003) —
/// the honest, weakest-link version that can be asserted without fixture
/// user accounts: enumeration must NEVER return the LocalSystem profile
/// or anything rooted under the Windows directory (the v0.1.x fault was
/// watching C:\Windows\System32\config\systemprofile and calling it the
/// user's folders), must never return the SYSTEM/LocalService/
/// NetworkService pseudo-profiles, and on a real Windows machine (the CI
/// runner) it must find at least one real profile. UserProfiles exposes
/// no pure SID-filter helper, so the filter is tested through Enumerate()
/// itself.
/// </summary>
public class UserProfilesTests
{
    [Fact]
    public void Enumerate_NeverReturnsWindowsRootedOrSystemProfiles()
    {
        var profiles = UserProfiles.Enumerate();
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string systemProfile = Path.Combine(windowsDir, "System32", "config", "systemprofile");

        foreach (var profile in profiles)
        {
            Assert.False(profile.ProfileRoot.StartsWith(windowsDir, StringComparison.OrdinalIgnoreCase),
                "profile rooted under the Windows directory: " + profile.ProfileRoot);
            Assert.False(profile.ProfileRoot.StartsWith(systemProfile, StringComparison.OrdinalIgnoreCase),
                "the LocalSystem systemprofile must never be enumerated: " + profile.ProfileRoot);
            Assert.NotEqual("S-1-5-18", profile.Sid); // LocalSystem
            Assert.NotEqual("S-1-5-19", profile.Sid); // LocalService
            Assert.NotEqual("S-1-5-20", profile.Sid); // NetworkService
        }
    }

    [Fact]
    public void Enumerate_OnWindows_FindsAtLeastOneRealProfile()
    {
        // The Windows CI runner always has at least the runner user
        // profile in the registry ProfileList. (Off Windows, enumeration
        // honestly returns empty and there is nothing to assert.)
        if (!OperatingSystem.IsWindows()) return;
        Assert.NotEmpty(UserProfiles.Enumerate());
    }
}
