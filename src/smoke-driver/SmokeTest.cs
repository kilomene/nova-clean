using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using NovaClean.Desktop;
using NovaClean.Desktop.ViewModels;
using NovaClean.Desktop.Views;
using NovaClean.Ipc;

namespace NovaClean.SmokeDriver;

/// <summary>
/// CI smoke driver (`NovaClean.SmokeDriver.exe`, test-only — P1-028; the shipped NovaClean.exe contains no smoke mode), added in v0.1.2 after
/// the owner installed v0.1.1 and found — on his own PC — that the desktop
/// was denied access to the service pipe, one screen crashed on a binding,
/// and the layout overflowed his 1366×768 screen. The v0.1.1 gate only
/// proved the process stayed alive; this mode proves the app actually WORKS:
///
///   1. IPC liveness: health through the SAME NovaCleanIpcClient the UI uses.
///   2. EVERY one of the 9 screens is really loaded (view + view model,
///      against the live service) — a binding fault fires here, not on the
///      owner's machine.
///   3. Layout: at 1366×768, no element may extend past the view's client
///      area horizontally, nor vertically outside a scroll region; the
///      sidebar's 9 glass icons must share one size, one left edge and an
///      even vertical rhythm.
///   4. A real end-to-end scan (custom scan of a fixture folder containing a
///      clean file and an EICAR file) through the full IPC stack.
///   5. A real quarantine: an EICAR file dropped into a folder the service's
///      user-mode monitor actually watches must be quarantined by the
///      monitor itself — the Quarantine screen then shows a real item.
///   6. A full-window screenshot of every screen (PrintWindow with
///      PW_RENDERFULLCONTENT into a GDI bitmap via raw user32/gdi32
///      P/Invoke — deliberately no System.Drawing, which a WPF-only
///      project does not reference — with a screen BitBlt fallback),
///      each verified non-blank by pixel variance — the owner's
///      design-review evidence.
///
/// Everything is reported as structured JSON (default:
/// %ProgramData%\NovaClean\logs\smoke-result.json). Exit code 0 only when
/// every check passed. This mode reports REAL state through the REAL UI
/// paths; it fabricates nothing.
/// </summary>
public static class SmokeTest
{
    private const string Eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    public sealed class ViewResult
    {
        public string Name { get; set; } = "";
        public bool Loaded { get; set; }
        public string? Error { get; set; }
        public bool LayoutOk { get; set; }
        public string? LayoutError { get; set; }
    }

    public sealed class ShotResult
    {
        public string Screen { get; set; } = "";
        public string File { get; set; } = "";
        public long Bytes { get; set; }
        public int DistinctColors { get; set; }
        public string Method { get; set; } = "";
        public bool Ok { get; set; }
    }

    public sealed class SmokeResult
    {
        public string AppVersion { get; set; } = "";
        public bool ServiceConnected { get; set; }
        public string? HealthServiceState { get; set; }
        public bool HealthEngineAvailable { get; set; }
        /// <summary>Phase 2 gate evidence: the definitions version + state + rule count the SERVICE reports from the engine-verified package.</summary>
        public string? DefinitionsVersion { get; set; }
        public string? DefinitionsStatus { get; set; }
        public int DefinitionRuleCount { get; set; }
        public string? WatchedFolder { get; set; }
        public List<ViewResult> Views { get; } = new List<ViewResult>();
        public bool SidebarOk { get; set; }
        public string? SidebarError { get; set; }
        public bool ScanPerformed { get; set; }
        public string? ScanState { get; set; }
        public long ScanFilesScanned { get; set; }
        public int ScanDetections { get; set; }
        public bool EicarDetected { get; set; }
        public bool ScanRunningCapturedMidScan { get; set; }
        public bool QuarantineSeeded { get; set; }
        public bool QuarantineItemPresent { get; set; }
        // ---- Phase 3: full-system scanner proofs ----
        public bool Phase3Performed { get; set; }
        public string? P3ScanState { get; set; }
        public string? P3FinalStatus { get; set; }
        public long P3FilesDiscovered { get; set; }
        public long P3DirectoriesSkippedReparse { get; set; }
        public long P3StreamsDiscovered { get; set; }
        public long P3FilesInaccessible { get; set; }
        public bool P3EicarDetected { get; set; }
        public bool P3StreamDetection { get; set; }
        public bool P3FixtureOk { get; set; }
        public int P3ProcessCount { get; set; }
        public bool P3ProcessLabelOk { get; set; }
        public bool P3ProcessOk { get; set; }
        public int P3FullScanVolumesDiscovered { get; set; }
        public long P3FullScanFilesTotal { get; set; }
        public string? P3FullScanCancelState { get; set; }
        public bool P3FullScanCancelOk { get; set; }
        // ---- Phase 4: real-time protection proofs ----
        public bool Phase4Performed { get; set; }
        public bool P4IncidentDetected { get; set; }
        public int P4IncidentScore { get; set; }
        public int P4FilesCreated { get; set; }
        public int P4FilesAccounted { get; set; }
        public bool P4NoDeletionOk { get; set; }
        public bool P4ReconcileOk { get; set; }
        public long P4ReconciledCount { get; set; }
        public bool P4UsbListOk { get; set; }
        public int P4UsbVolumes { get; set; }
        public string? P4SelfProtectionStatus { get; set; }
        public bool P4SelfProtectionOk { get; set; }
        // ---- Phase 5: recovery & trusted remediation proofs ----
        public bool Phase5Performed { get; set; }
        public bool P5RecoveryVerifyOk { get; set; }
        public bool P5TamperRefused { get; set; }
        public int P5LivePlanActions { get; set; }
        public string? P5LivePlanActionTypes { get; set; }
        public bool P5LiveDetected { get; set; }
        public bool P5LiveRunAttributed { get; set; }
        public bool P5LiveFileGone { get; set; }
        public bool P5LiveRunGone { get; set; }
        public bool P5LiveTaskGone { get; set; }
        public string? P5OfflinePendingPlanActionTypes { get; set; }
        public int P5OfflinePendingBootActions { get; set; }
        public string? P5LiveVerification { get; set; }
        public int P5LiveTraces { get; set; }
        public bool P5LiveOk { get; set; }
        public bool P5RollbackOk { get; set; }
        public string? P5OfflineVerification { get; set; }
        public int P5OfflineTraces { get; set; }
        public bool P5OfflineOk { get; set; }
        public string? P5OfflinePendingVerification { get; set; }
        public bool P5OfflinePendingOk { get; set; }
        // ---- Phase 6: offline installer & release engineering proofs ----
        public bool Phase6Performed { get; set; }
        /// <summary>The Updates screen's online-intelligence line, read from the real view model against the live service.</summary>
        public string? P6OnlineIntelligenceText { get; set; }
        public bool P6OnlineIntelligenceOk { get; set; }
        /// <summary>The bundled cloudflared component is installed (exe + manifest) and the installed bytes match the manifest.</summary>
        public bool P6CloudflaredInstalled { get; set; }
        /// <summary>The service accepted the genuine bundled cloudflared (verification passed; the supervisor started it).</summary>
        public bool P6CloudflaredGenuineAccepted { get; set; }
        public string? P6TunnelGenuineStates { get; set; }
        /// <summary>A byte-tampered copy of the installed cloudflared was REFUSED by the service with a SHA-256 mismatch.</summary>
        public bool P6CloudflaredTamperRefused { get; set; }
        public string? P6TunnelTamperDetail { get; set; }
        // ---- Phase 7: online intelligence, tunnel vocabulary, autonomous agent proofs ----
        public bool Phase7Performed { get; set; }
        /// <summary>Scripted agent session over the REAL localhost API: pair, scan start, scan status, investigate, plan propose, report — all answered 200 with the operation id echoed.</summary>
        public bool P7AgentSessionOk { get; set; }
        public string? P7SessionDetail { get; set; }
        /// <summary>Executing the proposed plan WITHOUT owner consent was refused (403, approval gate closed).</summary>
        public bool P7UnapprovedRefused { get; set; }
        /// <summary>An out-of-set command was refused (404) and a direct quarantine delete was refused (403).</summary>
        public bool P7OutOfSetRefused { get; set; }
        /// <summary>The audit log (read back over IPC) contains every scripted operation under its operation id, session operations carrying identity + permission level.</summary>
        public bool P7AuditComplete { get; set; }
        /// <summary>A tampered definitions package served by the loopback mock source was rejected by the engine.</summary>
        public bool P7UpdateTamperedRejected { get; set; }
        /// <summary>The genuine seed package (counter equal to the active counter) served online was rejected as a downgrade/replay (StaleCounter).</summary>
        public bool P7UpdateDowngradeRejected { get; set; }
        /// <summary>With the mock source down, the check reported update-server-unavailable and the active definitions version did not move.</summary>
        public bool P7UpdateServerDownOk { get; set; }
        public string? P7UpdateDetail { get; set; }
        /// <summary>Tunnel state vocabulary (v0.9.1 shape): "disabled" with the tunnel off; with it on and the installer-staged fixture config present, the supervisor ENGAGES and its detail never claims the config is missing.</summary>
        public bool P7TunnelVocabularyOk { get; set; }
        public string? P7TunnelStates { get; set; }
        // ---- v0.9.1 owner-context sections (SMOKE 5.5/6) ----
        /// <summary>The installer-staged fixture tunnel files were read by the service: config.yml exists in the data dir tunnel folder and the tunnel detail does not claim it is missing.</summary>
        public bool TunnelFixtureRead { get; set; }
        public string TunnelFixtureDetail { get; set; } = "";
        /// <summary>Owner settings batch set via IPC and confirmed by an immediate read-back (set phase).</summary>
        public bool OwnerSettingsSetOk { get; set; }
        /// <summary>After a service restart, the owner settings batch still reads back exactly (verify phase) — the settings persistence proof.</summary>
        public bool OwnerSettingsVerifiedOk { get; set; }
        public string OwnerSettingsDetail { get; set; } = "";
        /// <summary>A real Quick Scan through IPC in the owner context completed and the planted EICAR was detected (by the scan, or by the real-time monitor an instant earlier — OwnerScanViaMonitor says which).</summary>
        public bool OwnerScanOk { get; set; }
        public int OwnerScanDetections { get; set; }
        public bool OwnerScanViaMonitor { get; set; }
        /// <summary>The service checked the online definitions source BY ITSELF after the restart (the loopback mock was fetched with no manual updates.check call, and the service's event log carries the auto-check line).</summary>
        public bool OwnerAutoCheckOk { get; set; }
        public string OwnerAutoCheckDetail { get; set; } = "";
        // ---- v0.9.2 upgrade-shaped file-wound section (SMOKE 5.6/6) ----
        /// <summary>The agent token store's health as reported by the service's agent status (populated in --agent-session-only runs, where agent status is fetched): after the v0.9.2 startup file healing this must be true even when agent-token.txt was wounded with an owner-only DACL before the restart.</summary>
        public bool? TokenStoreHealthy { get; set; }
        /// <summary>The token store's reported error while unhealthy (null when healthy).</summary>
        public string? TokenStoreError { get; set; }
        // ---- Phase 8: release-qualification security proofs ----
        public bool Phase8Performed { get; set; }
        /// <summary>An unknown command sent over the real IPC pipe was refused with errorCode unknown_command (dispatch fails closed).</summary>
        public bool P8IpcUnknownCommandRefused { get; set; }
        /// <summary>The install (pairing) token presented directly as an Agent API session bearer was refused 401 — it authenticates pairing only.</summary>
        public bool P8PairingTokenNotSession { get; set; }
        /// <summary>A garbage bearer token was refused 401, and a genuinely paired session answered 200 (theft tests are meaningful only if the real session works).</summary>
        public bool P8SessionSanityOk { get; set; }
        /// <summary>Token theft scenario: after the owner rotated the install token over IPC, the previously paired ("stolen") session was refused 401 and the old pairing token could no longer pair.</summary>
        public bool P8StolenSessionRevoked { get; set; }
        /// <summary>Consent replay over the wire: a consented plan executed once (200); executing the SAME plan again was refused, as was executing a fabricated plan id.</summary>
        public bool P8ConsentReplayRefused { get; set; }
        /// <summary>Quarantine tampering on the installed product: one flipped byte in a stored quarantine object made IPC restore refuse with an integrity error; nothing was restored and the item was kept.</summary>
        public bool P8QuarantineTamperRefused { get; set; }
        /// <summary>Service crash recovery: the service process was killed ungracefully (taskkill /F equivalent); the SCM failure actions restarted it and it answered IPC health again with the monitor running.</summary>
        public bool P8CrashRecovered { get; set; }
        /// <summary>An EICAR file planted in the watched folder while the service was dead was quarantined by the post-crash reconciliation sweep, and the reconciled counter moved.</summary>
        public bool P8CrashReconciled { get; set; }
        public string? P8Detail { get; set; }
        public List<ShotResult> Screenshots { get; } = new List<ShotResult>();
        public bool CrashLogPresent { get; set; }
        public double WindowWidth { get; set; }
        public double WindowHeight { get; set; }
        public List<string> Errors { get; } = new List<string>();
        public bool Passed { get; set; }
    }

    private static string _progressPath = "";

    /// <summary>Append one timestamped breadcrumb to smoke-progress.log next
    /// to the result file. The third CI attempt ran the full 600s step
    /// budget without finishing and left no trace of where it spent the
    /// time; these breadcrumbs make any future stall diagnosable from the
    /// uploaded evidence alone. Never throws.</summary>
    private static void Progress(string stage)
    {
        try
        {
            if (_progressPath.Length == 0) return;
            File.AppendAllText(_progressPath,
                DateTimeOffset.Now.ToString("HH:mm:ss.fff") + " " + stage + "\n");
        }
        catch (Exception) { /* breadcrumbs must never take the run down */ }
    }

    public static async Task<int> RunAsync(string[] args)
    {
        var result = new SmokeResult
        {
            AppVersion = typeof(SmokeTest).Assembly.GetName().Version?.ToString() ?? ""
        };
        string outPath = ArgValue(args, "--smoke-out") ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "NovaClean", "logs", "smoke-result.json");
        string? outDir = Path.GetDirectoryName(outPath);
        _progressPath = outDir != null ? Path.Combine(outDir, "smoke-progress.log") : "";
        try { if (_progressPath.Length > 0) File.WriteAllText(_progressPath, ""); } catch (Exception) { }
        Progress("run started");
        string? scanDir = ArgValue(args, "--smoke-scan-dir");
        string? phase3Dir = ArgValue(args, "--smoke-phase3-dir");
        string? phase5Root = ArgValue(args, "--smoke-phase5-root");
        string? shotsDir = ArgValue(args, "--smoke-screenshots");
        var client = AppServices.Client;

        // Preliminary result, written BEFORE anything risky: if the process
        // dies hard later (the first CI attempt vanished without a trace),
        // this file still exists and says so, and the workflow uploads it.
        result.Errors.Add("smoke run started; this preliminary result is overwritten on completion — if you are reading it, the app died before finishing");
        WriteResult(outPath, result);
        result.Errors.Clear();

        // v0.9.1 gate support: --agent-session-only re-runs ONLY the
        // Phase 7 scripted agent session (no window, no screenshots) so
        // the release gate can re-prove the listener + session in the
        // owner-install context (data directories owned by the
        // interactive admin user) after a service restart, without
        // repeating the whole UI smoke flow.
        if (args.Contains("--agent-session-only"))
            return await RunAgentSessionOnlyAsync(result, outPath, client, ArgValue(args, "--owner-phase") ?? "");

        try
        {
            // ---- 1. IPC liveness (the v0.1.1 pipe-ACL fault dies here) ----
            HealthResult? health = null;
            try
            {
                health = await client.HealthAsync();
                Progress("health ok: state=" + health.ServiceState + " engine=" + health.EngineAvailable);
                result.ServiceConnected = true;
                result.HealthServiceState = health.ServiceState;
                result.HealthEngineAvailable = health.EngineAvailable;
                result.DefinitionsVersion = health.DefinitionsVersion;
                result.DefinitionsStatus = health.DefinitionsStatus;
                result.DefinitionRuleCount = health.DefinitionRuleCount;
            }
            catch (Exception ex)
            {
                result.Errors.Add("health via IPC failed: " + ex.GetType().Name + ": " + ex.Message);
            }

            // ---- 2. The real shell at the owner's screen size ----
            var window = new MainWindow
            {
                Width = 1366,
                Height = 768,
                WindowStartupLocation = WindowStartupLocation.Manual,
                Left = 0,
                Top = 0
            };
            window.Show();
            Progress("window shown");
            await Task.Delay(700);
            result.WindowWidth = window.ActualWidth;
            result.WindowHeight = window.ActualHeight;
            var mainVm = (MainViewModel)window.DataContext;

            // ---- 5a. Seed quarantine through the REAL monitor path, early,
            // so the service has time to detect + quarantine while we work.
            if (health != null && health.Monitor.WatchedFolders.Length > 0)
            {
                string folder = health.Monitor.WatchedFolders[0];
                result.WatchedFolder = folder;
                try
                {
                    File.WriteAllText(Path.Combine(folder, "eicar-quarantine-test.com"), Eicar);
                    result.QuarantineSeeded = true;
                }
                catch (Exception ex)
                {
                    result.Errors.Add("quarantine seed write failed: " + ex.Message);
                }
            }
            else if (health != null)
            {
                result.Errors.Add("service monitor reports no watched folders; quarantine cannot be exercised.");
            }

            // ---- Phase 3a. Fixture scan: the workflow planted a tree with
            // hidden/system files, a Unicode name, a junction loop, an
            // ADS-carrying file and a nested EICAR. The driver adds a file
            // it holds locked for the whole scan. The service's Full Scan
            // machinery (walker + coverage) must discover everything,
            // refuse the loop, report the locked file inaccessible, scan
            // the stream, and end with an honest non-"completed" status.
            // Runs BEFORE the Scan Center capture so the screenshot shows
            // this scan's real coverage report.
            if (phase3Dir != null)
            {
                result.Phase3Performed = true;
                try
                {
                    int expectedFiles = CountFixtureFiles(phase3Dir);
                    string lockedPath = Path.Combine(phase3Dir, "locked.bin");
                    File.WriteAllText(lockedPath, "held open by the smoke driver during the scan");
                    expectedFiles += 1;
                    using var hold = new FileStream(lockedPath, FileMode.Open, FileAccess.Read, FileShare.None);
                    await client.StartScanAsync("custom", new[] { phase3Dir });
                    Progress("phase3 fixture scan started; expected files=" + expectedFiles);
                    var p3Deadline = DateTime.UtcNow.AddSeconds(180);
                    ScanStatusResult? p3Final = null;
                    while (DateTime.UtcNow < p3Deadline)
                    {
                        p3Final = await client.ScanStatusAsync();
                        if (p3Final.State != "running") break;
                        await Task.Delay(500);
                    }
                    Progress("phase3 fixture scan done: state=" + (p3Final?.State ?? "null"));
                    if (p3Final != null)
                    {
                        result.P3ScanState = p3Final.State;
                        result.P3EicarDetected = p3Final.Detections.Any(d =>
                            d.Path.IndexOf("eicar", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            d.Name.IndexOf("EICAR", StringComparison.OrdinalIgnoreCase) >= 0);
                        result.P3StreamDetection = p3Final.Detections.Any(d =>
                            d.Path.IndexOf(":payload", StringComparison.OrdinalIgnoreCase) >= 0);
                        var cov = p3Final.Coverage;
                        if (cov != null)
                        {
                            result.P3FinalStatus = cov.FinalStatus;
                            result.P3FilesDiscovered = cov.FilesDiscovered;
                            result.P3DirectoriesSkippedReparse = cov.DirectoriesSkippedReparse;
                            result.P3StreamsDiscovered = cov.StreamsDiscovered;
                            result.P3FilesInaccessible = cov.FilesInaccessible;
                            result.P3FixtureOk =
                                p3Final.State == "completed-with-errors" &&
                                cov.FilesDiscovered >= expectedFiles &&
                                cov.DirectoriesSkippedReparse >= 1 &&
                                cov.StreamsDiscovered >= 1 &&
                                cov.FilesInaccessible >= 1 &&
                                cov.ThreatsDetected >= 2 &&
                                result.P3EicarDetected &&
                                result.P3StreamDetection &&
                                cov.FinalStatus == "Threats detected";
                        }
                        else
                        {
                            result.Errors.Add("phase3: scan status carried no coverage report.");
                        }
                    }
                }
                catch (Exception ex)
                {
                    result.Errors.Add("phase3 fixture scan failed: " + ex.GetType().Name + ": " + ex.Message);
                }

                // ---- Phase 3b. Process inspection: separate + labelled ----
                try
                {
                    var insp = await client.ProcessInspectAsync(start: true);
                    var inspDeadline = DateTime.UtcNow.AddSeconds(90);
                    while (insp.State == "running" && DateTime.UtcNow < inspDeadline)
                    {
                        await Task.Delay(500);
                        insp = await client.ProcessInspectAsync(start: false);
                    }
                    result.P3ProcessCount = insp.Processes.Length;
                    result.P3ProcessLabelOk = insp.Label.IndexOf("NOT a memory scan", StringComparison.Ordinal) >= 0;
                    result.P3ProcessOk = insp.State == "completed" &&
                        insp.Processes.Length >= 1 &&
                        insp.Processes.Any(p => p.Sha256 != null && p.Sha256.Length == 64) &&
                        result.P3ProcessLabelOk;
                    Progress("phase3 process inspection done: state=" + insp.State + " processes=" + insp.Processes.Length);
                }
                catch (Exception ex)
                {
                    result.Errors.Add("phase3 process inspection failed: " + ex.GetType().Name + ": " + ex.Message);
                }
            }

            // ---- Screens that need no scan state ----
            await CaptureScreen(result, window, mainVm, "Dashboard", shotsDir, "dashboard.png");
            await CaptureScreen(result, window, mainVm, "ScanCenter", shotsDir, "scan-center.png");

            // ---- 4. Real end-to-end scan + the Scan Running screen mid-scan ----
            if (scanDir != null)
            {
                result.ScanPerformed = true;
                try
                {
                    await client.StartScanAsync("custom", new[] { scanDir });
                    Progress("scan started");
                }
                catch (Exception ex)
                {
                    result.Errors.Add("scan.start failed: " + ex.Message);
                }
                mainVm.Navigate("ScanRunning");
                await Task.Delay(400);
                // Wait until the scan is genuinely underway, then refresh the
                // view model so the screenshot shows real mid-scan progress.
                bool midScan = false;
                var scanDeadline = DateTime.UtcNow.AddSeconds(60);
                while (DateTime.UtcNow < scanDeadline)
                {
                    var st = await client.ScanStatusAsync();
                    if (st.State == "running" && st.FilesScanned > 0) { midScan = true; break; }
                    if (st.State != "running") break;
                    await Task.Delay(300);
                }
                result.ScanRunningCapturedMidScan = midScan;
                Progress("mid-scan wait done: midScan=" + midScan);
                await RefreshCurrentViewModel(mainVm);
                await Task.Delay(300);
                AddViewCheck(result, window, mainVm, "ScanRunning");
                if (shotsDir != null)
                    result.Screenshots.Add(CaptureWindow(window, "ScanRunning", Path.Combine(shotsDir, "scan-running.png")));
                // Poll to completion for the scan assertions.
                var deadline = DateTime.UtcNow.AddSeconds(240);
                ScanStatusResult? final = null;
                while (DateTime.UtcNow < deadline)
                {
                    final = await client.ScanStatusAsync();
                    if (final.State != "running") break;
                    await Task.Delay(1000);
                }
                Progress("scan poll done: state=" + (final?.State ?? "null"));
                if (final != null)
                {
                    result.ScanState = final.State;
                    result.ScanFilesScanned = final.FilesScanned;
                    result.ScanDetections = final.Detections.Length;
                    result.EicarDetected = final.Detections.Any(d =>
                        d.Path.IndexOf("eicar", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        d.Name.IndexOf("EICAR", StringComparison.OrdinalIgnoreCase) >= 0);
                }
            }
            else
            {
                await CaptureScreen(result, window, mainVm, "ScanRunning", shotsDir, "scan-running.png");
            }

            Progress("scan-running screen done");
            await CaptureScreen(result, window, mainVm, "Threats", shotsDir, "threats.png");

            // ---- 5b. Quarantine: the seeded EICAR must be there by now ----
            if (result.QuarantineSeeded)
            {
                var deadline = DateTime.UtcNow.AddSeconds(90);
                while (DateTime.UtcNow < deadline && !result.QuarantineItemPresent)
                {
                    try
                    {
                        var list = await client.QuarantineListAsync();
                        result.QuarantineItemPresent = list.Items.Any(i =>
                            i.OriginalPath.IndexOf("eicar-quarantine-test", StringComparison.OrdinalIgnoreCase) >= 0);
                    }
                    catch (Exception ex)
                    {
                        result.Errors.Add("quarantine.list failed: " + ex.Message);
                        break;
                    }
                    if (!result.QuarantineItemPresent) await Task.Delay(2000);
                }
            }
            Progress("quarantine poll done: present=" + result.QuarantineItemPresent);
            await CaptureScreen(result, window, mainVm, "Quarantine", shotsDir, "quarantine.png");

            // ---- Phase 4a. Ransomware simulation (harmless fixtures):
            // 30 ordinary documents in the watched folder are rewritten
            // with random (high-entropy) bytes and mass-renamed with a
            // ransom extension. The multi-signal guard must record an
            // incident and contain it by QUARANTINE ONLY — afterwards
            // every created file must still exist, on disk or in
            // quarantine; a single file permanently deleted fails here.
            // Runs BEFORE the Protection capture so the screenshot shows
            // the real incident.
            if (result.WatchedFolder != null)
            {
                result.Phase4Performed = true;
                result.P4SelfProtectionStatus = health?.SelfProtection.Status;
                result.P4SelfProtectionOk = result.P4SelfProtectionStatus == "ok"
                    || result.P4SelfProtectionStatus == "baseline-created";
                try
                {
                    await RunPhase4Burst(result, client, result.WatchedFolder);
                }
                catch (Exception ex)
                {
                    result.Errors.Add("phase4 burst simulation failed: " + ex.GetType().Name + ": " + ex.Message);
                }
                Progress("phase4 burst done: incident=" + result.P4IncidentDetected +
                    " accounted=" + result.P4FilesAccounted + "/" + result.P4FilesCreated);
            }

            // ---- Phase 5. Recovery & trusted remediation: the workflow
            // planted a live persistence chain (EICAR payload + HKCU Run
            // value + scheduled task [+ Defender exclusion where allowed]),
            // an offline target A (payload + task XML + startup file) and
            // an offline target B (payload + real registry hives carrying
            // a Run entry and a service). This section runs the REAL
            // product path — scan, investigate, plan, owner consent via
            // the same IPC the UI uses, execute, verify — then rolls the
            // live execution back. The recovery CLI must verify its
            // components on the installed tree and REFUSE a tampered copy.
            // Runs BEFORE the Protection capture so the screenshot shows
            // the real post-remediation recovery state.
            if (phase5Root != null)
            {
                result.Phase5Performed = true;
                try
                {
                    await RunPhase5(result, client, phase5Root);
                }
                catch (Exception ex)
                {
                    result.Errors.Add("phase5 section failed: " + ex.GetType().Name + ": " + ex.Message);
                }
                Progress("phase5 done: live=" + result.P5LiveOk + " rollback=" + result.P5RollbackOk +
                    " offline=" + result.P5OfflineOk + " pending=" + result.P5OfflinePendingOk +
                    " verifyCli=" + result.P5RecoveryVerifyOk + " tamperRefused=" + result.P5TamperRefused);
            }

            await CaptureScreen(result, window, mainVm, "Protection", shotsDir, "protection.png");
            await CaptureScreen(result, window, mainVm, "Updates", shotsDir, "updates.png");

            // ---- Phase 6a. Offline first start, stated honestly: with
            // the service live, the Updates screen must show the
            // online-intelligence state as UNAVAILABLE-in-this-build —
            // plainly, and NOT as an error — while local protection is
            // fully active. Read from the real view model the capture
            // just loaded. (The workflow additionally runs this entire
            // gate with outbound network blocked for the product's
            // executables; see the OFFLINE steps in release.yml.)
            result.Phase6Performed = true;
            try
            {
                if (mainVm.CurrentScreen is UserControl updatesView && updatesView.DataContext is UpdatesViewModel updatesVm)
                {
                    result.P6OnlineIntelligenceText = updatesVm.OnlineIntelligence;
                    result.P6OnlineIntelligenceOk =
                        updatesVm.ServiceState == "Online" &&
                        updatesVm.OnlineIntelligence.Contains("Not configured") &&
                        updatesVm.OnlineIntelligence.Contains("not an error");
                }
                else
                {
                    result.Errors.Add("phase6: the Updates view model was not the current screen after its capture");
                }
            }
            catch (Exception ex)
            {
                result.Errors.Add("phase6 online-intelligence check failed: " + ex.GetType().Name + ": " + ex.Message);
            }
            Progress("phase6 online-intelligence: ok=" + result.P6OnlineIntelligenceOk);

            await CaptureScreen(result, window, mainVm, "Settings", shotsDir, "settings.png");
            await CaptureScreen(result, window, mainVm, "AgentAccess", shotsDir, "agent-access.png");

            Progress("all screens captured");

            // ---- Phase 3c. Full Scan really starts from the volume roots:
            // start one, prove it enumerates a real machine (files total
            // well beyond any fixture), then cancel it and prove the
            // cancelled terminal state + a checkpoint-backed coverage
            // report with at least one discovered volume.
            if (result.Phase3Performed)
            {
                try
                {
                    await client.StartScanAsync("full", null);
                    Progress("phase3 full scan started");
                    // Enumerating whole volumes takes minutes on a real
                    // machine; totals are published per volume as each
                    // root's enumeration completes. Wait for the first
                    // volume's total to land (or the scan to end).
                    var fsDeadline = DateTime.UtcNow.AddSeconds(420);
                    ScanStatusResult? fsStatus = null;
                    long maxTotal = 0;
                    while (DateTime.UtcNow < fsDeadline)
                    {
                        fsStatus = await client.ScanStatusAsync();
                        if (fsStatus.FilesTotal > maxTotal) maxTotal = fsStatus.FilesTotal;
                        if (fsStatus.State != "running") break;
                        if (fsStatus.FilesTotal > 1000) break;
                        await Task.Delay(500);
                    }
                    result.P3FullScanFilesTotal = maxTotal;
                    if (fsStatus != null && fsStatus.State == "running")
                    {
                        await client.CancelScanAsync();
                        var cancelDeadline = DateTime.UtcNow.AddSeconds(90);
                        while (DateTime.UtcNow < cancelDeadline)
                        {
                            fsStatus = await client.ScanStatusAsync();
                            if (fsStatus.State != "running") break;
                            await Task.Delay(500);
                        }
                    }
                    result.P3FullScanCancelState = fsStatus?.State;
                    result.P3FullScanVolumesDiscovered = fsStatus?.Coverage?.VolumesDiscovered ?? 0;
                    result.P3FullScanCancelOk =
                        result.P3FullScanFilesTotal > 1000 &&
                        result.P3FullScanCancelState == "cancelled" &&
                        result.P3FullScanVolumesDiscovered >= 1 &&
                        fsStatus?.Coverage?.FinalStatus == "Full scan cancelled";
                    Progress("phase3 full scan done: total=" + result.P3FullScanFilesTotal +
                        " state=" + result.P3FullScanCancelState + " volumes=" + result.P3FullScanVolumesDiscovered);
                }
                catch (Exception ex)
                {
                    result.Errors.Add("phase3 full scan failed: " + ex.GetType().Name + ": " + ex.Message);
                }
            }

            // ---- Phase 4b. Downtime reconciliation: stop the service,
            // plant an EICAR file in the watched folder (no watcher can
            // see it — the service is stopped), start the service, and
            // prove the start-up reconciliation sweep recovers the file
            // LATE: it must be quarantined and the reconciled counter
            // must have moved. Also proves usb.list answers honestly on
            // a machine with no removable media.
            if (result.Phase4Performed && result.WatchedFolder != null)
            {
                try
                {
                    await RunPhase4Restart(result, client, result.WatchedFolder);
                }
                catch (Exception ex)
                {
                    result.Errors.Add("phase4 restart reconciliation failed: " + ex.GetType().Name + ": " + ex.Message);
                }
                Progress("phase4 restart done: reconcileOk=" + result.P4ReconcileOk +
                    " reconciled=" + result.P4ReconciledCount + " usbOk=" + result.P4UsbListOk);
            }

            // ---- Phase 6b. The bundled cloudflared component, exercised
            // through the REAL service: the installed copy (hash-matched
            // to its installed manifest) must be ACCEPTED by the tunnel
            // supervisor's pre-launch verification, and a byte-tampered
            // copy must be REFUSED with a SHA-256 mismatch. Runs after
            // every screenshot so the Agent Access screen keeps its
            // default state in the owner's evidence; all fixture state
            // is removed again before this section returns.
            try
            {
                await RunPhase6Tunnel(result, client);
            }
            catch (Exception ex)
            {
                result.Errors.Add("phase6 tunnel exercise failed: " + ex.GetType().Name + ": " + ex.Message);
            }
            Progress("phase6 tunnel: installed=" + result.P6CloudflaredInstalled +
                " genuine=" + result.P6CloudflaredGenuineAccepted +
                " tamperRefused=" + result.P6CloudflaredTamperRefused);

            // ---- Phase 7. Online definitions channel + autonomous
            // agent session + tunnel vocabulary, all against the real
            // installed service. Runs last: it enables Agent Access and
            // points the update source at a loopback mock, and restores
            // every setting it touched before returning.
            try
            {
                await RunPhase7(result, client);
            }
            catch (Exception ex)
            {
                result.Errors.Add("phase7 section failed: " + ex.GetType().Name + ": " + ex.Message);
            }
            Progress("phase7: session=" + result.P7AgentSessionOk +
                " unapprovedRefused=" + result.P7UnapprovedRefused +
                " outOfSetRefused=" + result.P7OutOfSetRefused +
                " audit=" + result.P7AuditComplete +
                " tampered=" + result.P7UpdateTamperedRejected +
                " downgrade=" + result.P7UpdateDowngradeRejected +
                " serverDown=" + result.P7UpdateServerDownOk +
                " tunnelVocab=" + result.P7TunnelVocabularyOk);

            // ---- Phase 8. Release-qualification security proofs against
            // the real installed product: IPC dispatch fails closed, token
            // theft + revocation, consent replay, quarantine tampering,
            // and ungraceful service-crash recovery with reconciliation.
            // Runs last of all phase sections; it kills the service on
            // purpose and only returns once the service has recovered.
            try
            {
                await RunPhase8(result, client, result.WatchedFolder, scanDir);
            }
            catch (Exception ex)
            {
                result.Errors.Add("phase8 section failed: " + ex.GetType().Name + ": " + ex.Message);
            }
            Progress("phase8: ipcUnknown=" + result.P8IpcUnknownCommandRefused +
                " pairingNotSession=" + result.P8PairingTokenNotSession +
                " stolenRevoked=" + result.P8StolenSessionRevoked +
                " replayRefused=" + result.P8ConsentReplayRefused +
                " tamperRefused=" + result.P8QuarantineTamperRefused +
                " crashRecovered=" + result.P8CrashRecovered +
                " crashReconciled=" + result.P8CrashReconciled);

            // ---- 3b. Sidebar alignment invariants ----
            CheckSidebar(result, window);

            result.CrashLogPresent = File.Exists(App.CrashLogPath);
            if (result.CrashLogPresent)
                result.Errors.Add("ui-crash.log exists after the smoke run.");
        }
        catch (Exception ex)
        {
            result.Errors.Add("smoke run aborted: " + ex);
        }

        result.Passed =
            result.ServiceConnected &&
            result.Views.Count == 9 && result.Views.All(v => v.Loaded && v.LayoutOk) &&
            result.SidebarOk &&
            (!result.ScanPerformed || (result.ScanState == "completed" && result.ScanFilesScanned >= 2 && result.EicarDetected)) &&
            (!result.Phase3Performed || (result.P3FixtureOk && result.P3ProcessOk && result.P3FullScanCancelOk)) &&
            (!result.Phase4Performed || (result.P4IncidentDetected && result.P4NoDeletionOk &&
                result.P4ReconcileOk && result.P4UsbListOk && result.P4SelfProtectionOk)) &&
            (!result.Phase5Performed || (result.P5LiveOk && result.P5RollbackOk && result.P5OfflineOk &&
                result.P5OfflinePendingOk && result.P5RecoveryVerifyOk && result.P5TamperRefused)) &&
            (!result.Phase6Performed || (result.P6OnlineIntelligenceOk && result.P6CloudflaredInstalled &&
                result.P6CloudflaredGenuineAccepted && result.P6CloudflaredTamperRefused)) &&
            (!result.Phase7Performed || (result.P7AgentSessionOk && result.P7UnapprovedRefused &&
                result.P7OutOfSetRefused && result.P7AuditComplete && result.P7UpdateTamperedRejected &&
                result.P7UpdateDowngradeRejected && result.P7UpdateServerDownOk && result.P7TunnelVocabularyOk)) &&
            (!result.Phase8Performed || (result.P8IpcUnknownCommandRefused && result.P8PairingTokenNotSession &&
                result.P8SessionSanityOk && result.P8StolenSessionRevoked && result.P8ConsentReplayRefused &&
                result.P8QuarantineTamperRefused && result.P8CrashRecovered && result.P8CrashReconciled)) &&
            (!result.QuarantineSeeded || result.QuarantineItemPresent) &&
            (shotsDir == null || (result.Screenshots.Count == 9 && result.Screenshots.All(s => s.Ok))) &&
            !result.CrashLogPresent;

        if (!WriteResult(outPath, result))
            return 3; // cannot even report — treat as infrastructure failure
        return result.Passed ? 0 : 2;
    }

    private static bool WriteResult(string outPath, SmokeResult result)
    {
        try
        {
            string? dir = Path.GetDirectoryName(outPath);
            if (dir != null) Directory.CreateDirectory(dir);
            File.WriteAllText(outPath, JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    // ---------------- Phase 7 helpers ----------------

    /// <summary>One scripted Agent API call. Returns (status, body, echoed operation id).</summary>
    private static async Task<(int Status, string Body, string OpEcho)> AgentCallAsync(
        HttpClient http, string method, string path, string? sessionToken, string? jsonBody, string operationId)
    {
        using var request = new HttpRequestMessage(new HttpMethod(method), "http://127.0.0.1:47821" + path);
        request.Headers.Add("X-Nova-Operation-Id", operationId);
        if (sessionToken != null) request.Headers.Add("Authorization", "Bearer " + sessionToken);
        if (jsonBody != null) request.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        using var response = await http.SendAsync(request);
        string body = await response.Content.ReadAsStringAsync();
        string echo = response.Headers.TryGetValues("X-Nova-Operation-Id", out var values)
            ? string.Join("", values) : "";
        return ((int)response.StatusCode, body, echo);
    }

    private static string? JsonStringField(string json, string field)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.TryGetProperty(field, out var v) && v.ValueKind == JsonValueKind.String
                ? v.GetString() : null;
        }
        catch (Exception) { return null; }
    }

    // The pairing token file holds DPAPI (LocalMachine) protected bytes on
    // Windows — the same protection the service applies (AgentGate.cs).
    // Test-only unprotect via crypt32 P/Invoke, mirroring the service.
    [StructLayout(LayoutKind.Sequential)]
    private struct SmokeDataBlob { public uint CbData; public IntPtr PbData; }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref SmokeDataBlob pDataIn, IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy, IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, out SmokeDataBlob pDataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static string? TryReadPairingToken(string dataDir)
    {
        try
        {
            string raw = File.ReadAllText(Path.Combine(dataDir, "agent-token.txt")).Trim();
            bool hex = raw.Length == 64;
            if (hex) foreach (char c in raw) if (!Uri.IsHexDigit(c)) { hex = false; break; }
            if (hex) return raw;
            byte[] protectedBytes = Convert.FromBase64String(raw);
            foreach (int flags in new[] { 0x00000004, 0 })
            {
                IntPtr inPtr = Marshal.AllocHGlobal(protectedBytes.Length);
                try
                {
                    Marshal.Copy(protectedBytes, 0, inPtr, protectedBytes.Length);
                    var inBlob = new SmokeDataBlob { CbData = (uint)protectedBytes.Length, PbData = inPtr };
                    if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, flags, out var outBlob))
                        continue;
                    try
                    {
                        var plain = new byte[outBlob.CbData];
                        Marshal.Copy(outBlob.PbData, plain, 0, plain.Length);
                        string token = Encoding.UTF8.GetString(plain).Trim();
                        if (token.Length == 64) return token;
                    }
                    finally { LocalFree(outBlob.PbData); }
                }
                finally { Marshal.FreeHGlobal(inPtr); }
            }
        }
        catch (Exception) { }
        return null;
    }

    /// <summary>
    /// The Phase 7 end-to-end proof against the REAL installed service:
    ///   A. Tunnel vocabulary: with the tunnel setting OFF the agent
    ///      status must say "disabled"; with it ON and no owner tunnel
    ///      config on the machine it must say "not-configured" — never
    ///      "connected", never a false green.
    ///   B. Online definitions: a loopback mock source serves (1) a
    ///      tampered package — the engine must reject it; (2) the genuine
    ///      bundled package, whose counter EQUALS the active counter —
    ///      the engine must reject it as a downgrade/replay
    ///      (StaleCounter); (3) nothing at all (source down) — the check
    ///      must report update-server-unavailable and the active
    ///      definitions version must not move. Manual import is untouched
    ///      (proven by every earlier phase's staged paths).
    ///   C. A scripted agent session over the real localhost API: pair
    ///      (install token), scan start (validated quick mode), scan
    ///      status, persistence investigation, remediation plan propose,
    ///      report — then the two refusals: executing the plan WITHOUT
    ///      owner consent (403) and an out-of-set command (404) plus a
    ///      direct quarantine delete (403). Finally the audit log, read
    ///      back over IPC, must contain every scripted operation under
    ///      its operation id, with identity + permission level on the
    ///      session operations and the unapproved execution recorded as
    ///      refused.
    ///   Everything is restored: update source cleared, tunnel off,
    ///   Agent Access off, any started scan cancelled.
    /// </summary>
    /// <summary>
    /// v0.9.1 (test-only, like everything in this driver): run ONLY the
    /// Phase 7 scripted agent session against the already-running
    /// installed service and write the same SmokeResult JSON shape. Used
    /// by the release gate's owner-install reproduction (SMOKE 5.5/6):
    /// after the installed data directories' ownership is moved to the
    /// interactive admin user and the service is restarted, this proves
    /// DataDirSecure held (health does not report degraded), the Agent
    /// API listener started, and the Phase 7 session passes in that
    /// context — the exact conditions that failed on the owner's PC at
    /// v0.9.0, where the listener never started and Agent Access never
    /// worked.
    /// </summary>
    private static async Task<int> RunAgentSessionOnlyAsync(SmokeResult result, string outPath, NovaCleanIpcClient client, string ownerPhase)
    {
        string dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NovaClean");
        HealthResult? health = null;
        try
        {
            health = await client.HealthAsync();
            result.ServiceConnected = true;
            result.HealthServiceState = health.ServiceState;
            result.HealthEngineAvailable = health.EngineAvailable;
            result.DefinitionsVersion = health.DefinitionsVersion;
            result.DefinitionsStatus = health.DefinitionsStatus;
            result.DefinitionRuleCount = health.DefinitionRuleCount;
            Progress("agent-session-only: health ok, state=" + health.ServiceState);
        }
        catch (Exception ex)
        {
            result.Errors.Add("agent-session-only: health via IPC failed: " + ex.GetType().Name + ": " + ex.Message);
        }
        if (result.ServiceConnected)
        {
            // v0.9.1 installer law: the fixture tunnel files staged
            // beside the installer must have been read by the service.
            try
            {
                var agentStatus = await client.AgentStatusAsync();
                bool configOnDisk = File.Exists(Path.Combine(dataDir, "tunnel", "config.yml"));
                result.TunnelFixtureDetail = "configOnDisk=" + configOnDisk +
                    " state=" + agentStatus.TunnelState + " detail=" + agentStatus.TunnelDetail;
                result.TunnelFixtureRead = configOnDisk &&
                    !agentStatus.TunnelDetail.Contains("No tunnel config found");
                // v0.9.2: the token store's reported health rides along
                // so the upgrade-shaped file-wound section (SMOKE 5.6/6)
                // can assert the startup file healing healed the store.
                result.TokenStoreHealthy = agentStatus.TokenStoreHealthy;
                result.TokenStoreError = agentStatus.TokenStoreError;
                Progress("agent-session-only: tunnelFixtureRead=" + result.TunnelFixtureRead +
                    " tokenStoreHealthy=" + result.TokenStoreHealthy);
            }
            catch (Exception ex) { result.TunnelFixtureDetail = "agent status failed: " + ex.Message; }

            if (ownerPhase == "set")
            {
                try { await RunOwnerSettingsSet(result, client); }
                catch (Exception ex) { result.Errors.Add("owner settings set phase failed: " + ex.GetType().Name + ": " + ex.Message); }
            }
            if (ownerPhase == "verify")
            {
                // The auto-check section goes FIRST: its mock must be
                // listening before the restarted service's start
                // auto-check fires (~30 s after the service's start).
                try { await RunOwnerAutoCheck(result, client, dataDir); }
                catch (Exception ex) { result.Errors.Add("owner auto-check section failed: " + ex.GetType().Name + ": " + ex.Message); }
                try { await RunOwnerSettingsVerify(result, client); }
                catch (Exception ex) { result.Errors.Add("owner settings verify phase failed: " + ex.GetType().Name + ": " + ex.Message); }
                if (health != null)
                {
                    try { await RunOwnerQuickScan(result, client, health); }
                    catch (Exception ex) { result.Errors.Add("owner quick scan section failed: " + ex.GetType().Name + ": " + ex.Message); }
                }
            }
            try { await RunPhase7(result, client); }
            catch (Exception ex) { result.Errors.Add("phase7 section failed: " + ex.GetType().Name + ": " + ex.Message); }
            if (ownerPhase == "set")
            {
                // RunPhase7's teardown restores a clean slate — its
                // restore CLEARS the definitions update source. In the
                // set phase that would destroy the very state the
                // verify phase must find after the gate restarts the
                // service (this exact self-sabotage failed the first
                // full gate attempt: the batch was set and read back,
                // then Phase 7 cleared the URL on its way out). So the
                // batch is applied once more, LAST, and its read-back
                // re-verified: the set process leaves the service
                // holding exactly the owner's batch.
                try { await RunOwnerSettingsSet(result, client); }
                catch (Exception ex) { result.Errors.Add("owner settings set phase (final re-apply) failed: " + ex.GetType().Name + ": " + ex.Message); }
            }
            Progress("agent-session-only: session=" + result.P7AgentSessionOk +
                " unapprovedRefused=" + result.P7UnapprovedRefused +
                " outOfSetRefused=" + result.P7OutOfSetRefused +
                " audit=" + result.P7AuditComplete +
                " tunnelVocab=" + result.P7TunnelVocabularyOk);
        }
        result.Passed = result.ServiceConnected && result.Phase7Performed &&
            result.P7AgentSessionOk && result.P7UnapprovedRefused && result.P7OutOfSetRefused &&
            result.P7AuditComplete && result.P7UpdateTamperedRejected && result.P7UpdateDowngradeRejected &&
            result.P7UpdateServerDownOk && result.P7TunnelVocabularyOk && result.Errors.Count == 0;
        WriteResult(outPath, result);
        Progress("agent-session-only done: passed=" + result.Passed);
        return result.Passed ? 0 : 1;
    }

    /// <summary>The owner settings batch: the exact toggles from the
    /// owner's "settings do not save" report (plus the definitions
    /// source the auto-check proof needs), set in ONE IPC call.</summary>
    private static async Task RunOwnerSettingsSet(SmokeResult result, NovaCleanIpcClient client)
    {
        await client.SetSettingsAsync(b => b
            .Set("cloudReputation", true)
            .Set("scanLowPriority", true)
            .Set("fullScanIncludeRemovable", true)
            .Set("scheduledScanEnabled", true)
            .Set("scheduledScanTime", "03:30")
            .Set("ransomwareGuardEnabled", false)
            .Set("usbScanOnConnect", false)
            .Set("definitionsUpdateUrl", "http://127.0.0.1:47899/defs.db"));
        var s = await client.GetSettingsAsync();
        result.OwnerSettingsSetOk = OwnerSettingsBatchMatches(s, out string detail);
        result.OwnerSettingsDetail = "set-phase immediate read-back: " + detail;
        if (!result.OwnerSettingsSetOk)
            result.Errors.Add("owner settings set phase: " + detail);
        Progress("owner settings set: ok=" + result.OwnerSettingsSetOk + " " + detail);
    }

    private static async Task RunOwnerSettingsVerify(SmokeResult result, NovaCleanIpcClient client)
    {
        var s = await client.GetSettingsAsync();
        result.OwnerSettingsVerifiedOk = OwnerSettingsBatchMatches(s, out string detail);
        result.OwnerSettingsDetail = "verify-phase read-back after service restart: " + detail;
        if (!result.OwnerSettingsVerifiedOk)
            result.Errors.Add("owner settings verify phase: " + detail);
        Progress("owner settings verify: ok=" + result.OwnerSettingsVerifiedOk + " " + detail);
    }

    private static bool OwnerSettingsBatchMatches(SettingsDto s, out string detail)
    {
        var bad = new List<string>();
        if (!s.CloudReputation) bad.Add("cloudReputation!=true");
        if (!s.ScanLowPriority) bad.Add("scanLowPriority!=true");
        if (!s.FullScanIncludeRemovable) bad.Add("fullScanIncludeRemovable!=true");
        if (!s.ScheduledScanEnabled) bad.Add("scheduledScanEnabled!=true");
        if (s.ScheduledScanTime != "03:30") bad.Add("scheduledScanTime!=" + s.ScheduledScanTime);
        if (s.RansomwareGuardEnabled) bad.Add("ransomwareGuardEnabled!=false");
        if (s.UsbScanOnConnect) bad.Add("usbScanOnConnect!=false");
        if (s.DefinitionsUpdateUrl != "http://127.0.0.1:47899/defs.db") bad.Add("definitionsUpdateUrl mismatch");
        detail = bad.Count == 0 ? "all 8 values match" : "mismatches: " + string.Join(", ", bad);
        return bad.Count == 0;
    }

    /// <summary>
    /// v0.9.1 online half of the owner's law (internet wraps around
    /// everything): with the source configured by the set phase and
    /// the service freshly restarted by the gate, the service must
    /// fetch the loopback mock BY ITSELF — this section never calls
    /// updates.check. Proof is twofold: the mock records the fetch,
    /// and the service's own event log carries the auto-check line.
    /// </summary>
    private static async Task RunOwnerAutoCheck(SmokeResult result, NovaCleanIpcClient client, string dataDir)
    {
        string activeDefs = File.ReadAllText(Path.Combine(dataDir, "definitions", "defs.db"));
        int hits = 0;
        using var mock = new HttpListener();
        mock.Prefixes.Add("http://127.0.0.1:47899/");
        mock.Start();
        _ = Task.Run(delegate
        {
            while (mock.IsListening)
            {
                try
                {
                    var ctx = mock.GetContext();
                    Interlocked.Increment(ref hits);
                    byte[] payload = Encoding.UTF8.GetBytes(activeDefs);
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentLength64 = payload.Length;
                    ctx.Response.OutputStream.Write(payload, 0, payload.Length);
                    ctx.Response.OutputStream.Close();
                }
                catch (Exception) { return; }
            }
        });
        var deadline = DateTime.UtcNow.AddSeconds(180);
        while (DateTime.UtcNow < deadline && Volatile.Read(ref hits) == 0)
            await Task.Delay(1000);
        string logLine = "";
        var evDeadline = DateTime.UtcNow.AddSeconds(90);
        while (DateTime.UtcNow < evDeadline && logLine.Length == 0)
        {
            try
            {
                var ev = await client.EventsListAsync(0, "update");
                var hit = ev.Events.LastOrDefault(e => e.Message.Contains("auto-check"));
                if (hit != null) logLine = hit.Message;
            }
            catch (Exception) { }
            if (logLine.Length == 0) await Task.Delay(2000);
        }
        result.OwnerAutoCheckOk = hits > 0 && logLine.Length > 0;
        result.OwnerAutoCheckDetail = "mockHits=" + hits + "; service event log: " +
            (logLine.Length > 0 ? logLine : "(no auto-check line found)");
        if (!result.OwnerAutoCheckOk)
            result.Errors.Add("owner auto-check: " + result.OwnerAutoCheckDetail);
        Progress("owner auto-check: ok=" + result.OwnerAutoCheckOk + " " + result.OwnerAutoCheckDetail);
        try { mock.Stop(); } catch (Exception) { }
    }

    /// <summary>
    /// v0.9.1: one real Quick Scan through IPC in the owner context.
    /// The EICAR is planted in a watched folder (which is also a
    /// quick-scan root); success = the scan completes and the planted
    /// file was detected — by the scan itself, or by the real-time
    /// monitor an instant earlier (recorded honestly in
    /// OwnerScanViaMonitor).
    /// </summary>
    private static async Task RunOwnerQuickScan(SmokeResult result, NovaCleanIpcClient client, HealthResult health)
    {
        if (health.Monitor.WatchedFolders.Length == 0)
        {
            result.Errors.Add("owner quick scan: the monitor reports no watched folders to plant into");
            return;
        }
        string folder = health.Monitor.WatchedFolders[0];
        string planted = Path.Combine(folder, "eicar-ownerctx-scan.com");
        File.WriteAllText(planted, Eicar);
        await client.StartScanAsync("quick", null);
        var deadline = DateTime.UtcNow.AddSeconds(420);
        ScanStatusResult? final = null;
        while (DateTime.UtcNow < deadline)
        {
            final = await client.ScanStatusAsync();
            if (final.State != "running") break;
            await Task.Delay(1500);
        }
        if (final == null || final.State == "running")
        {
            result.Errors.Add("owner quick scan did not finish within 420s");
            return;
        }
        result.OwnerScanDetections = final.Detections.Length;
        bool byScan = final.Detections.Any(d =>
            d.Path.IndexOf("eicar-ownerctx", StringComparison.OrdinalIgnoreCase) >= 0);
        bool byMonitor = false;
        if (!byScan)
        {
            var q = await client.QuarantineListAsync();
            byMonitor = q.Items.Any(i =>
                i.OriginalPath.IndexOf("eicar-ownerctx", StringComparison.OrdinalIgnoreCase) >= 0);
        }
        result.OwnerScanViaMonitor = byMonitor && !byScan;
        result.OwnerScanOk = (final.State == "completed" || final.State == "completed-with-errors") && (byScan || byMonitor);
        if (!result.OwnerScanOk)
            result.Errors.Add("owner quick scan: state=" + final.State + " detections=" + final.Detections.Length +
                " eicarByScan=" + byScan + " eicarByMonitor=" + byMonitor);
        Progress("owner quick scan: state=" + final.State + " detections=" + final.Detections.Length +
            " byScan=" + byScan + " byMonitor=" + byMonitor);
    }

    private static async Task RunPhase7(SmokeResult result, NovaCleanIpcClient client)
    {
        result.Phase7Performed = true;
        string dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NovaClean");
        var http = new HttpClient { Timeout = TimeSpan.FromSeconds(35) };
        HttpListener? mock = null;
        byte[] mockPayload = Array.Empty<byte>();
        try
        {
            // ---------- A. tunnel vocabulary ----------
            // v0.9.1 shape: Agent Access + tunnel are ON by default and
            // the gate's installer staged fixture tunnel files, so the
            // proof is: owner turns the tunnel OFF -> "disabled"; owner
            // turns it ON with the fixture config present -> the
            // supervisor ENGAGES (any live state) and its detail must
            // NOT claim the config is missing — the installer placed it.
            var states = new List<string>();
            string configPath = Path.Combine(dataDir, "tunnel", "config.yml");
            bool configPresent = File.Exists(configPath);
            await client.SetSettingsAsync(b => b
                .Set("agentAccessEnabled", true)
                .Set("agentTunnelEnabled", false));
            bool disabledOk = false;
            var offDeadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < offDeadline && !disabledOk)
            {
                var st = await client.AgentStatusAsync();
                if (!states.Contains("off:" + st.TunnelState)) states.Add("off:" + st.TunnelState);
                if (st.TunnelState == "disabled") disabledOk = true;
                else await Task.Delay(500);
            }
            await client.SetSettingsAsync(b => b.Set("agentTunnelEnabled", true));
            bool engagedOk = false;
            string engagedDetail = "";
            var onDeadline = DateTime.UtcNow.AddSeconds(45);
            while (DateTime.UtcNow < onDeadline && !engagedOk)
            {
                var st = await client.AgentStatusAsync();
                if (!states.Contains("on:" + st.TunnelState)) states.Add("on:" + st.TunnelState);
                engagedDetail = st.TunnelDetail;
                if (st.TunnelState != "disabled" && !st.TunnelDetail.Contains("No tunnel config found"))
                    engagedOk = true;
                else await Task.Delay(500);
            }
            await client.SetSettingsAsync(b => b.Set("agentTunnelEnabled", false));
            result.P7TunnelStates = string.Join(" | ", states) + " configPresent=" + configPresent +
                " engagedDetail=" + engagedDetail;
            result.P7TunnelVocabularyOk = disabledOk && configPresent && engagedOk;

            // ---------- B. online definitions via a loopback mock ----------
            string activeDefsPath = Path.Combine(dataDir, "definitions", "defs.db");
            string activeDefs = File.ReadAllText(activeDefsPath);
            mock = new HttpListener();
            mock.Prefixes.Add("http://127.0.0.1:47899/");
            mock.Start();
            _ = Task.Run(delegate
            {
                while (mock.IsListening)
                {
                    try
                    {
                        var ctx = mock.GetContext();
                        byte[] payload = mockPayload;
                        ctx.Response.StatusCode = 200;
                        ctx.Response.ContentType = "text/plain";
                        ctx.Response.ContentLength64 = payload.Length;
                        ctx.Response.OutputStream.Write(payload, 0, payload.Length);
                        ctx.Response.OutputStream.Close();
                    }
                    catch (Exception) { return; }
                }
            });
            await client.SetSettingsAsync(b => b.Set("definitionsUpdateUrl", "http://127.0.0.1:47899/defs.db"));

            mockPayload = Encoding.UTF8.GetBytes(activeDefs.Replace("EICAR-Test-File", "EICAR-Test-Filf"));
            var tamperedCheck = await client.UpdatesCheckAsync();
            result.P7UpdateTamperedRejected = tamperedCheck.State == "rejected";

            mockPayload = Encoding.UTF8.GetBytes(activeDefs);
            var downgradeCheck = await client.UpdatesCheckAsync();
            result.P7UpdateDowngradeRejected = downgradeCheck.State == "rejected" &&
                downgradeCheck.Message.Contains("StaleCounter", StringComparison.Ordinal);

            result.P7UpdateDetail = "tampered: [" + tamperedCheck.State + "] " + tamperedCheck.Message +
                " || downgrade: [" + downgradeCheck.State + "] " + downgradeCheck.Message;

            try { mock.Stop(); } catch (Exception) { }
            mock = null;
            var downCheck = await client.UpdatesCheckAsync();
            var healthAfter = await client.HealthAsync();
            result.P7UpdateServerDownOk = downCheck.State == "update-server-unavailable" &&
                healthAfter.DefinitionsVersion == result.DefinitionsVersion;
            result.P7UpdateDetail += " || down: [" + downCheck.State + "] " + downCheck.Message;
            await client.SetSettingsAsync(b => b.Set("definitionsUpdateUrl", ""));

            // ---------- C. scripted agent session ----------
            // Agent Access is already enabled (step A); wait for the listener.
            bool listenerUp = false;
            var listenerDeadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < listenerDeadline && !listenerUp)
            {
                var st = await client.AgentStatusAsync();
                listenerUp = st.ListenerRunning;
                if (!listenerUp) await Task.Delay(500);
            }
            string? pairingToken = TryReadPairingToken(dataDir);
            if (!listenerUp || pairingToken == null)
            {
                result.P7SessionDetail = "listenerUp=" + listenerUp + " pairingTokenRead=" + (pairingToken != null);
                result.Errors.Add("phase7: agent session could not start (" + result.P7SessionDetail + ")");
                return;
            }

            var pair = await AgentCallAsync(http, "POST", "/agent/pair", null,
                "{\"pairingToken\":\"" + pairingToken + "\"}", "p7-pair-001");
            string? session = JsonStringField(pair.Body, "sessionToken");
            bool pairOk = pair.Status == 200 && session != null && pair.OpEcho == "p7-pair-001";
            if (!pairOk || session == null)
            {
                result.P7SessionDetail = "pair status=" + pair.Status + " echo=" + pair.OpEcho + " body=" + pair.Body;
                result.Errors.Add("phase7: pairing failed (" + result.P7SessionDetail + ")");
                return;
            }

            var scan = await AgentCallAsync(http, "POST", "/agent/scan", session,
                "{\"mode\":\"quick\"}", "p7-scan-001");
            if (scan.Status == 409)
            {
                await Task.Delay(10000);
                scan = await AgentCallAsync(http, "POST", "/agent/scan", session,
                    "{\"mode\":\"quick\"}", "p7-scan-001");
            }
            bool scanOk = scan.Status == 200 && scan.OpEcho == "p7-scan-001";

            var status = await AgentCallAsync(http, "GET", "/agent/scan/status", session, null, "p7-status-001");
            bool statusOk = status.Status == 200 && status.OpEcho == "p7-status-001";

            var investigate = await AgentCallAsync(http, "POST", "/agent/investigate", session, "{}", "p7-investigate-001");
            bool investigateOk = investigate.Status == 200 && investigate.OpEcho == "p7-investigate-001";

            var propose = await AgentCallAsync(http, "POST", "/agent/remediation/propose", session, "{}", "p7-propose-001");
            string? planId = JsonStringField(propose.Body, "planId");
            bool proposeOk = propose.Status == 200 && planId != null && propose.OpEcho == "p7-propose-001";

            var execute = await AgentCallAsync(http, "POST", "/agent/remediation/execute", session,
                "{\"planId\":\"" + (planId ?? "") + "\"}", "p7-execute-unapproved-001");
            result.P7UnapprovedRefused = execute.Status == 403;

            var outOfSet = await AgentCallAsync(http, "POST", "/agent/execute-command", session,
                "{\"command\":\"format C:\"}", "p7-outofset-001");
            var directDelete = await AgentCallAsync(http, "POST", "/agent/quarantine/delete", session,
                "{\"id\":\"00000000000000000000000000000000\"}", "p7-directdelete-001");
            result.P7OutOfSetRefused = outOfSet.Status == 404 && directDelete.Status == 403;

            var report = await AgentCallAsync(http, "POST", "/agent/report", session, "{}", "p7-report-001");
            bool reportOk = report.Status == 200 && report.OpEcho == "p7-report-001" &&
                JsonStringField(report.Body, "operationId") == "p7-report-001";

            result.P7AgentSessionOk = pairOk && scanOk && statusOk && investigateOk && proposeOk && reportOk;
            result.P7SessionDetail = "pair=" + pair.Status + " scan=" + scan.Status + " status=" + status.Status +
                " investigate=" + investigate.Status + " propose=" + propose.Status +
                " executeUnapproved=" + execute.Status + " outOfSet=" + outOfSet.Status +
                " directDelete=" + directDelete.Status + " report=" + report.Status;

            // ---------- audit completeness ----------
            var audit = await client.AgentAuditAsync(200);
            string[] sessionOps = { "p7-scan-001", "p7-status-001", "p7-investigate-001", "p7-propose-001", "p7-report-001" };
            bool auditOk = true;
            foreach (string op in sessionOps.Concat(new[] { "p7-pair-001" }))
            {
                var entry = audit.Entries.FirstOrDefault(e => e.OperationId == op);
                if (entry == null) { auditOk = false; break; }
                if (op != "p7-pair-001" &&
                    (!entry.Identity.StartsWith("agent-session:", StringComparison.Ordinal) ||
                     string.IsNullOrWhiteSpace(entry.PermissionLevel)))
                    auditOk = false;
            }
            var refusedEntry = audit.Entries.FirstOrDefault(e => e.OperationId == "p7-execute-unapproved-001");
            if (refusedEntry == null || refusedEntry.Outcome != "refused") auditOk = false;
            var outEntry = audit.Entries.FirstOrDefault(e => e.OperationId == "p7-outofset-001");
            if (outEntry == null) auditOk = false;
            result.P7AuditComplete = auditOk;
        }
        finally
        {
            try { if (mock != null) mock.Stop(); } catch (Exception) { }
            try
            {
                var st = await client.ScanStatusAsync();
                if (st.State == "running")
                {
                    await client.CancelScanAsync();
                    var deadline = DateTime.UtcNow.AddSeconds(60);
                    while (DateTime.UtcNow < deadline)
                    {
                        st = await client.ScanStatusAsync();
                        if (st.State != "running") break;
                        await Task.Delay(500);
                    }
                }
            }
            catch (Exception) { }
            try
            {
                await client.SetSettingsAsync(b => b
                    .Set("definitionsUpdateUrl", "")
                    .Set("agentTunnelEnabled", false)
                    .Set("agentAccessEnabled", false));
            }
            catch (Exception) { }
            http.Dispose();
        }
    }

    // ---------------- Phase 8 helpers ----------------

    /// <summary>
    /// The Phase 8 release-qualification security proofs, all against the
    /// REAL installed service (nothing mocked, no test-only back door):
    ///   A. IPC dispatch fails closed: an unknown command over the real
    ///      pipe is refused with errorCode unknown_command.
    ///   B. Token theft: a genuinely paired session works (200); the
    ///      install (pairing) token presented directly as a session
    ///      bearer is refused 401 — it authenticates pairing only; a
    ///      garbage bearer is refused 401. The owner then rotates the
    ///      install token over IPC: the previously paired ("stolen")
    ///      session is refused 401 and the old pairing token can no
    ///      longer pair.
    ///   C. Consent replay: a custom scan of the fixture folder produces
    ///      a detection; the agent proposes a quarantine plan; executing
    ///      a fabricated plan id is refused (403); the owner consents
    ///      over IPC; the real execution succeeds (200) exactly once —
    ///      replaying the same plan id is refused (403): consent is
    ///      single-use.
    ///   D. Quarantine tampering: bytes of the stored object created by
    ///      step C are flipped on disk; IPC restore must refuse with an
    ///      integrity error, restore nothing, and keep the item.
    ///   E. Service crash: the service process is killed ungracefully
    ///      (taskkill /F); the SCM failure actions configured by the
    ///      installer (restart after 5s/15s/60s) must bring it back; it
    ///      must answer IPC health with the monitor running, and an
    ///      EICAR file planted in the watched folder during the downtime
    ///      must be quarantined by the post-crash reconciliation sweep.
    ///   Agent Access is disabled again before returning, whatever
    ///   happens. Runs after every other phase section; the service is
    ///   healthy again before this method returns (step E asserts it).
    /// </summary>
    private static async Task RunPhase8(SmokeResult result, NovaCleanIpcClient client,
        string? watchedFolder, string? scanDir)
    {
        result.Phase8Performed = true;
        string dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NovaClean");
        var detail = new List<string>();
        var http = new HttpClient { Timeout = TimeSpan.FromSeconds(35) };
        try
        {
            // ---------- A. IPC unknown command fails closed ----------
            var bogus = await client.SendAsync("phase8.bogus-command", null);
            result.P8IpcUnknownCommandRefused = !bogus.Ok && bogus.ErrorCode == "unknown_command";
            detail.Add("ipcUnknown ok=" + bogus.Ok + " code=" + bogus.ErrorCode);

            // ---------- B (setup). Pair a genuine session ----------
            await client.SetSettingsAsync(b => b.Set("agentAccessEnabled", true));
            bool listenerUp = false;
            var listenerDeadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < listenerDeadline && !listenerUp)
            {
                var st = await client.AgentStatusAsync();
                listenerUp = st.ListenerRunning;
                if (!listenerUp) await Task.Delay(500);
            }
            string? pairingToken = TryReadPairingToken(dataDir);
            if (!listenerUp || pairingToken == null)
            {
                result.Errors.Add("phase8: agent listener/token unavailable (listenerUp=" + listenerUp + ")");
                return;
            }
            var pair = await AgentCallAsync(http, "POST", "/agent/pair", null,
                "{\"pairingToken\":\"" + pairingToken + "\"}", "p8-pair-001");
            string? session = JsonStringField(pair.Body, "sessionToken");
            if (pair.Status != 200 || session == null)
            {
                result.Errors.Add("phase8: pairing failed (status=" + pair.Status + ")");
                return;
            }
            var sane = await AgentCallAsync(http, "GET", "/agent/scan/status", session, null, "p8-status-001");
            var asBearer = await AgentCallAsync(http, "GET", "/agent/scan/status", pairingToken, null, "p8-pairing-as-bearer-001");
            var garbage = await AgentCallAsync(http, "GET", "/agent/scan/status",
                "0000000000000000000000000000000000000000000000000000000000000000", null, "p8-garbage-001");
            result.P8SessionSanityOk = sane.Status == 200;
            result.P8PairingTokenNotSession = asBearer.Status == 401 && garbage.Status == 401;
            detail.Add("session=" + sane.Status + " pairingAsBearer=" + asBearer.Status + " garbage=" + garbage.Status);

            // ---------- C. Consent replay ----------
            string? executedItemId = null;
            string? executedOriginalPath = null;
            if (scanDir != null)
            {
                string scanBody = JsonSerializer.Serialize(new { mode = "custom", paths = new[] { scanDir } });
                var scan = await AgentCallAsync(http, "POST", "/agent/scan", session, scanBody, "p8-scan-001");
                if (scan.Status == 409)
                {
                    await Task.Delay(10000);
                    scan = await AgentCallAsync(http, "POST", "/agent/scan", session, scanBody, "p8-scan-001");
                }
                string state = "";
                var scanDeadline = DateTime.UtcNow.AddSeconds(240);
                while (DateTime.UtcNow < scanDeadline)
                {
                    var s = await AgentCallAsync(http, "GET", "/agent/scan/status", session, null, "p8-scanstatus-001");
                    state = JsonStringField(s.Body, "state") ?? "";
                    if (state != "" && state != "running") break;
                    await Task.Delay(1000);
                }
                var propose = await AgentCallAsync(http, "POST", "/agent/remediation/propose", session, "{}", "p8-propose-001");
                string? planId = JsonStringField(propose.Body, "planId");
                if (planId != null)
                {
                    var fabricated = await AgentCallAsync(http, "POST", "/agent/remediation/execute", session,
                        "{\"planId\":\"00000000000000000000000000000000\"}", "p8-execute-fake-001");
                    await client.AgentConsentAsync(true, planId);
                    var exec1 = await AgentCallAsync(http, "POST", "/agent/remediation/execute", session,
                        "{\"planId\":\"" + planId + "\"}", "p8-execute-001");
                    var exec2 = await AgentCallAsync(http, "POST", "/agent/remediation/execute", session,
                        "{\"planId\":\"" + planId + "\"}", "p8-execute-replay-001");
                    result.P8ConsentReplayRefused = fabricated.Status == 403 && exec1.Status == 200 && exec2.Status == 403;
                    detail.Add("replay fabricated=" + fabricated.Status + " exec=" + exec1.Status +
                        " replay=" + exec2.Status + " scanState=" + state);
                    var list = await client.QuarantineListAsync();
                    var item = list.Items.FirstOrDefault(i =>
                        i.OriginalPath.IndexOf("eicar-scan-test", StringComparison.OrdinalIgnoreCase) >= 0);
                    if (item != null) { executedItemId = item.Id; executedOriginalPath = item.OriginalPath; }
                }
                else
                {
                    detail.Add("replay: propose returned no planId (status=" + propose.Status + ", scanState=" + state + ")");
                }
            }

            // ---------- B (theft). Rotation revokes the stolen session ----------
            await client.AgentRotateTokenAsync();
            var stolen = await AgentCallAsync(http, "GET", "/agent/scan/status", session, null, "p8-stolen-001");
            var repair = await AgentCallAsync(http, "POST", "/agent/pair", null,
                "{\"pairingToken\":\"" + pairingToken + "\"}", "p8-repair-old-token-001");
            result.P8StolenSessionRevoked = stolen.Status == 401 && repair.Status == 401;
            detail.Add("stolen session=" + stolen.Status + " repairWithOldToken=" + repair.Status);

            // ---------- D. Quarantine tampering ----------
            if (executedItemId != null && executedOriginalPath != null)
            {
                string stored = Path.Combine(dataDir, "quarantine", executedItemId + ".quarantined");
                byte[] bytes = File.ReadAllBytes(stored);
                int mid = bytes.Length / 2;
                for (int i = 0; i < 8 && mid + i < bytes.Length; i++) bytes[mid + i] ^= 0xFF;
                File.WriteAllBytes(stored, bytes);
                string? restoreError = null;
                try { await client.QuarantineRestoreAsync(executedItemId); }
                catch (Exception ex) { restoreError = ex.Message; }
                bool kept = false;
                try
                {
                    var list2 = await client.QuarantineListAsync();
                    kept = list2.Items.Any(i => i.Id == executedItemId);
                }
                catch (Exception) { }
                result.P8QuarantineTamperRefused = restoreError != null &&
                    (restoreError.Contains("integrity", StringComparison.OrdinalIgnoreCase) ||
                     restoreError.Contains("hash", StringComparison.OrdinalIgnoreCase)) &&
                    !File.Exists(executedOriginalPath) && kept;
                detail.Add("tamper restoreError=" + (restoreError ?? "(none)") + " kept=" + kept);
            }
            else
            {
                detail.Add("tamper: skipped - step C produced no quarantined item");
            }

            // ---------- E. Ungraceful service crash + SCM recovery ----------
            if (watchedFolder != null)
            {
                var before = await client.HealthAsync();
                long reconciledBefore = before.Monitor.ReconciledEventCount;
                var svc = Process.GetProcessesByName("NovaCleanService");
                if (svc.Length == 0)
                {
                    detail.Add("crash: NovaCleanService process not found");
                }
                else
                {
                    int pid = svc[0].Id;
                    using (var tk = Process.Start(new ProcessStartInfo
                    {
                        FileName = "taskkill.exe",
                        Arguments = "/F /PID " + pid,
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true
                    }))
                    {
                        tk?.WaitForExit(30000);
                    }
                    string planted = Path.Combine(watchedFolder, "eicar-crash-p8.com");
                    File.WriteAllText(planted, Eicar);
                    HealthResult? health = null;
                    var deadline = DateTime.UtcNow.AddSeconds(240);
                    while (DateTime.UtcNow < deadline)
                    {
                        try { health = await client.HealthAsync(); break; }
                        catch (Exception) { await Task.Delay(2000); }
                    }
                    result.P8CrashRecovered = health != null && health.Monitor.Running;
                    detail.Add("crash pid=" + pid + " recovered=" + result.P8CrashRecovered);
                    if (health != null)
                    {
                        var qDeadline = DateTime.UtcNow.AddSeconds(180);
                        bool quarantined = false;
                        while (DateTime.UtcNow < qDeadline)
                        {
                            try
                            {
                                var list = await client.QuarantineListAsync();
                                quarantined = list.Items.Any(i =>
                                    i.OriginalPath.IndexOf("eicar-crash-p8", StringComparison.OrdinalIgnoreCase) >= 0);
                            }
                            catch (Exception) { }
                            if (quarantined) break;
                            await Task.Delay(2000);
                        }
                        var after = await client.HealthAsync();
                        result.P8CrashReconciled = quarantined && after.Monitor.ReconciledEventCount > reconciledBefore;
                        detail.Add("crash reconciledBefore=" + reconciledBefore +
                            " after=" + after.Monitor.ReconciledEventCount + " quarantined=" + quarantined);
                    }
                }
            }
        }
        finally
        {
            try { await client.SetSettingsAsync(b => b.Set("agentAccessEnabled", false)); }
            catch (Exception) { }
            http.Dispose();
            result.P8Detail = string.Join(" || ", detail);
        }
    }

    // ---------------- Phase 6 helpers ----------------

    /// <summary>
    /// Phase 6 §3 proof, driven through the real service over IPC:
    ///   1. The installer's bundled cloudflared component must be present
    ///      at {app}\service\cloudflared\cloudflared.exe with its
    ///      manifest, and the installed bytes must hash to the manifest
    ///      value. (The supervisor resolves the folder from the SERVICE's
    ///      base directory — the first v0.7.0 gate attempt installed the
    ///      component at {app}\cloudflared and the supervisor honestly
    ///      reported not-configured; the installer now matches the
    ///      supervisor's one accepted location.)
    ///   2. With a fixture tunnel config in place and Agent Access +
    ///      tunnel enabled (owner settings, privileged IPC — the same
    ///      path the UI uses), the supervisor must ACCEPT the genuine
    ///      binary: verification passes and the process is started. The
    ///      fixture credentials are bogus, so cloudflared itself will
    ///      fail to connect and exit — that is expected and irrelevant;
    ///      what is asserted is that no poll ever reports a verification
    ///      failure and the supervisor reached a started state.
    ///   3. One flipped byte in the installed copy must then be REFUSED:
    ///      state "failed", detail naming the SHA-256 mismatch.
    ///   Everything is restored afterwards: genuine bytes back (hash
    ///   re-verified), fixture config removed, both settings off.
    ///   v0.9.1: a PRE-EXISTING config.yml (the installer's staged
    ///   fixture) is preserved byte for byte and restored in the
    ///   finally — this section borrows the config path, it does not
    ///   own it; deleting it destroyed the installer-law fixture the
    ///   Phase 7 vocabulary proof depends on.
    /// </summary>
    private static async Task RunPhase6Tunnel(SmokeResult result, NovaCleanIpcClient client)
    {
        string appDir = AppContext.BaseDirectory;
        string exePath = Path.Combine(appDir, "service", "cloudflared", "cloudflared.exe");
        string manifestPath = Path.Combine(appDir, "service", "cloudflared", "cloudflared.sha256");
        string dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NovaClean");
        string tunnelDir = Path.Combine(dataDir, "tunnel");
        string configPath = Path.Combine(tunnelDir, "config.yml");
        string credsPath = Path.Combine(tunnelDir, "fixture-credentials.json");

        if (!File.Exists(exePath) || !File.Exists(manifestPath))
        {
            result.Errors.Add("phase6: bundled cloudflared component missing from the installed tree (" +
                exePath + " / " + manifestPath + ")");
            return;
        }
        string manifestText = File.ReadAllText(manifestPath);
        string expected = "";
        foreach (string token in manifestText.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            if (token.Length == 64) { expected = token.ToLowerInvariant(); break; }
        byte[] genuineBytes = File.ReadAllBytes(exePath);
        string installedHash = Convert.ToHexString(SHA256.HashData(genuineBytes)).ToLowerInvariant();
        result.P6CloudflaredInstalled = expected.Length == 64 && installedHash == expected;
        if (!result.P6CloudflaredInstalled)
        {
            result.Errors.Add("phase6: installed cloudflared hash " + installedHash +
                " does not match its installed manifest (" + expected + ")");
            return;
        }

        bool settingsTouched = false;
        byte[]? priorConfig = File.Exists(configPath) ? File.ReadAllBytes(configPath) : null;
        try
        {
            Directory.CreateDirectory(tunnelDir);
            File.WriteAllText(credsPath,
                "{\"AccountTag\":\"fixture\",\"TunnelID\":\"00000000-0000-0000-0000-000000000000\",\"TunnelName\":\"fixture\",\"TunnelSecret\":\"Zml4dHVyZS1vbmx5LW5vdC1hLXJlYWwtc2VjcmV0\"}");
            File.WriteAllText(configPath,
                "tunnel: 00000000-0000-0000-0000-000000000000\n" +
                "credentials-file: " + credsPath + "\n" +
                "ingress:\n" +
                "  - hostname: win-agt.novamail.store\n" +
                "    service: http://127.0.0.1:47821\n" +
                "  - service: http_status:404\n");

            // --- Genuine binary: verification must pass, process starts ---
            await client.SetSettingsAsync(b => b
                .Set("agentAccessEnabled", true)
                .Set("agentTunnelEnabled", true));
            settingsTouched = true;
            var seen = new List<string>();
            bool verificationFailed = false;
            bool started = false;
            var deadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < deadline && !verificationFailed && !started)
            {
                var status = await client.AgentStatusAsync();
                string sample = status.TunnelState + " :: " + status.TunnelDetail;
                if (!seen.Contains(sample)) seen.Add(sample);
                if (status.TunnelDetail.Contains("verification failed", StringComparison.OrdinalIgnoreCase))
                    verificationFailed = true;
                if (status.TunnelState == "process-running" || status.TunnelState == "connected" ||
                    status.TunnelDetail.Contains("will restart it", StringComparison.OrdinalIgnoreCase))
                    started = true;
                if (!started && !verificationFailed) await Task.Delay(500);
            }
            result.P6TunnelGenuineStates = string.Join(" | ", seen);
            result.P6CloudflaredGenuineAccepted = started && !verificationFailed;

            // --- Stop the supervisor before touching the binary ---
            await client.SetSettingsAsync(b => b.Set("agentTunnelEnabled", false));
            var stopDeadline = DateTime.UtcNow.AddSeconds(20);
            while (DateTime.UtcNow < stopDeadline)
            {
                var status = await client.AgentStatusAsync();
                if (status.TunnelState == "stopped" || status.TunnelState == "disabled") break;
                await Task.Delay(500);
            }

            // --- Tampered binary: verification must REFUSE it ---
            byte[] tampered = (byte[])genuineBytes.Clone();
            tampered[1 << 20] ^= 0xFF;
            File.WriteAllBytes(exePath, tampered);
            await client.SetSettingsAsync(b => b.Set("agentTunnelEnabled", true));
            var tamperDeadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < tamperDeadline && !result.P6CloudflaredTamperRefused)
            {
                var status = await client.AgentStatusAsync();
                if (status.TunnelState == "failed" &&
                    status.TunnelDetail.Contains("SHA-256 mismatch", StringComparison.OrdinalIgnoreCase))
                {
                    result.P6CloudflaredTamperRefused = true;
                    result.P6TunnelTamperDetail = status.TunnelDetail;
                }
                else await Task.Delay(500);
            }
            if (!result.P6CloudflaredTamperRefused)
            {
                var status = await client.AgentStatusAsync();
                result.P6TunnelTamperDetail = status.TunnelState + " :: " + status.TunnelDetail;
            }
        }
        finally
        {
            // Restore EVERYTHING, whatever happened above: tunnel +
            // access off, genuine bytes back (hash re-verified against
            // the manifest), fixture credentials removed, and the
            // config path restored to whatever was there before this
            // section borrowed it (v0.9.1: the installer's fixture
            // config must survive for the Phase 7 proof).
            try
            {
                if (settingsTouched)
                    await client.SetSettingsAsync(b => b
                        .Set("agentTunnelEnabled", false)
                        .Set("agentAccessEnabled", false));
            }
            catch (Exception) { /* restore continues regardless */ }
            try
            {
                File.WriteAllBytes(exePath, genuineBytes);
                string restored = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(exePath))).ToLowerInvariant();
                if (restored != expected)
                    result.Errors.Add("phase6: WARNING — cloudflared restore hash mismatch (" + restored + ")");
            }
            catch (Exception ex) { result.Errors.Add("phase6: cloudflared restore failed: " + ex.Message); }
            try
            {
                if (priorConfig != null) File.WriteAllBytes(configPath, priorConfig);
                else File.Delete(configPath);
            }
            catch (Exception) { }
            try { File.Delete(credsPath); } catch (Exception) { }
        }
    }

    // ---------------- Phase 5 helpers ----------------

    /// <summary>Starts a custom scan of one directory and waits for its terminal state.</summary>
    private static async Task<ScanStatusResult?> StartScanAndWaitAsync(NovaCleanIpcClient client, string dir)
    {
        await client.StartScanAsync("custom", new[] { dir });
        var deadline = DateTime.UtcNow.AddSeconds(300);
        ScanStatusResult? status = null;
        while (DateTime.UtcNow < deadline)
        {
            status = await client.ScanStatusAsync();
            if (status.State != "running") break;
            await Task.Delay(500);
        }
        return status;
    }

    private static bool RunValuePresent(string name)
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
        return key?.GetValue(name) != null;
    }

    /// <summary>Runs a process to completion (output drained); returns its exit code, or -1 when it could not run.</summary>
    private static int RunProcess(string exe, string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return -1;
            var stdout = proc.StandardOutput.ReadToEndAsync();
            var stderr = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(120000)) { try { proc.Kill(); } catch (Exception) { } return -1; }
            Task.WaitAll(new Task[] { stdout, stderr }, 5000);
            return proc.ExitCode;
        }
        catch (Exception)
        {
            return -1;
        }
    }

    /// <summary>
    /// The Phase 5 end-to-end proof. LIVE: the planted chain (payload +
    /// Run value + task) is investigated (Run entry attributed), planned
    /// by the engine, consented, executed — afterwards the file is in
    /// quarantine, the Run value and task are gone, and the service's own
    /// verification reports remediated-verified with 0 traces. ROLLBACK
    /// then restores the Run value and the task from the journal (the
    /// quarantined payload is deliberately NOT auto-restored). OFFLINE A:
    /// payload + task file + startup file are remediated into the
    /// target-local store, remediated-verified, traces 0. OFFLINE B: the
    /// hive-carried Run entry + service become boot-pending actions; the
    /// pending-boot proposal file exists and the honest state is
    /// partially-remediated (an offline pass can never claim more).
    /// Finally the recovery CLI verifies the installed components and
    /// refuses a copy whose engine byte was flipped.
    /// </summary>
    private static async Task RunPhase5(SmokeResult result, NovaCleanIpcClient client, string phase5Root)
    {
        string appDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NovaClean");
        string recoveryExe = Path.Combine(appDir, "recovery", "NovaClean.Recovery.exe");

        // -- Recovery CLI: component verification on the installed tree --
        result.P5RecoveryVerifyOk = File.Exists(recoveryExe) && RunProcess(recoveryExe, "verify-components") == 0;

        // -- Recovery CLI: a byte-tampered engine copy is refused --
        string tamperRoot = Path.Combine(Path.GetTempPath(), "nc-p5-tamper-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(tamperRoot, "service", "engine"));
            Directory.CreateDirectory(Path.Combine(tamperRoot, "recovery"));
            File.Copy(Path.Combine(appDir, "service", "engine", "nova-clean-engine.exe"),
                Path.Combine(tamperRoot, "service", "engine", "nova-clean-engine.exe"));
            File.Copy(Path.Combine(appDir, "service", "NovaCleanService.dll"),
                Path.Combine(tamperRoot, "service", "NovaCleanService.dll"));
            File.Copy(recoveryExe, Path.Combine(tamperRoot, "recovery", "NovaClean.Recovery.exe"));
            File.Copy(Path.Combine(appDir, "recovery", "recovery-manifest.txt"),
                Path.Combine(tamperRoot, "recovery", "recovery-manifest.txt"));
            string tamperedEngine = Path.Combine(tamperRoot, "service", "engine", "nova-clean-engine.exe");
            byte[] bytes = File.ReadAllBytes(tamperedEngine);
            bytes[bytes.Length / 2] ^= 0xFF;
            File.WriteAllBytes(tamperedEngine, bytes);
            int tamperExit = RunProcess(Path.Combine(tamperRoot, "recovery", "NovaClean.Recovery.exe"),
                "verify-components --dir \"" + tamperRoot + "\"");
            result.P5TamperRefused = tamperExit != 0;
        }
        finally
        {
            try { Directory.Delete(tamperRoot, true); } catch (Exception) { }
        }

        // -- LIVE scenario --
        string liveDir = Path.Combine(phase5Root, "live");
        string liveFile = Path.Combine(liveDir, "payload.exe");
        var liveScan = await StartScanAndWaitAsync(client, liveDir);
        bool liveDetected = liveScan != null && liveScan.Detections.Any(d =>
            string.Equals(d.Path, liveFile, StringComparison.OrdinalIgnoreCase));
        var investigation = await client.RecoveryInvestigateAsync();
        bool runAttributed = investigation.Entries.Any(e =>
            e.Name.IndexOf("NcP5Evil", StringComparison.OrdinalIgnoreCase) >= 0 &&
            e.Classification == "attributed-to-detection");
        var planStatus = await client.RecoveryPlanAsync(liveFile);
        result.P5LivePlanActions = planStatus.PendingPlanActions.Length;
        result.P5LivePlanActionTypes = string.Join(",", planStatus.PendingPlanActions.Select(a => a.Type));
        await client.AgentConsentAsync(true, planStatus.PendingPlanId);
        var exec = await client.RecoveryExecuteAsync(planStatus.PendingPlanId);
        result.P5LiveVerification = exec.VerificationState;
        result.P5LiveTraces = exec.TracesRemaining;
        string taskFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32", "Tasks", "NcP5EvilTask");
        result.P5LiveDetected = liveDetected;
        result.P5LiveRunAttributed = runAttributed;
        result.P5LiveFileGone = !File.Exists(liveFile);
        result.P5LiveRunGone = !RunValuePresent("NcP5Evil");
        result.P5LiveTaskGone = !File.Exists(taskFile);
        result.P5LiveOk = liveDetected && runAttributed &&
            exec.VerificationState == "remediated-verified" && exec.TracesRemaining == 0 &&
            result.P5LiveFileGone && result.P5LiveRunGone && result.P5LiveTaskGone;

        // -- Rollback: persistence returns from the journal; the detected
        // file itself stays quarantined (restoring it is a separate,
        // explicit owner decision in the Quarantine screen). --
        var rollback = await client.RecoveryRollbackAsync();
        result.P5RollbackOk = rollback.Ok && RunValuePresent("NcP5Evil") && File.Exists(taskFile);

        // -- OFFLINE A: real remediation into the target-local store --
        string offA = Path.Combine(phase5Root, "offline-a");
        await StartScanAndWaitAsync(client, offA);
        var planA = await client.RecoveryOfflinePlanAsync(offA, "C:\\Users\\Victim\\Downloads\\payload.exe");
        await client.AgentConsentAsync(true, planA.PendingPlanId);
        var execA = await client.RecoveryExecuteAsync(planA.PendingPlanId);
        result.P5OfflineVerification = execA.VerificationState;
        result.P5OfflineTraces = execA.TracesRemaining;
        result.P5OfflineOk = execA.VerificationState == "remediated-verified" && execA.TracesRemaining == 0 &&
            !File.Exists(Path.Combine(offA, "Users", "Victim", "Downloads", "payload.exe")) &&
            // The same-name sibling in the Startup folder must be gone
            // too: a plan/verification built on only the named file would
            // leave it behind and still claim remediated-verified.
            !File.Exists(Path.Combine(offA, "Users", "Victim", "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "payload-startup.exe")) &&
            !File.Exists(Path.Combine(offA, "Windows", "System32", "Tasks", "NcP5EvilTask")) &&
            Directory.Exists(Path.Combine(offA, "NovaCleanRecovery", "quarantine"));

        // -- OFFLINE B: hive persistence becomes pending-boot proposals --
        string offB = Path.Combine(phase5Root, "offline-b");
        await StartScanAndWaitAsync(client, offB);
        var planB = await client.RecoveryOfflinePlanAsync(offB, "C:\\Users\\Victim\\Downloads\\payload.exe");
        bool planHasPending = planB.PendingPlanActions.Any(a => a.Type == "boot-pending");
        result.P5OfflinePendingPlanActionTypes = string.Join(",", planB.PendingPlanActions.Select(a => a.Type));
        await client.AgentConsentAsync(true, planB.PendingPlanId);
        var execB = await client.RecoveryExecuteAsync(planB.PendingPlanId);
        result.P5OfflinePendingBootActions = execB.PendingBootActions;
        result.P5OfflinePendingVerification = execB.VerificationState;
        result.P5OfflinePendingOk = planHasPending && execB.PendingBootActions > 0 &&
            File.Exists(Path.Combine(offB, "NovaCleanRecovery", "pending-boot-remediation.json")) &&
            execB.VerificationState == "partially-remediated";
    }

    // ---------------- Phase 4 helpers ----------------

    /// <summary>
    /// The ransomware simulation: creates 30 harmless documents in the
    /// watched folder, rewrites them with random bytes (high entropy),
    /// then mass-renames them with a .locked extension. Waits between
    /// waves so the monitor's 500 ms debounce and on-sight engine scans
    /// keep up — the guard must still see rename-burst + extension-churn
    /// + high-entropy-writes and record an incident. Afterwards every
    /// created file is accounted for: on disk OR in quarantine. Anything
    /// less means containment deleted a file, which must never happen.
    /// </summary>
    private static async Task RunPhase4Burst(SmokeResult result, NovaCleanIpcClient client, string watchedFolder)
    {
        string burstDir = Path.Combine(watchedFolder, "p4-burst");
        Directory.CreateDirectory(burstDir);
        const int count = 30;
        var paths = new List<string>();
        for (int i = 0; i < count; i++)
        {
            string p = Path.Combine(burstDir, "doc-" + i.ToString("D2") + ".txt");
            File.WriteAllText(p, "Quarterly report draft " + i + " - ordinary document text, harmless test fixture.");
            paths.Add(p);
        }
        result.P4FilesCreated = count;
        await Task.Delay(2000);
        using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create())
        {
            foreach (string p in paths)
            {
                byte[] data = new byte[8192];
                rng.GetBytes(data);
                File.WriteAllBytes(p, data);
            }
        }
        await Task.Delay(4000); // let the worker sample entropy + scan before the rename wave
        foreach (string p in paths)
            File.Move(p, p + ".locked");

        var deadline = DateTime.UtcNow.AddSeconds(150);
        IncidentDto? incident = null;
        while (DateTime.UtcNow < deadline)
        {
            var incidents = await client.ProtectionIncidentsAsync();
            incident = incidents.Incidents.FirstOrDefault(i =>
                i.AffectedFiles.Any(a => a.IndexOf("p4-burst", StringComparison.OrdinalIgnoreCase) >= 0));
            if (incident != null) break;
            await Task.Delay(2000);
        }
        if (incident != null)
        {
            result.P4IncidentDetected = true;
            result.P4IncidentScore = incident.Score;
        }
        // Give containment a moment to finish isolating the burst set,
        // then account for every file: disk + quarantine must equal created.
        await Task.Delay(3000);
        int onDisk = Directory.Exists(burstDir)
            ? Directory.EnumerateFiles(burstDir, "*", SearchOption.AllDirectories).Count()
            : 0;
        var quarantine = await client.QuarantineListAsync();
        int inQuarantine = quarantine.Items.Count(i =>
            i.OriginalPath.IndexOf("p4-burst", StringComparison.OrdinalIgnoreCase) >= 0);
        result.P4FilesAccounted = onDisk + inQuarantine;
        result.P4NoDeletionOk = result.P4FilesAccounted == count;
    }

    /// <summary>
    /// Downtime reconciliation proof: stop the service via the SCM, plant
    /// an EICAR file where the monitor watches (it cannot be seen — the
    /// service is stopped), start the service, and require that the file
    /// is quarantined by the start-up reconciliation sweep with the
    /// recovered-late counter moved. Also exercises usb.list.
    /// </summary>
    private static async Task RunPhase4Restart(SmokeResult result, NovaCleanIpcClient client, string watchedFolder)
    {
        RunScService("stop NovaCleanService");
        var stopDeadline = DateTime.UtcNow.AddSeconds(60);
        bool stopped = false;
        while (DateTime.UtcNow < stopDeadline)
        {
            try { await client.HealthAsync(); }
            catch (Exception) { stopped = true; break; }
            await Task.Delay(1000);
        }
        if (!stopped) throw new InvalidOperationException("service did not stop within 60s");

        string planted = Path.Combine(watchedFolder, "eicar-offline-p4.com");
        File.WriteAllText(planted, Eicar);

        RunScService("start NovaCleanService");
        var startDeadline = DateTime.UtcNow.AddSeconds(120);
        HealthResult? health = null;
        while (DateTime.UtcNow < startDeadline)
        {
            try { health = await client.HealthAsync(); break; }
            catch (Exception) { await Task.Delay(1500); }
        }
        if (health == null) throw new InvalidOperationException("service did not answer IPC within 120s of restart");

        var qDeadline = DateTime.UtcNow.AddSeconds(150);
        bool quarantined = false;
        while (DateTime.UtcNow < qDeadline)
        {
            var list = await client.QuarantineListAsync();
            quarantined = list.Items.Any(i =>
                i.OriginalPath.IndexOf("eicar-offline-p4", StringComparison.OrdinalIgnoreCase) >= 0);
            if (quarantined) break;
            await Task.Delay(2000);
        }
        health = await client.HealthAsync();
        result.P4ReconciledCount = health.Monitor.ReconciledEventCount;
        result.P4ReconcileOk = quarantined && result.P4ReconciledCount >= 1;

        var usb = await client.UsbListAsync();
        result.P4UsbListOk = true; // the call itself succeeded and returned an honest state
        result.P4UsbVolumes = usb.Volumes.Length;
    }

    private static void RunScService(string arguments)
    {
        using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
        {
            FileName = "sc.exe",
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        if (p == null) throw new InvalidOperationException("could not start sc.exe " + arguments);
        p.WaitForExit(60000);
    }

    // ---------------- helpers ----------------

    /// <summary>Counts the files the workflow planted in the Phase 3 fixture
    /// tree, walking WITHOUT descending reparse points (the junction loop
    /// must not loop the counter either) and including hidden/system files.</summary>
    private static int CountFixtureFiles(string root)
    {
        int count = 0;
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            string dir = stack.Pop();
            foreach (string f in Directory.EnumerateFiles(dir)) count++;
            foreach (string d in Directory.EnumerateDirectories(dir))
            {
                FileAttributes attrs;
                try { attrs = File.GetAttributes(d); } catch (Exception) { continue; }
                if ((attrs & FileAttributes.ReparsePoint) == 0) stack.Push(d);
            }
        }
        return count;
    }

    private static string? ArgValue(string[] args, string name)
    {
        for (int i = 0; i + 1 < args.Length; i++)
            if (args[i] == name) return args[i + 1];
        return null;
    }

    private static async Task RefreshCurrentViewModel(MainViewModel mainVm)
    {
        if (mainVm.CurrentScreen is UserControl view && view.DataContext is ViewModelBase vm)
        {
            try { await vm.LoadAsync(); }
            catch (Exception) { /* recorded by the view check / crash log paths */ }
        }
    }

    private static async Task CaptureScreen(SmokeResult result, MainWindow window, MainViewModel mainVm,
        string name, string? shotsDir, string file)
    {
        try { mainVm.Navigate(name); }
        catch (Exception ex)
        {
            result.Views.Add(new ViewResult { Name = name, Loaded = false, Error = ex.GetType().Name + ": " + ex.Message, LayoutOk = false });
            return;
        }
        await Task.Delay(400);
        await RefreshCurrentViewModel(mainVm);
        await Task.Delay(300);
        AddViewCheck(result, window, mainVm, name);
        if (shotsDir != null)
            result.Screenshots.Add(CaptureWindow(window, name, Path.Combine(shotsDir, file)));
        Progress("screen done: " + name);
    }

    private static void AddViewCheck(SmokeResult result, MainWindow window, MainViewModel mainVm, string name)
    {
        var vr = new ViewResult { Name = name, Loaded = true, LayoutOk = true };
        try
        {
            if (mainVm.CurrentScreen is not UserControl view)
            {
                vr.Loaded = false;
                vr.Error = "CurrentScreen is not a UserControl.";
                vr.LayoutOk = false;
                result.Views.Add(vr);
                return;
            }
            window.UpdateLayout();
            view.UpdateLayout();
            double vw = view.ActualWidth, vh = view.ActualHeight;
            if (vw <= 0 || vh <= 0)
            {
                vr.LayoutOk = false;
                vr.LayoutError = "view has zero size (" + vw + "x" + vh + ")";
                result.Views.Add(vr);
                return;
            }
            foreach (var el in Descendants(view).OfType<FrameworkElement>())
            {
                if (el.ActualWidth <= 0 && el.ActualHeight <= 0) continue;
                Point tl;
                try { tl = el.TransformToAncestor(view).Transform(new Point(0, 0)); }
                catch (Exception) { continue; }
                double right = tl.X + el.ActualWidth;
                if (tl.X < -1.0 || right > vw + 1.0)
                {
                    vr.LayoutOk = false;
                    vr.LayoutError = el.GetType().Name + " horizontal overflow: [" +
                        tl.X.ToString("0.0") + ".." + right.ToString("0.0") + "] vs view width " + vw.ToString("0.0");
                    break;
                }
                if (!IsInsideScrollViewer(el, view))
                {
                    double bottom = tl.Y + el.ActualHeight;
                    if (tl.Y < -1.0 || bottom > vh + 1.0)
                    {
                        vr.LayoutOk = false;
                        vr.LayoutError = el.GetType().Name + " vertical overflow: [" +
                            tl.Y.ToString("0.0") + ".." + bottom.ToString("0.0") + "] vs view height " + vh.ToString("0.0");
                        break;
                    }
                }
            }
            // Offline-banner consistency: while the view model reports
            // Online, the red offline banner must NOT be visible. (Its
            // IsOffline binding once stuck at the initial "Offline"
            // evaluation and painted the banner over live data — visible
            // in the first published v0.1.2 screenshots. The binding is
            // fixed at the root in ViewModelBase; this asserts it, per
            // screen, so the class can never pass silently again.)
            if (vr.LayoutOk && view.DataContext is ViewModelBase vmBase && vmBase.ServiceState == "Online")
            {
                var red = window.FindResource("Nova.Red") as Brush;
                foreach (var border in Descendants(view).OfType<Border>())
                {
                    if (border.IsVisible && red != null && ReferenceEquals(border.Background, red))
                    {
                        vr.LayoutOk = false;
                        vr.LayoutError = "offline banner (Nova.Red border) is visible while the view model reports Online";
                        break;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            vr.LayoutOk = false;
            vr.LayoutError = ex.GetType().Name + ": " + ex.Message;
        }
        result.Views.Add(vr);
    }

    private static bool IsInsideScrollViewer(DependencyObject el, DependencyObject root)
    {
        DependencyObject? cur = el;
        while (cur != null && cur != root)
        {
            if (cur is ScrollViewer) return true;
            cur = VisualTreeHelper.GetParent(cur);
        }
        return false;
    }

    private static void CheckSidebar(SmokeResult result, MainWindow window)
    {
        try
        {
            var icons = Descendants(window).OfType<Image>()
                .Where(i => (i.Tag as string) == "navicon").ToList();
            if (icons.Count != 9)
            {
                result.SidebarError = "expected 9 nav icons, found " + icons.Count;
                return;
            }
            double w0 = icons[0].ActualWidth, h0 = icons[0].ActualHeight;
            var tops = new List<double>();
            foreach (var icon in icons)
            {
                if (Math.Abs(icon.ActualWidth - w0) > 0.6 || Math.Abs(icon.ActualHeight - h0) > 0.6)
                {
                    result.SidebarError = "nav icon sizes are not uniform";
                    return;
                }
                var p = icon.TransformToAncestor(window).Transform(new Point(0, 0));
                tops.Add(p.Y);
                if (Math.Abs(p.X - icons[0].TransformToAncestor(window).Transform(new Point(0, 0)).X) > 0.6)
                {
                    result.SidebarError = "nav icon left edges are not aligned";
                    return;
                }
            }
            double gap = tops[1] - tops[0];
            for (int i = 1; i < tops.Count; i++)
            {
                if (tops[i] <= tops[i - 1]) { result.SidebarError = "nav icons out of order"; return; }
                if (i > 1 && Math.Abs((tops[i] - tops[i - 1]) - gap) > 1.5)
                {
                    result.SidebarError = "nav icon vertical rhythm is uneven";
                    return;
                }
            }
            result.SidebarOk = true;
        }
        catch (Exception ex)
        {
            result.SidebarError = ex.GetType().Name + ": " + ex.Message;
        }
    }

    private static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            yield return child;
            foreach (var d in Descendants(child)) yield return d;
        }
    }

    // ---------------- screenshot capture ----------------
    // Raw GDI: PrintWindow renders the window into a compatible bitmap,
    // GetDIBits reads the pixels back for the blank-shot variance check,
    // and WPF's own PngBitmapEncoder writes the PNG. No System.Drawing:
    // a UseWPF-only project does not reference System.Drawing.Common
    // (that was CS1069 in the first v0.1.2 CI attempt).

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int Left; public int Top; public int Right; public int Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    private struct BITMAPINFOHEADER
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BITMAPINFO
    {
        public BITMAPINFOHEADER bmiHeader;
        public uint bmiColors0;
    }

    private const uint PwRenderFullContent = 2;
    private const int Srccopy = 0x00CC0020;
    private const int CaptureBlt = 0x40000000;
    private const uint DibRgbColors = 0;

    [DllImport("user32.dll")]
    private static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);

    [DllImport("user32.dll")]
    private static extern IntPtr GetDC(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern int ReleaseDC(IntPtr hwnd, IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleBitmap(IntPtr hdc, int width, int height);

    [DllImport("gdi32.dll")]
    private static extern IntPtr SelectObject(IntPtr hdc, IntPtr obj);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteObject(IntPtr obj);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern bool BitBlt(IntPtr hdcDest, int x, int y, int width, int height,
        IntPtr hdcSrc, int xSrc, int ySrc, int rop);

    [DllImport("gdi32.dll")]
    private static extern int GetDIBits(IntPtr hdc, IntPtr hbmp, uint startScan, uint scanLines,
        byte[] bits, ref BITMAPINFO info, uint colorUse);

    private static ShotResult CaptureWindow(Window window, string screen, string path)
    {
        var shot = new ShotResult { Screen = screen, File = Path.GetFileName(path) };
        IntPtr hdcScreen = IntPtr.Zero, hdcMem = IntPtr.Zero, hBmp = IntPtr.Zero, hOld = IntPtr.Zero;
        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            GetWindowRect(hwnd, out RECT r);
            int w = Math.Max(1, r.Right - r.Left);
            int h = Math.Max(1, r.Bottom - r.Top);

            hdcScreen = GetDC(IntPtr.Zero);
            hdcMem = CreateCompatibleDC(hdcScreen);
            hBmp = CreateCompatibleBitmap(hdcScreen, w, h);
            if (hdcMem == IntPtr.Zero || hBmp == IntPtr.Zero)
                throw new InvalidOperationException("GDI bitmap creation failed.");
            hOld = SelectObject(hdcMem, hBmp);

            bool ok = PrintWindow(hwnd, hdcMem, PwRenderFullContent);
            shot.Method = ok ? "PrintWindow" : "PrintWindow(false)";

            byte[] pixels = ReadPixels(hdcMem, hBmp, w, h);
            int distinct = CountDistinctColors(pixels, w, h);
            if (distinct < 24)
            {
                // Fallback: blit what the screen actually shows at the
                // window's position (the CopyFromScreen equivalent).
                BitBlt(hdcMem, 0, 0, w, h, hdcScreen, r.Left, r.Top, Srccopy | CaptureBlt);
                pixels = ReadPixels(hdcMem, hBmp, w, h);
                distinct = CountDistinctColors(pixels, w, h);
                shot.Method += "+BitBlt(screen)";
            }
            shot.DistinctColors = distinct;

            string? dir = Path.GetDirectoryName(path);
            if (dir != null) Directory.CreateDirectory(dir);
            var source = BitmapSource.Create(w, h, 96, 96, PixelFormats.Bgra32, null, pixels, w * 4);
            source.Freeze();
            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(source));
            using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write))
                encoder.Save(fs);

            shot.Bytes = new FileInfo(path).Length;
            shot.Ok = shot.Bytes > 10000 && shot.DistinctColors >= 24;
        }
        catch (Exception ex)
        {
            shot.Method = "error: " + ex.GetType().Name + ": " + ex.Message;
            shot.Ok = false;
        }
        finally
        {
            if (hOld != IntPtr.Zero && hdcMem != IntPtr.Zero) SelectObject(hdcMem, hOld);
            if (hBmp != IntPtr.Zero) DeleteObject(hBmp);
            if (hdcMem != IntPtr.Zero) DeleteDC(hdcMem);
            if (hdcScreen != IntPtr.Zero) ReleaseDC(IntPtr.Zero, hdcScreen);
        }
        return shot;
    }

    private static byte[] ReadPixels(IntPtr hdc, IntPtr hBmp, int w, int h)
    {
        var info = new BITMAPINFO
        {
            bmiHeader = new BITMAPINFOHEADER
            {
                biSize = (uint)Marshal.SizeOf<BITMAPINFOHEADER>(),
                biWidth = w,
                biHeight = -h, // negative = top-down rows
                biPlanes = 1,
                biBitCount = 32,
                biCompression = 0 // BI_RGB
            }
        };
        var pixels = new byte[w * h * 4];
        int lines = GetDIBits(hdc, hBmp, 0, (uint)h, pixels, ref info, DibRgbColors);
        if (lines != h)
            throw new InvalidOperationException("GetDIBits returned " + lines + " of " + h + " scan lines.");
        return pixels;
    }

    private static int CountDistinctColors(byte[] pixels, int w, int h)
    {
        var set = new HashSet<int>();
        for (int y = 0; y < h; y += 8)
            for (int x = 0; x < w; x += 8)
                set.Add(BitConverter.ToInt32(pixels, (y * w + x) * 4));
        return set.Count;
    }
}
