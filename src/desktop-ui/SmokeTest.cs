using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using NovaClean.Desktop.ViewModels;
using NovaClean.Desktop.Views;
using NovaClean.Ipc;
using DrawingBitmap = System.Drawing.Bitmap;
using DrawingGraphics = System.Drawing.Graphics;
using DrawingSize = System.Drawing.Size;

namespace NovaClean.Desktop;

/// <summary>
/// Hidden CI smoke mode (`NovaClean.exe --smoke-test`), added in v0.1.2 after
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
///      PW_RENDERFULLCONTENT, CopyFromScreen fallback), each verified
///      non-blank by pixel variance — the owner's design-review evidence.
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
        public List<ShotResult> Screenshots { get; } = new List<ShotResult>();
        public bool CrashLogPresent { get; set; }
        public double WindowWidth { get; set; }
        public double WindowHeight { get; set; }
        public List<string> Errors { get; } = new List<string>();
        public bool Passed { get; set; }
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
        string? scanDir = ArgValue(args, "--smoke-scan-dir");
        string? shotsDir = ArgValue(args, "--smoke-screenshots");
        var client = AppServices.Client;

        try
        {
            // ---- 1. IPC liveness (the v0.1.1 pipe-ACL fault dies here) ----
            HealthResult? health = null;
            try
            {
                health = await client.HealthAsync();
                result.ServiceConnected = true;
                result.HealthServiceState = health.ServiceState;
                result.HealthEngineAvailable = health.EngineAvailable;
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
                var scanDeadline = DateTime.UtcNow.AddSeconds(90);
                while (DateTime.UtcNow < scanDeadline)
                {
                    var st = await client.ScanStatusAsync();
                    if (st.State == "running" && st.FilesScanned > 0) { midScan = true; break; }
                    if (st.State != "running") break;
                    await Task.Delay(300);
                }
                result.ScanRunningCapturedMidScan = midScan;
                await RefreshCurrentViewModel(mainVm);
                await Task.Delay(300);
                AddViewCheck(result, window, mainVm, "ScanRunning");
                if (shotsDir != null)
                    result.Screenshots.Add(CaptureWindow(window, "ScanRunning", Path.Combine(shotsDir, "scan-running.png")));
                // Poll to completion for the scan assertions.
                var deadline = DateTime.UtcNow.AddSeconds(300);
                ScanStatusResult? final = null;
                while (DateTime.UtcNow < deadline)
                {
                    final = await client.ScanStatusAsync();
                    if (final.State != "running") break;
                    await Task.Delay(1000);
                }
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
            await CaptureScreen(result, window, mainVm, "Quarantine", shotsDir, "quarantine.png");
            await CaptureScreen(result, window, mainVm, "Protection", shotsDir, "protection.png");
            await CaptureScreen(result, window, mainVm, "Updates", shotsDir, "updates.png");
            await CaptureScreen(result, window, mainVm, "Settings", shotsDir, "settings.png");
            await CaptureScreen(result, window, mainVm, "AgentAccess", shotsDir, "agent-access.png");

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
            (!result.QuarantineSeeded || result.QuarantineItemPresent) &&
            (shotsDir == null || (result.Screenshots.Count == 9 && result.Screenshots.All(s => s.Ok))) &&
            !result.CrashLogPresent;

        try
        {
            string? dir = Path.GetDirectoryName(outPath);
            if (dir != null) Directory.CreateDirectory(dir);
            File.WriteAllText(outPath, JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch (Exception)
        {
            return 3; // cannot even report — treat as infrastructure failure
        }
        return result.Passed ? 0 : 2;
    }

    // ---------------- helpers ----------------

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

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int Left; public int Top; public int Right; public int Bottom; }

    [DllImport("user32.dll")]
    private static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);

    private static ShotResult CaptureWindow(Window window, string screen, string path)
    {
        var shot = new ShotResult { Screen = screen, File = Path.GetFileName(path) };
        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            GetWindowRect(hwnd, out RECT r);
            int w = Math.Max(1, r.Right - r.Left);
            int h = Math.Max(1, r.Bottom - r.Top);
            using (var bmp = new DrawingBitmap(w, h, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
            {
                using (var g = DrawingGraphics.FromImage(bmp))
                {
                    IntPtr hdc = g.GetHdc();
                    bool ok = PrintWindow(hwnd, hdc, 2); // PW_RENDERFULLCONTENT
                    g.ReleaseHdc(hdc);
                    shot.Method = ok ? "PrintWindow" : "PrintWindow(false)";
                }
                int distinct = CountDistinctColors(bmp);
                if (distinct < 24)
                {
                    using (var g = DrawingGraphics.FromImage(bmp))
                        g.CopyFromScreen(r.Left, r.Top, 0, 0, new DrawingSize(w, h));
                    distinct = CountDistinctColors(bmp);
                    shot.Method += "+CopyFromScreen";
                }
                string? dir = Path.GetDirectoryName(path);
                if (dir != null) Directory.CreateDirectory(dir);
                bmp.Save(path, System.Drawing.Imaging.ImageFormat.Png);
                shot.DistinctColors = distinct;
            }
            shot.Bytes = new FileInfo(path).Length;
            shot.Ok = shot.Bytes > 10000 && shot.DistinctColors >= 24;
        }
        catch (Exception ex)
        {
            shot.Method = "error: " + ex.GetType().Name + ": " + ex.Message;
            shot.Ok = false;
        }
        return shot;
    }

    private static int CountDistinctColors(DrawingBitmap bmp)
    {
        var set = new HashSet<int>();
        for (int y = 0; y < bmp.Height; y += 8)
            for (int x = 0; x < bmp.Width; x += 8)
                set.Add(bmp.GetPixel(x, y).ToArgb());
        return set.Count;
    }
}
