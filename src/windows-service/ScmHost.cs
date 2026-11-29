using System.Runtime.InteropServices;

namespace NovaClean.Service;

/// <summary>
/// Minimal Windows Service Control Manager host implemented with P/Invoke to
/// advapi32.dll — no hosting packages. Implements the documented SCM protocol:
/// StartServiceCtrlDispatcher -> RegisterServiceCtrlHandlerEx -> SetServiceStatus
/// transitions (START_PENDING -> RUNNING -> STOP_PENDING -> STOPPED), and handles
/// STOP / SHUTDOWN control codes. Interrogate is answered by re-reporting status.
/// </summary>
internal static class ScmHost
{
    public const string ServiceName = "NovaCleanService";

    private const int SERVICE_WIN32_OWN_PROCESS = 0x00000010;
    private const int SERVICE_ACCEPT_STOP = 0x00000001;
    private const int SERVICE_ACCEPT_SHUTDOWN = 0x00000004;
    private const int SERVICE_CONTROL_STOP = 0x00000001;
    private const int SERVICE_CONTROL_INTERROGATE = 0x00000004;
    private const int SERVICE_CONTROL_SHUTDOWN = 0x00000005;
    private const int NO_ERROR = 0;
    private const int ERROR_CALL_NOT_IMPLEMENTED = 120;

    private enum ServiceState : uint
    {
        Stopped = 1, StartPending = 2, StopPending = 3, Running = 4,
        ContinuePending = 5, PausePending = 6, Paused = 7
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public int dwServiceType;
        public ServiceState dwCurrentState;
        public int dwControlsAccepted;
        public int dwWin32ExitCode;
        public int dwServiceSpecificExitCode;
        public int dwCheckPoint;
        public int dwWaitHint;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SERVICE_TABLE_ENTRY
    {
        public string lpServiceName;
        public ServiceMainFunction lpServiceProc;
    }

    private delegate void ServiceMainFunction(int dwNumServicesArgs, IntPtr lpServiceArgVectors);
    private delegate int HandlerExFunction(int dwControl, int dwEventType, IntPtr lpEventData, IntPtr lpContext);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool StartServiceCtrlDispatcher(SERVICE_TABLE_ENTRY[] lpServiceTable);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerEx(string lpServiceName, HandlerExFunction lpHandlerProc, IntPtr lpContext);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetServiceStatus(IntPtr hServiceStatus, ref SERVICE_STATUS lpServiceStatus);

    private static ServiceCore? _core;
    private static IntPtr _statusHandle;
    private static SERVICE_STATUS _status;
    // Delegates must be kept alive for the process lifetime or the GC can collect
    // the unmanaged callbacks.
    private static ServiceMainFunction? _mainDelegate;
    private static HandlerExFunction? _handlerDelegate;

    public static int Run(ServiceCore core)
    {
        _core = core;
        _mainDelegate = ServiceMain;
        _handlerDelegate = HandlerEx;
        var table = new SERVICE_TABLE_ENTRY[]
        {
            new SERVICE_TABLE_ENTRY { lpServiceName = ServiceName, lpServiceProc = _mainDelegate },
            new SERVICE_TABLE_ENTRY { lpServiceName = null!, lpServiceProc = null! }
        };
        if (!StartServiceCtrlDispatcher(table))
            return Marshal.GetLastWin32Error();
        return 0;
    }

    private static void ServiceMain(int argc, IntPtr argv)
    {
        _handlerDelegate = HandlerEx;
        _statusHandle = RegisterServiceCtrlHandlerEx(ServiceName, _handlerDelegate, IntPtr.Zero);
        if (_statusHandle == IntPtr.Zero)
            return;
        _status = new SERVICE_STATUS
        {
            dwServiceType = SERVICE_WIN32_OWN_PROCESS,
            dwControlsAccepted = 0,
            dwWin32ExitCode = NO_ERROR
        };
        Report(ServiceState.StartPending, 30000);
        // v0.9.1: Start() can legitimately take minutes on a real machine
        // (data-dir ACL repair, self-protection verification, profile
        // enumeration, monitor reconciliation). 151 seconds was measured
        // on the owner's PC — long enough that Start-Service reported the
        // start as failed while the process later came up. A single
        // START_PENDING report makes the SCM stop waiting after the one
        // wait hint; heartbeat the pending state (each Report increments
        // the checkpoint) until Start() returns, so a slow start is
        // reported as still starting instead of failed.
        using var startHeartbeat = new Timer(_ =>
        {
            if (_status.dwCurrentState == ServiceState.StartPending)
                Report(ServiceState.StartPending, 30000);
        }, null, 10000, 10000);
        try
        {
            _core!.Start();
            startHeartbeat.Dispose();
            _status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
            Report(ServiceState.Running, 0);
            _core.WaitForStop();
        }
        catch (Exception ex)
        {
            // Never die silently: the failure goes to the state-directory
            // startup log (and the event log) before the SCM exit code is set.
            try { _core!.LogStartupFailure(ex); } catch { /* best effort on the failure path */ }
            _status.dwWin32ExitCode = 1064; // ERROR_EXCEPTION_IN_SERVICE
        }
        Report(ServiceState.StopPending, 10000);
        try { _core!.Stop(); } catch { /* best effort on shutdown path */ }
        _status.dwControlsAccepted = 0;
        Report(ServiceState.Stopped, 0);
    }

    private static int HandlerEx(int control, int eventType, IntPtr eventData, IntPtr context)
    {
        switch (control)
        {
            case SERVICE_CONTROL_STOP:
            case SERVICE_CONTROL_SHUTDOWN:
                Report(ServiceState.StopPending, 10000);
                _core?.RequestStop();
                return NO_ERROR;
            case SERVICE_CONTROL_INTERROGATE:
                Report(_status.dwCurrentState, 0);
                return NO_ERROR;
            default:
                return ERROR_CALL_NOT_IMPLEMENTED;
        }
    }

    private static readonly object _reportLock = new object();

    private static void Report(ServiceState state, int waitHintMs)
    {
        // Locked since v0.9.1: the START_PENDING heartbeat timer reports
        // from a thread-pool thread while the control handler reports
        // from the SCM thread; the shared _status struct must not tear.
        lock (_reportLock)
        {
            _status.dwCurrentState = state;
            _status.dwWaitHint = waitHintMs;
            _status.dwCheckPoint = state == ServiceState.Running || state == ServiceState.Stopped ? 0 : _status.dwCheckPoint + 1;
            if (_statusHandle != IntPtr.Zero)
                SetServiceStatus(_statusHandle, ref _status);
        }
    }
}
