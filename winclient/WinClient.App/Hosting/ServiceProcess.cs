using System.Runtime.InteropServices;

namespace WinClient.App.Hosting;

/// <summary>问服务管理器:某个服务正在运行的进程号。普通权限就能查,不打开目标进程。</summary>
internal static class ServiceProcess
{
    /// <summary>服务没有安装、不在运行或查不到时返回 null。</summary>
    public static uint? RunningId(string serviceName)
    {
        var manager = IntPtr.Zero;
        var service = IntPtr.Zero;
        try
        {
            manager = ServiceNative.OpenSCManagerW(null, null, ServiceNative.ManagerConnect);
            if (manager == IntPtr.Zero) return null;
            service = ServiceNative.OpenServiceW(manager, serviceName, ServiceNative.ServiceQueryStatus);
            if (service == IntPtr.Zero) return null;
            if (!ServiceNative.QueryServiceStatusEx(service, ServiceNative.ScStatusProcessInfo, out var status,
                (uint)Marshal.SizeOf<ServiceNative.ServiceStatusProcess>(), out _)) return null;
            return status.CurrentState == ServiceNative.ServiceRunning && status.ProcessId != 0 ? status.ProcessId : null;
        }
        finally
        {
            if (service != IntPtr.Zero) ServiceNative.CloseServiceHandle(service);
            if (manager != IntPtr.Zero) ServiceNative.CloseServiceHandle(manager);
        }
    }

    private static class ServiceNative
    {
        public const uint ManagerConnect = 0x0001;
        public const uint ServiceQueryStatus = 0x0004;
        public const int ScStatusProcessInfo = 0;
        public const uint ServiceRunning = 0x00000004;

        [StructLayout(LayoutKind.Sequential)]
        public struct ServiceStatusProcess
        {
            public uint ServiceType;
            public uint CurrentState;
            public uint ControlsAccepted;
            public uint Win32ExitCode;
            public uint ServiceSpecificExitCode;
            public uint CheckPoint;
            public uint WaitHint;
            public uint ProcessId;
            public uint ServiceFlags;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern IntPtr OpenServiceW(IntPtr manager, string serviceName, uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool QueryServiceStatusEx(IntPtr service, int infoLevel, out ServiceStatusProcess buffer, uint bufferSize, out uint bytesNeeded);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseServiceHandle(IntPtr handle);
    }
}
