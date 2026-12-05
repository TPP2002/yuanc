using System.ComponentModel;
using System.Diagnostics;
using WinClient.Core.Ipc;
using WinClient.Core.Update;

namespace WinClient.App.Hosting;

/// <summary>关掉安装目录里还开着的本产品界面，不动本进程和会话 0 里的服务进程。</summary>
public static class InstalledUi
{
    public const string ProcessName = "YuanC-Client";
    public static int CloseAll()
    {
        var closed = 0;
        foreach (var process in Process.GetProcessesByName(ProcessName))
        {
            try
            {
                if (process.Id == Environment.ProcessId || process.SessionId == 0) continue;
                if (process.MainModule?.FileName is { } image && CallerIdentity.IsTrusted(image, UpdatePlanner.DefaultAppRoot))
                {
                    process.Kill();
                    process.WaitForExit(5000);
                    closed++;
                }
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException) { }
            finally { process.Dispose(); }
        }
        return closed;
    }
}
