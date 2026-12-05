using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;
using WinClient.Core.EnvironmentSupport;
using WinClient.Core.Firewall;
using WinClient.Core.Client;
using WinClient.Core.Network;
using WinClient.Core.Hosting;
using WinClient.Core.Ipc;
using WinClient.Core.Kernel;
using WinClient.Core.Logging;
using WinClient.Core.State;
using WinClient.Core.Update;
using TimeoutException = System.TimeoutException;

namespace WinClient.App.Hosting;

public sealed class InstallerRunner
{
    private readonly ICommandRunner runner = new CommandRunner();
    public static ServiceControllerStatus? ServiceStatus()
    {
        using var service = new ServiceController(ServiceInstaller.ServiceName);
        try { return service.Status; }
        catch (InvalidOperationException ex) when (ex.InnerException is Win32Exception { NativeErrorCode: 1060 }) { return null; }
    }
    public static string CurrentExecutable => Path.GetFullPath(Environment.ProcessPath ?? throw new InvalidOperationException("找不到客户端程序。"));

    /// <summary>只读服务登记的程序路径；读不到或不是本产品的启动命令时返回 null。</summary>
    public static string? RegisteredServiceExecutable()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + ServiceInstaller.ServiceName);
            return UiHandover.ServiceExecutable(key?.GetValue("ImagePath") as string);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException) { return null; }
    }

    public static UiHandoverDecision HandoverDecision()
    {
        var informational = Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        string version;
        try { version = informational is null ? "" : ServiceInstaller.ReleaseVersion(informational); }
        catch (ArgumentException) { version = ""; }
        return UiHandover.Decide(CurrentExecutable, version, UpdatePlanner.DefaultAppRoot,
            RegisteredServiceExecutable(), File.Exists, UiHandover.SameContent);
    }

    public static ProcessStartInfo ElevationInfo(string action)
    {
        if (action is not ("--install" or "--repair" or "--uninstall")) throw new ArgumentException("安装操作无效。");
        return new ProcessStartInfo
        {
            FileName = CurrentExecutable, WorkingDirectory = Path.GetDirectoryName(CurrentExecutable)!,
            Arguments = action, Verb = "runas", UseShellExecute = true, CreateNoWindow = true
        };
    }
    public static async Task<int> ElevateAsync(string action)
    {
        using var process = System.Diagnostics.Process.Start(ElevationInfo(action)) ?? throw new InvalidOperationException("无法打开安装程序。");
        await process.WaitForExitAsync();
        return process.ExitCode;
    }

    public async Task<int> RunAsync(string action)
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidOperationException("此操作需要管理员确认，请从客户端窗口点击安装或修复。");
            switch (action)
            {
                case "--install": return (int)await InstallAsync();
                case "--repair": await StartAsync(); break;
                case "--retire": await RetireInstalledAsync(deleteService: false); break;
                case "--uninstall": await RetireInstalledAsync(deleteService: true); break;
                default: throw new InvalidOperationException("安装操作无效。");
            }
            return 0;
        }
        catch (InvalidOperationException ex) when (ex.Data.Contains("safe") || ex.Message.StartsWith("此操作需要管理员确认", StringComparison.Ordinal))
        { Console.Error.WriteLine(ex.Message); return 1; }
        catch (Exception)
        { Console.Error.WriteLine("操作未完成，请检查管理员权限、安装目录和后台服务状态，再重试或联系管理员。"); return 1; }
    }

    private async Task<InstallOutcome> InstallAsync()
    {
        try { EnsureDataDirectory(); }
        catch (Exception) { return InstallOutcome.DataDirectoryFailed; }
        var informational = Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? throw SafeError("无法读取客户端版本。");
        var version = ServiceInstaller.ReleaseVersion(informational);
        var log = new RedactingLog(new RollingFileLog(Path.Combine(ClientSettings.DataDirectory, "run", "install.log")));
        return await ReplaceInstall.RunAsync(new Host(this, version, log), version);
    }

    private sealed class Host(InstallerRunner owner, string version, RedactingLog log) : IReplaceInstallHost
    {
        public string CopyProgram()
        {
            var destination = ServiceInstaller.InstalledExecutable(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), version);
            static string Hash(string path) { using var file = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(file)); }
            if (ServiceInstaller.ShouldCopy(Hash(CurrentExecutable), File.Exists(destination) ? Hash(destination) : null))
            {
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.Copy(CurrentExecutable, destination, overwrite: true);
                if (ServiceInstaller.ShouldCopy(Hash(CurrentExecutable), Hash(destination))) throw SafeError("程序复制校验失败，请重新安装。");
            }
            return destination;
        }
        public string? RegisteredExecutable() => RegisteredServiceExecutable();
        public bool Exists(string path) => File.Exists(path);
        public async Task RetireAsync(string executable)
        {
            var info = new ProcessStartInfo { FileName = executable, WorkingDirectory = Path.GetDirectoryName(executable)!, UseShellExecute = false, CreateNoWindow = true };
            info.ArgumentList.Add("--retire");
            using var process = Process.Start(info) ?? throw new InvalidOperationException();
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            try { await process.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException) { process.Kill(entireProcessTree: true); throw new TimeoutException(); }
            if (process.ExitCode != 0) throw new InvalidOperationException();
        }
        public int CloseInstalledUi() => InstalledUi.CloseAll();
        public async Task RegisterAsync(string executable)
        {
            await owner.RunCommandAsync(ServiceInstaller.Configure(executable, ServiceStatus() is not null), "配置后台服务失败。");
            await owner.RunCommandAsync(ServiceInstaller.Describe(), "设置后台服务说明失败。");
            await owner.RunCommandAsync(ServiceInstaller.FailureActions(), "设置后台服务自动重启失败。");
            await owner.RunCommandAsync(ServiceInstaller.FailureFlag(), "启用后台服务自动重启失败。");
            using var key = Registry.LocalMachine.CreateSubKey(ServiceInstaller.RunKey, writable: true);
            var value = ServiceInstaller.RunValue(executable);
            if (!string.Equals(key.GetValue(ServiceInstaller.RunValueName) as string, value, StringComparison.Ordinal)) key.SetValue(ServiceInstaller.RunValueName, value, RegistryValueKind.String);
        }
        public Task StartAsync() => owner.StartAsync();
        public Task StopAsync() => owner.StopServiceAsync();
        public Task<bool> WaitHealthyAsync(string expected)
        {
            var host = new UpdateWindowsHost();
            return SwitchedStart.WaitHealthyAsync(host.ReadStatusAsync, expected, () => host.Now, host.DelayAsync);
        }
        public IReadOnlyList<string> ApplyEntryPoints(string executable, string release)
        {
            try
            {
                var failed = EntryPoints.ForMachine().Apply(executable, release);
                Report(failed, EntryPoints.ApplyFailedSuffix);
                return failed;
            }
            catch (Exception) { return [EntryPoints.StartMenuItem, EntryPoints.DesktopItem, EntryPoints.UninstallItem]; }
        }
        public (int Deleted, int Kept) CleanupOld(string keepExecutable)
        {
            var deleted = 0; var kept = 0;
            try
            {
                var appRoot = UpdatePlanner.DefaultAppRoot;
                var binRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), ClientSettings.ProductName, "bin");
                string kernel;
                try { kernel = KernelInstaller.EmbeddedVersion(new EmbeddedKernelSource()); } catch (Exception) { kernel = ""; }
                var appDirectories = Directory.Exists(appRoot) ? Directory.GetDirectories(appRoot) : [];
                var binDirectories = Directory.Exists(binRoot) ? Directory.GetDirectories(binRoot) : [];
                foreach (var directory in InstallCleanup.Select(appRoot, keepExecutable, appDirectories, binRoot, kernel, binDirectories))
                {
                    try { if (UpdateApplier.HasLinks(new DirectoryInfo(directory))) { kept++; continue; } Directory.Delete(directory, recursive: true); deleted++; }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { kept++; }
                }
            }
            catch (Exception) { }
            return (deleted, kept);
        }
        public void Log(string line) { try { log.Write(line); } catch (Exception) { } }
    }

    private async Task StartAsync()
    {
        EnsureDataDirectory();
        var status = ServiceStatus() ?? throw SafeError("后台服务尚未安装，请先安装。");
        if (status == ServiceControllerStatus.Running) return;
        if (status == ServiceControllerStatus.StopPending) await WaitForAsync(ServiceControllerStatus.Stopped);
        if (ServiceStatus() != ServiceControllerStatus.StartPending)
            await RunCommandAsync(ServiceInstaller.Start(), "启动后台服务失败。");
        await WaitForAsync(ServiceControllerStatus.Running);
    }

    private async Task RetireInstalledAsync(bool deleteService)
    {
        // Only a deliberate uninstall requests disconnect; stopping the service alone never does.
        using var pipe = new NamedPipeClientStream(".", ControlService.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        var connected = false;
        try { await pipe.ConnectAsync(3000); connected = true; }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException) { }
        if (connected && !PipePeer.VerifyServer(pipe, UpdatePlanner.DefaultAppRoot))
        {
            // 连到的不是本产品的后台服务：不向它发任何指令，断开后按未联系上处理。
            Console.Error.WriteLine("后台服务身份核验失败，按未联系上处理。");
            pipe.Dispose();
            connected = false;
        }
        if (connected)
        {
            using var client = new ControlClient(pipe);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var response = await client.SendAsync("disconnect", cancellationToken: timeout.Token);
            if (!response.Ok || response.Snapshot is not { ProtectionActive: false, State: ConnectionState.Disconnected })
                throw SafeError("未能撤销断网保护，卸载已停止，请联系管理员。");
            if (response.Snapshot?.Message?.Contains(KillSwitchApplier.NoRecordRemoveWarning, StringComparison.Ordinal) == true)
                Console.Error.WriteLine(KillSwitchApplier.NoRecordRemoveWarning);
            await StopServiceAsync();
        }
        else
        {
            // 管道被占满或被冒名时服务不可达：先停服务（避免它再加规则），再由卸载程序自己撤掉断网保护。
            Console.Error.WriteLine("无法联系后台服务，将在停止服务后直接恢复网络。");
            await StopServiceAsync();
            try
            {
                var applier = new KillSwitchApplier(Path.Combine(ClientSettings.DataDirectory, "run"), wfp: WfpEngine.CreateProduction(), routes: new RouteGuard());
                await applier.RemoveAsync();
                if (applier.LastRemoveWarning is not null) Console.Error.WriteLine(applier.LastRemoveWarning);
            }
            catch (Exception)
            {
                // 撤防失败时保留服务与自启值：下次开机服务仍能按期望状态接管保护，比留一套没人管的阻止规则安全。
                throw SafeError("未能撤销断网保护，卸载已停止，请联系管理员。");
            }
            // 撤防之后恢复连接期间关掉的网卡 IPv6 绑定;失败只提示,卸载继续。
            try
            {
                var nicWarning = await new NicGuard(Path.Combine(ClientSettings.DataDirectory, "run"), new SystemAdapterProbe()).RestoreAsync();
                if (nicWarning is not null) Console.Error.WriteLine(nicWarning);
            }
            catch (Exception)
            {
                Console.Error.WriteLine("网卡的 IPv6 未能恢复,请重试或联系管理员。");
            }
        }
        if (deleteService && ServiceStatus() is not null) await RunCommandAsync(ServiceInstaller.Delete(), "删除后台服务失败。");
        if (!deleteService)
        {
            try { var store = new UpdateStore(); if (store.HasPending) store.DeletePending(); }
            catch (Exception) { throw SafeError("更新记录没能清掉，卸载旧版已停止。"); }
        }
        using var key = Registry.LocalMachine.OpenSubKey(ServiceInstaller.RunKey, writable: true);
        key?.DeleteValue(ServiceInstaller.RunValueName, throwOnMissingValue: false);
        Report(EntryPoints.ForMachine().Remove(), EntryPoints.RemoveFailedSuffix);
    }
    private async Task StopServiceAsync()
    {
        var status = ServiceStatus();
        if (status is null || status == ServiceControllerStatus.Stopped) return;
        if (status != ServiceControllerStatus.StopPending) await RunCommandAsync(ServiceInstaller.Stop(), "停止后台服务失败。");
        await WaitForAsync(ServiceControllerStatus.Stopped);
    }
    private async Task RunCommandAsync(string[] arguments, string error)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var result = await runner.RunAsync(ServiceInstaller.CreateStartInfo(Environment.SystemDirectory, arguments), timeout.Token);
        if (result.ExitCode != 0) throw SafeError(error);
    }
    private static async Task WaitForAsync(ServiceControllerStatus expected)
    {
        var elapsed = Stopwatch.StartNew();
        while (elapsed.Elapsed < TimeSpan.FromSeconds(30))
        {
            if (ServiceStatus() == expected) return;
            await Task.Delay(250);
        }
        throw SafeError("等待后台服务响应超时，请稍后重试。");
    }
    private static InvalidOperationException SafeError(string message)
    {
        var error = new InvalidOperationException(message); error.Data["safe"] = true; return error;
    }

    private static void Report(IReadOnlyList<string> failed, string suffix)
    {
        if (EntryPoints.Describe(failed, suffix) is { } text) Console.Error.WriteLine(text);
    }

    private static void EnsureDataDirectory()
    {
        try { DataDirectorySecurity.EnsureHardened(ClientSettings.DataDirectory); }
        catch (Exception) { throw SafeError("数据目录权限设置失败，请以管理员身份重试或联系管理员。"); }
    }
}
