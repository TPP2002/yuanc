namespace WinClient.Core.Hosting;

public enum InstallOutcome
{
    Ok = 0,
    Failed = 1,
    DataDirectoryFailed = 20,
    CopyFailed = 21,
    RetireFailed = 22,
    ServiceFailed = 23,
    RolledBack = 24,
    RollbackMissing = 25,
    RollbackFailed = 26,
}

public interface IReplaceInstallHost
{
    string CopyProgram();
    string? RegisteredExecutable();
    bool Exists(string path);
    Task RetireAsync(string executable);
    int CloseInstalledUi();
    Task RegisterAsync(string executable);
    Task StartAsync();
    Task StopAsync();
    Task<bool> WaitHealthyAsync(string version);
    IReadOnlyList<string> ApplyEntryPoints(string executable, string version);
    (int Deleted, int Kept) CleanupOld(string keepExecutable);
    void Log(string line);
}

public static class ReplaceInstall
{
    public static async Task<InstallOutcome> RunAsync(IReplaceInstallHost host, string version)
    {
        host.Log($"安装开始:这个文件是 {version}。");
        string target;
        try { target = host.CopyProgram(); }
        catch (Exception ex) { host.Log($"复制程序失败:{ex.GetType().Name}。"); return InstallOutcome.CopyFailed; }
        var previous = host.RegisteredExecutable();
        var replacing = ServiceInstaller.SwitchesExecutable(previous, target);
        var previousVersion = previous is null ? "" : Path.GetFileName(Path.GetDirectoryName(previous)) ?? "";
        host.Log(previous is null ? "没有已装的后台服务。" : $"已装的是 {previousVersion}。");
        if (replacing)
        {
            try { await host.RetireAsync(target); }
            catch (Exception ex) { host.Log($"卸载旧版失败:{ex.GetType().Name}。新版没有安装。"); return InstallOutcome.RetireFailed; }
            host.Log("旧版已卸载。");
            var count = host.CloseInstalledUi();
            host.Log($"关掉旧版界面 {count} 个。");
        }
        try
        {
            await host.RegisterAsync(target);
            await host.StartAsync();
            if (!await host.WaitHealthyAsync(version)) throw new TimeoutException();
        }
        catch (Exception ex)
        {
            host.Log($"新版后台没起来:{ex.GetType().Name}。");
            if (!replacing) return InstallOutcome.ServiceFailed;
            if (!host.Exists(previous!)) { host.Log("旧版程序已不在,没有改回。"); return InstallOutcome.RollbackMissing; }
            try { await host.StopAsync(); await host.RegisterAsync(previous!); await host.StartAsync(); }
            catch (Exception rollback) { host.Log($"改回旧版失败:{rollback.GetType().Name}。"); return InstallOutcome.RollbackFailed; }
            host.ApplyEntryPoints(previous!, previousVersion);
            host.Log($"已改回 {previousVersion}。");
            return InstallOutcome.RolledBack;
        }
        host.Log("新版后台已应答。");
        var failed = host.ApplyEntryPoints(target, version);
        if (failed.Count > 0) host.Log($"{string.Join("、", failed)}没有建成。");
        var (deleted, kept) = host.CleanupOld(target);
        host.Log($"清理旧版本:删掉 {deleted} 个,留下 {kept} 个。");
        host.Log("安装完成。");
        return InstallOutcome.Ok;
    }
}

public static class InstallOutcomeText
{
    public static string For(int exitCode) => exitCode switch
    {
        0 => "",
        20 => "数据目录权限没能设好，没有安装。请重启电脑后再试，或联系管理员。",
        21 => "新版程序没能复制到安装目录，电脑上的版本没有变。可能被安全软件拦下了，请允许后再试，或联系管理员。",
        22 => "旧版没能卸载，新版没有安装。请重启电脑后再点一次「安装这个版本」，还不行就联系管理员。",
        23 => "后台服务没能启动。请重启电脑后再试，或联系管理员。",
        24 => "新版本的后台服务未能启动，已改回原来的版本，可以照常连接。请联系管理员。",
        25 => "新版本的后台服务未能启动，原来的版本已经不在，没有改回。请重新安装，或联系管理员。",
        26 => "新版本的后台服务未能启动，改回原来的版本也没成功。请重启电脑，或联系管理员。",
        _ => "操作未完成，请重试或联系管理员。",
    };
}
