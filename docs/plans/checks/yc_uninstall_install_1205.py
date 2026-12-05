"""验收脚本:双击新安装包先卸载旧版再装新版(WINCLIENT-UNINSTALL-THEN-INSTALL-1205)。
用法:python <本文件> shape|tests|docs|scope"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
C = "winclient/WinClient.Core/"
A = "winclient/WinClient.App/"
T = "winclient/WinClient.Tests/"
U = "winclient/WinClient.UiTests/"
D = "docs/winclient/"

ALLOWED = {
    C + "Hosting/UiHandover.cs",
    C + "Hosting/ReplaceInstall.cs",
    C + "Hosting/InstallCleanup.cs",
    C + "Hosting/SwitchedStart.cs",
    C + "Kernel/KernelInstaller.cs",
    C + "Diagnostics/DiagnosticsCollector.cs",
    A + "App.xaml.cs",
    A + "Program.cs",
    A + "MainViewModel.cs",
    A + "Hosting/InstallerRunner.cs",
    A + "Hosting/UninstallPrompt.cs",
    A + "Hosting/InstalledUi.cs",
    A + "Hosting/UpdateApplier.cs",
    T + "ReplaceInstallTests.cs",
    T + "InstallCleanupTests.cs",
    T + "UiHandoverTests.cs",
    T + "SwitchedStartTests.cs",
    T + "DiagnosticsCollectorTests.cs",
    U + "ViewModelTests.cs",
    D + "服务化与自启说明.md",
    D + "诊断导出说明.md",
}

TEXTS = [
    "操作未完成，请重试或联系管理员。",
    "数据目录权限没能设好，没有安装。请重启电脑后再试，或联系管理员。",
    "新版程序没能复制到安装目录，电脑上的版本没有变。可能被安全软件拦下了，请允许后再试，或联系管理员。",
    "旧版没能卸载，新版没有安装。请重启电脑后再点一次「安装这个版本」，还不行就联系管理员。",
    "后台服务没能启动。请重启电脑后再试，或联系管理员。",
    "新版本的后台服务未能启动，已改回原来的版本，可以照常连接。请联系管理员。",
    "新版本的后台服务未能启动，原来的版本已经不在，没有改回。请重新安装，或联系管理员。",
    "新版本的后台服务未能启动，改回原来的版本也没成功。请重启电脑，或联系管理员。",
]

CODES = [
    "Ok = 0", "Failed = 1", "DataDirectoryFailed = 20", "CopyFailed = 21", "RetireFailed = 22",
    "ServiceFailed = 23", "RolledBack = 24", "RollbackMissing = 25", "RollbackFailed = 26",
]

HOST = [
    "public interface IReplaceInstallHost",
    "string CopyProgram();",
    "string? RegisteredExecutable();",
    "bool Exists(string path);",
    "Task RetireAsync(string executable);",
    "int CloseInstalledUi();",
    "Task RegisterAsync(string executable);",
    "Task StartAsync();",
    "Task StopAsync();",
    "Task<bool> WaitHealthyAsync(string version);",
    "IReadOnlyList<string> ApplyEntryPoints(string executable, string version);",
    "(int Deleted, int Kept) CleanupOld(string keepExecutable);",
    "void Log(string line);",
]

UPGRADE_TAIL = "安装会先断开连接并卸载旧版（配对和设置保留），装好后再点「连接」，需管理员确认一次。"

SHAPE = [
    (C + "Hosting/UiHandover.cs", [
        'public const string InstalledInstanceName = @"Local\\YuanC-ShowWindow";',
        'public const string SetupInstanceName = @"Local\\YuanC-Setup-ShowWindow";',
        "public static string SingleInstanceName(string currentExecutable, string appRoot)",
    ], []),
    (C + "Hosting/ReplaceInstall.cs", [
        "public enum InstallOutcome", *CODES, *HOST,
        "public static class ReplaceInstall",
        "public static async Task<InstallOutcome> RunAsync(IReplaceInstallHost host, string version)",
        "ServiceInstaller.SwitchesExecutable(",
        "public static class InstallOutcomeText",
        "public static string For(int exitCode)",
        *TEXTS,
    ], []),
    (C + "Hosting/InstallCleanup.cs", [
        "public static class InstallCleanup",
        "public static IReadOnlyList<string> Select(string appRoot, string keepExecutable, IEnumerable<string> appDirectories, string binRoot, string keepKernelVersion, IEnumerable<string> binDirectories)",
        "UpdatePlanner.IsVersionDirectory(",
    ], []),
    (C + "Kernel/KernelInstaller.cs", ["public static string EmbeddedVersion(IKernelSource source)"], []),
    (C + "Diagnostics/DiagnosticsCollector.cs", ['"killswitch-recovery.log", "install.log"]'], []),
    (C + "Hosting/SwitchedStart.cs", ["WaitHealthyAsync("],
     ["FailureMessage", "RolledBackMessage", "NoPreviousMessage", "RollbackNotRunningMessage"]),
    (A + "App.xaml.cs", ["UiHandover.SingleInstanceName("], ['"Local\\YuanC-ShowWindow"']),
    (A + "Program.cs", ['case "--retire":'], []),
    (A + "Hosting/InstallerRunner.cs", [
        "ReplaceInstall.RunAsync(", "IReplaceInstallHost", '"install.log"', '"--retire"',
        "InstalledUi.CloseAll(", "InstallCleanup.Select(", "KernelInstaller.EmbeddedVersion(",
        "HasLinks(", "CreateNoWindow = true", "public static async Task<int> ElevateAsync(string action)",
        "InstallOutcome.DataDirectoryFailed", "UpdateStore(",
    ], ["StartSwitchedAsync", "SwitchedStart.FailureMessage"]),
    (A + "Hosting/InstalledUi.cs", [
        "public static class InstalledUi", "public static int CloseAll()", '"YuanC-Client"',
        "SessionId == 0", "Environment.ProcessId", "CallerIdentity.IsTrusted(",
    ], []),
    (A + "Hosting/UninstallPrompt.cs", ["InstalledUi.CloseAll()", 'ElevateAsync("--uninstall")'], ["CloseRunningUi"]),
    (A + "Hosting/UpdateApplier.cs", ["internal static bool HasLinks(DirectoryInfo directory)"], []),
    (A + "MainViewModel.cs", [
        "internal Func<string, Task<int>> ElevateAsync", "InstallOutcomeText.For(", UPGRADE_TAIL,
    ], ["换成新版，需管理员确认一次"]),
]

TESTS = {
    T + "ReplaceInstallTests.cs": [
        "FreshInstallRegistersStartsChecksThenEntriesAndCleanup",
        "UpgradeRetiresOldClosesUiThenInstallsNew",
        "CopyFailureChangesNothing",
        "RetireFailureInstallsNothing",
        "UnhealthyNewVersionRollsBackToPrevious",
        "StartFailureRollsBackToPrevious",
        "MissingPreviousIsNotRolledBack",
        "FailedRollbackIsReported",
        "FreshInstallFailureDoesNotRollBack",
        "SameExecutableIsNotRetired",
        "EveryRunWritesInstallLog",
        "OutcomeTextsAreTheAgreedTexts",
        "OutcomeCodesAreFixed",
    ],
    T + "InstallCleanupTests.cs": [
        "SelectsOtherVersionDirectoriesOnly",
        "SkipsNonVersionAndForeignDirectories",
        "SelectsNothingWhenKeepIsNotAVersionDirectory",
        "SelectsOldKernelDirectoriesOnly",
        "KeepsKernelDirectoriesWhenKernelVersionUnknown",
    ],
    T + "UiHandoverTests.cs": ["InstalledCopyUsesInstalledInstanceName", "SetupCopyUsesSetupInstanceName"],
    U + "ViewModelTests.cs": ["安装失败时显示退出码对应的原因且不交接"],
    T + "SwitchedStartTests.cs": ["HealthyOnceStatusReportsExpectedVersion", "OuterCancellationStopsWaiting"],
}
TESTS_GONE = {T + "SwitchedStartTests.cs": ["FailureMessageSaysWhatHappened", "MessagesAreTheAgreedTexts"]}
NEW_TEST_FILES = [T + "ReplaceInstallTests.cs", T + "InstallCleanupTests.cs"]

DOCS = [
    (D + "服务化与自启说明.md", ["Local\\YuanC-Setup-ShowWindow", "--retire", "install.log", *TEXTS],
     ["程序版本目录也不自动清理"]),
    (D + "诊断导出说明.md", ["install.log"], []),
]


def squash(text: str) -> str:
    return re.sub(r"\s+", "", text)


def read(rel: str) -> str | None:
    path = ROOT / rel
    return path.read_text(encoding="utf-8-sig") if path.exists() else None


def check(table: list, name: str) -> int:
    bad = []
    for rel, must, never in table:
        text = read(rel)
        if text is None:
            bad.append(f"{rel} 不存在")
            continue
        flat = squash(text)
        bad += [f"{rel} 缺少:{m}" for m in must if squash(m) not in flat]
        bad += [f"{rel} 不该再有:{m}" for m in never if squash(m) in flat]
    for line in bad:
        print(f"{name} 不通过:{line}")
    if not bad:
        print(f"{name} 通过")
    return 1 if bad else 0


def tests() -> int:
    bad = []
    for rel, names in TESTS.items():
        text = read(rel)
        if text is None:
            bad.append(f"{rel} 不存在")
            continue
        bad += [f"{rel} 缺少用例 {n}" for n in names if not re.search(rf"\b{re.escape(n)}\s*\(", text)]
    for rel, names in TESTS_GONE.items():
        text = read(rel) or ""
        bad += [f"{rel} 还留着用例 {n}" for n in names if re.search(rf"\b{re.escape(n)}\s*\(", text)]
    for rel in NEW_TEST_FILES:
        text = read(rel) or ""
        if re.search(r"\bSkip\s*=", text):
            bad.append(f"{rel} 里有 Skip =(把用例标成跳过)")
    for line in bad:
        print(f"TESTS 不通过:{line}")
    if not bad:
        print("TESTS 通过")
    return 1 if bad else 0


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=True).stdout


def scope() -> int:
    try:
        base = git("merge-base", "HEAD", "origin/main").strip()
    except subprocess.CalledProcessError:
        base = "origin/main"
    changed = set(git("-c", "core.quotepath=false", "diff", "--name-only", base).splitlines())
    changed |= set(git("-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard").splitlines())
    extra = sorted(p for p in changed if p and p not in ALLOWED)
    for p in extra:
        print(f"SCOPE 不通过:改了允许面以外的 {p}")
    if not extra:
        print(f"SCOPE 通过(改动 {len(changed)} 个文件)")
    return 1 if extra else 0


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "shape":
        return check(SHAPE, "SHAPE")
    if mode == "docs":
        return check(DOCS, "DOCS")
    if mode == "tests":
        return tests()
    if mode == "scope":
        return scope()
    print("用法:python yc_uninstall_install_1205.py shape|tests|docs|scope")
    return 2


if __name__ == "__main__":
    sys.exit(main())
