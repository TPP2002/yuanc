"""验收脚本:Windows 防火墙服务没在运行、系统过滤层还在时照常连接,只靠过滤层拦截;撤销等服务恢复后补做还原(WINCLIENT-FW-FILTER-ONLY-1204)。
用法:python <本文件> shape|tests|scope|write-tests"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PLANNER = "winclient/WinClient.Core/Firewall/KillSwitchPlanner.cs"
APPLIER = "winclient/WinClient.Core/Firewall/KillSwitchApplier.cs"
CONTROLLER = "winclient/WinClient.Core/Client/ClientController.cs"
NEW_TESTS = "winclient/WinClient.Tests/FirewallFilterOnlyTests.cs"
OLD_TESTS = "winclient/WinClient.Tests/FirewallServiceStoppedTests.cs"
TESTS = {
    NEW_TESTS: "docs/plans/checks/yc_fw_filter_only_1204_tests.txt",
    OLD_TESTS: "docs/plans/checks/yc_fw_filter_only_1204_stopped_tests.txt",
}
ALLOWED = {PLANNER, APPLIER, CONTROLLER, NEW_TESTS, OLD_TESTS}

# 每个文件的改法,一条是(怎么改, 改动前文件里的那一行, 要加进去或换上去的行),按次序套。
# after 加在那一行后面,before 加在那一行前面,replace 把那一行换掉(换成零行就是删掉);
# 这三种要求套到这一条时那一行在文件里正好出现一次。replace_all 把出现的每一处都换掉(至少一处)。
# 比对时每行去掉首尾空白;空行、以 // 开头的注释行不算。
PLANNER_EDITS = [
    ("replace", r'''script.AppendLine("$fwService = try { [string](Get-Service -Name MpsSvc -ErrorAction Stop).Status } catch { 'Missing' }");''', [
        "script.Append(ServiceCheck);",
    ]),
    ("replace", r'''script.AppendLine("if ($fwService -ne 'Running') { Write-Output ('YUANC-FW-SERVICE=' + $fwService); exit 4 }");''', []),
    ("after", 'public const string KernelDirectRule = Prefix + "KernelDirect";', [
        "public const string ServiceCheck =",
        r'''"$fwService = try { [string](Get-Service -Name MpsSvc -ErrorAction Stop).Status } catch { 'Missing' }\n" +''',
        r'''"if ($fwService -ne 'Running') { Write-Output ('YUANC-FW-SERVICE=' + $fwService); exit 4 }\n";''',
    ]),
    ("before", "if (updateExistingState)", [
        "if (updateExistingState || actions.OfType<RestoreProfileDefault>().Any()) script.Append(ServiceCheck);",
    ]),
    ("after", "case RecoverFallback:", ["script.Append(ServiceCheck);"]),
    ("after", "case Patrol appsPatrol when !appsPatrol.EnforceDefaultBlock:", ["script.Append(ServiceCheck);"]),
    ("after", "case Patrol patrol:", ["script.Append(ServiceCheck);"]),
]
APPLIER_EDITS = [
    ("after", "string? LastRemoveWarning => null;", ["string? FilterOnlyStatus => null;"]),
    ("after", 'public const string ServiceStatusPrefix = "YUANC-FW-SERVICE=";', [
        'public const string ServiceBackMarker = "YuanC-FW-Service";',
        'public const string RestoreDeferredWarning = "Windows 防火墙服务没在运行，系统防火墙里本软件改过的设置暂时还原不了，'
        '服务恢复后自动还原；上不了网就重启电脑。";',
        r'''public const string ServiceStatusScript = "$ErrorActionPreference = 'Stop'\n" + KillSwitchPlanner.ServiceCheck + "Write-Output ('YUANC-FW-SERVICE=' + $fwService)\nexit 0\n";''',
    ]),
    ("after", "internal TimeSpan ScriptTimeout { get; init; } = TimeSpan.FromSeconds(180);", [
        "internal Func<Task> RestoreRetryDelay { get; init; } = () => Task.Delay(TimeSpan.FromSeconds(60));",
        "private Task? restoreRetry;",
    ]),
    ("replace", "public bool HasPendingState => File.Exists(StatePath);", [
        "public bool HasPendingState => File.Exists(StatePath) || File.Exists(FilterOnlyPath);",
        "public string FilterOnlyPath { get; }",
        "public bool RestoreDeferred { get; private set; }",
        "private bool FilterGateAvailable => wfp is not null && !File.Exists(wfpOffPath);",
        "public string? FilterOnlyStatus",
        "{",
        "get",
        "{",
        "try",
        "{",
        "if (!File.Exists(FilterOnlyPath)) return null;",
        "using var json = JsonDocument.Parse(File.ReadAllText(FilterOnlyPath));",
        'return json.RootElement.TryGetProperty("status", out var status) && status.ValueKind == JsonValueKind.String ? status.GetString() : "";',
        "}",
        "catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)",
        '{ return ""; }',
        "}",
        "}",
    ]),
    ("replace", "using var json = JsonDocument.Parse(File.ReadAllText(StatePath));", [
        "using var json = JsonDocument.Parse(File.ReadAllText(File.Exists(StatePath) ? StatePath : FilterOnlyPath));",
    ]),
    ("after", 'StatePath = Path.Combine(runDirectory, "killswitch-state.json");', [
        'FilterOnlyPath = Path.Combine(runDirectory, "killswitch-filter-only.json");',
    ]),
    ("replace", "var record = KillSwitchRecord.Read(StatePath);", [
        "var record = KillSwitchRecord.Read(StatePath) ?? KillSwitchRecord.Read(FilterOnlyPath);",
    ]),
    ("replace", 'await RunActionsAsync(actions, "换登录放行").ConfigureAwait(false);', [
        "if (File.Exists(StatePath))",
        "{",
        'try { await RunActionsAsync(actions, "换登录放行").ConfigureAwait(false); }',
        "catch (FirewallServiceStoppedException stopped) when (!wfpFailed && FilterGateAvailable) { WriteFilterOnly([], stopped.Status); }",
        "}",
        'else if (!wfpFailed) WriteFilterOnly(actions, FilterOnlyStatus ?? "");',
    ]),
    ("replace", "var script = KillSwitchPlanner.ToPowerShellScript([new Patrol(expectedRules.ToArray(), "
                "EnforceDefaultBlock: enforceDefaultBlock)], StatePath, AuditPath);", [
        "var filterOnly = File.Exists(FilterOnlyPath);",
        "var filterOnlyWithoutRecord = filterOnly && !File.Exists(StatePath);",
        "var script = filterOnlyWithoutRecord ? ServiceStatusScript : KillSwitchPlanner.ToPowerShellScript("
        "[new Patrol(expectedRules.ToArray(), EnforceDefaultBlock: enforceDefaultBlock)], StatePath, AuditPath);",
    ]),
    ("replace", 'if (result.ExitCode != 0 || ElapsedMilliseconds(started) >= 30000) WriteLog(FormatResultLog("巡检", result, started));', [
        "var stoppedStatus = result.ExitCode == ServiceStoppedExitCode ? ReadServiceStatus(result.Output) : null;",
        'if ((result.ExitCode != 0 && stoppedStatus is null) || ElapsedMilliseconds(started) >= 30000) '
        'WriteLog(FormatResultLog("巡检", result, started));',
    ]),
    ("replace", 'if (result.ExitCode != 0) throw new InvalidOperationException("断网保护巡检失败,请联系管理员。");', [
        'if (result.ExitCode != 0 && stoppedStatus is null) throw new InvalidOperationException("断网保护巡检失败,请联系管理员。");',
    ]),
    ("replace", "PatrolReport report;", [
        "PatrolReport report = PatrolReport.Empty;",
        "if (stoppedStatus is null && !filterOnlyWithoutRecord)",
        "{",
    ]),
    ("after", '{ throw new InvalidOperationException("断网保护巡检失败,请联系管理员。"); }', ["}"]),
    ("after", "if (routeFailed) throw new RouteGuardUnavailableException(RoutePatrolFailed);", [
        "if (stoppedStatus is not null && !FilterGateAvailable) throw new FirewallServiceStoppedException(stoppedStatus);",
        "if (stoppedStatus is not null && stoppedStatus != FilterOnlyStatus) WriteFilterOnly([], stoppedStatus);",
        "if (stoppedStatus is null && filterOnly) report = report with { MissingRules = [.. report.MissingRules, ServiceBackMarker] };",
    ]),
    ("before", "return warning;", ["DeleteFilterOnly();"]),
    ("replace", "if (await RunRecoveryStageAsync([new RemoveRulesByPrefix(KillSwitchPlanner.Prefix), new RestoreProfileDefault()], "
                '"restore").ConfigureAwait(false) == 0)', [
        "var restored = await RunRecoveryStageAsync([new RemoveRulesByPrefix(KillSwitchPlanner.Prefix), new RestoreProfileDefault()], "
        '"restore").ConfigureAwait(false);',
        "if (restored == ServiceStoppedExitCode) return DeferRestore();",
        "if (restored == 0)",
    ]),
    ("replace", 'if (File.Exists(StatePath) && await RunRecoveryStageAsync([new RecoverFallback()], "fallback").ConfigureAwait(false) == 0)', [
        'var fallback = File.Exists(StatePath) ? await RunRecoveryStageAsync([new RecoverFallback()], "fallback").ConfigureAwait(false) : -1;',
        "if (fallback == ServiceStoppedExitCode) return DeferRestore();",
        "if (fallback == 0)",
    ]),
    ("replace", "try { output = await RunActionsAsync(actions, phase).ConfigureAwait(false); }", [
        "string? stoppedStatus = null;",
        "var skipScript = !remove && createPolicy is not null && FilterGateAvailable && "
        "!actions.Any(action => action is SetProfileDefault or RecordState) && File.Exists(FilterOnlyPath) && !File.Exists(StatePath);",
        'if (skipScript) stoppedStatus = FilterOnlyStatus ?? "";',
        "try { if (!skipScript) output = await RunActionsAsync(actions, phase).ConfigureAwait(false); }",
        "catch (FirewallServiceStoppedException stopped) when (remove || (createPolicy is not null && installed && FilterGateAvailable)) "
        "{ stoppedStatus = stopped.Status; }",
    ]),
    ("before", "if (!installed) throw new WfpUnavailableException(WfpConnectRefused);", [
        "if (remove && stoppedStatus is not null && File.Exists(StatePath))",
        "{",
        "LastRemoveWarning = DeferRestore();",
        'await AppendRecoveryLineAsync($"{DateTime.UtcNow:O} remove deferred {stoppedStatus}").ConfigureAwait(false);',
        "}",
        "else if (remove) RestoreDeferred = false;",
        "if (remove) DeleteFilterOnly();",
    ]),
    ("before", "return output;", [
        "if (!remove && createPolicy is not null)",
        "{",
        "RestoreDeferred = false;",
        "if (stoppedStatus is not null) WriteFilterOnly(actions, stoppedStatus);",
        "else DeleteFilterOnly();",
        "}",
    ]),
    ("before", "private async Task<bool> RemoveRoutesAsync()", [
        "private string DeferRestore()",
        "{",
        "RestoreDeferred = true;",
        "if (restoreRetry is null || restoreRetry.IsCompleted) restoreRetry = RetryRestoreAsync();",
        "return RestoreDeferredWarning;",
        "}",
        "private async Task RetryRestoreAsync()",
        "{",
        "while (true)",
        "{",
        "await RestoreRetryDelay().ConfigureAwait(false);",
        "await gate.WaitAsync().ConfigureAwait(false);",
        "try",
        "{",
        "if (!RestoreDeferred || !File.Exists(StatePath)) { RestoreDeferred = false; return; }",
        "int exit;",
        "using (var timeout = new CancellationTokenSource(ScriptTimeout))",
        "{",
        "try { exit = (await runner.RunAsync(CreateStartInfo(KillSwitchPlanner.ToPowerShellScript([new RemoveRulesByPrefix(KillSwitchPlanner.Prefix), "
        "new RestoreProfileDefault()], StatePath, AuditPath)), timeout.Token).ConfigureAwait(false)).ExitCode; }",
        "catch (Exception) { exit = -1; }",
        "}",
        "if (exit == ServiceStoppedExitCode) continue;",
        "RestoreDeferred = false;",
        'WriteLog("防火墙服务恢复后补做还原：" + (exit == 0 ? "成功" : "失败，恢复记录已保留"));',
        'if (exit != 0) await AppendRecoveryLineAsync($"{DateTime.UtcNow:O} deferred restore {exit}").ConfigureAwait(false);',
        "return;",
        "}",
        "finally { gate.Release(); }",
        "}",
        "}",
        "private void WriteFilterOnly(IReadOnlyList<FirewallAction> actions, string status)",
        "{",
        "try",
        "{",
        "var fresh = actions.Any(action => action is SetProfileDefault or RecordState);",
        'var mode = actions.OfType<RecordState>().FirstOrDefault()?.Mode ?? (fresh ? "global" : PendingMode ?? "global");',
        "var added = actions.OfType<AddRule>().Where(rule => rule.Name.StartsWith(KillSwitchPlanner.NodePrefix, StringComparison.Ordinal) || "
        'rule.Name == KillSwitchPlanner.Prefix + "Auth").Select(rule => new RecordedRule(rule.Name, rule.Program, rule.RemoteAddress ?? [], '
        "rule.Protocol, rule.RemotePort)).ToList();",
        "List<RecordedRule> kept = fresh ? [] : (KillSwitchRecord.Read(FilterOnlyPath)?.Rules ?? []).Where(rule => added.All(item => "
        "item.Name != rule.Name)).ToList();",
        'var temp = FilterOnlyPath + ".tmp";',
        'File.WriteAllText(temp, JsonSerializer.Serialize(new { mode, status, at = DateTimeOffset.UtcNow.ToString("O"), '
        "rules = kept.Concat(added).ToArray() }));",
        "File.Move(temp, FilterOnlyPath, overwrite: true);",
        'WriteLog("断网保护只靠过滤层：防火墙服务状态 " + (status.Length > 0 ? status : "不明"));',
        "}",
        'catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { WriteLog("只靠过滤层的记录没写成"); }',
        "}",
        "private void DeleteFilterOnly()",
        "{",
        'try { if (File.Exists(FilterOnlyPath)) { File.Delete(FilterOnlyPath); WriteLog("删掉只靠过滤层的记录"); } }',
        'catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { WriteLog("只靠过滤层的记录没删掉"); }',
        "}",
    ]),
]
CONTROLLER_EDITS = [
    ("after", 'public const string RouteKeepTunnelWarning = "兜底路由未能建立,隧道保持,但隧道中断时虚拟机与 WSL 的流量可能直连;请联系管理员。";', [
        'private const string ServiceBackStatus = "Windows 防火墙服务已恢复，断网保护的两道拦截都已套上";',
        'private const string RestoreDeferredJournal = "撤销断网保护：防火墙服务没在运行，系统防火墙的设置等服务恢复后自动还原";',
        'internal static string FilterOnlyMessage(string status) => "Windows 防火墙服务没在运行（状态：" + '
        'FirewallServiceStoppedException.StatusText(status) + "），断网保护暂由系统过滤层单独拦截，服务恢复后自动补上。";',
        'internal static string FilterOnlyGuardStatus(string status) => "只靠系统过滤层拦截（Windows 防火墙服务：" + '
        'FirewallServiceStoppedException.StatusText(status) + "）";',
    ]),
    ("after", "firewallApplied = true;", [
        "if (firewall.FilterOnlyStatus is { } filterOnly)",
        "{",
        "firewallWarning = FilterOnlyMessage(filterOnly);",
        "guardStatus = FilterOnlyGuardStatus(filterOnly);",
        'WriteJournal("套用断网保护：防火墙服务没在运行，只靠系统过滤层");',
        "}",
    ]),
    ("replace_all", 'WriteJournal("撤销断网保护：没有恢复记录，默认出站已按 Windows 默认改回允许");', [
        'WriteJournal(firewall.LastRemoveWarning == KillSwitchApplier.RestoreDeferredWarning ? RestoreDeferredJournal : '
        '"撤销断网保护：没有恢复记录，默认出站已按 Windows 默认改回允许");',
    ]),
    ("replace", "if (firewallWarning is not null)", [
        "if (report.MissingRules.Contains(KillSwitchApplier.ServiceBackMarker) && firewall.FilterOnlyStatus is null) guardStatus = ServiceBackStatus;",
        "if (firewall.FilterOnlyStatus is { } filterOnly)",
        "{",
        "guardStatus = FilterOnlyGuardStatus(filterOnly);",
        "if (firewallWarning != FilterOnlyMessage(filterOnly))",
        "{",
        "firewallWarning = FilterOnlyMessage(filterOnly);",
        "if (PatrolMaySpeak) message = firewallWarning;",
        "}",
        "}",
        "else if (firewallWarning is not null)",
    ]),
    ("replace", "catch (FirewallIneffectiveException ex) when (ex is WfpUnavailableException or RouteGuardUnavailableException)", [
        "catch (FirewallIneffectiveException ex) when (ex is WfpUnavailableException or RouteGuardUnavailableException or FirewallServiceStoppedException)",
    ]),
]
EDITS = {
    PLANNER: PLANNER_EDITS,
    APPLIER: APPLIER_EDITS,
    CONTROLLER: CONTROLLER_EDITS,
}


def text(path):
    file = ROOT / path
    return file.read_text(encoding="utf-8").replace("\r\n", "\n") if file.exists() else ""


def git(*args):
    out = subprocess.check_output(["git", "-c", "core.quotepath=false", *args], cwd=ROOT, stderr=subprocess.DEVNULL)
    return out.decode("utf-8")


def base():
    return git("merge-base", "origin/main", "HEAD").strip()


def before(path):
    try:
        return git("show", f"{base()}:{path}").replace("\r\n", "\n")
    except subprocess.CalledProcessError:
        return ""


def code_lines(source):
    """去掉首尾空白后的代码行:空行和注释行不算。"""
    rows = [line.strip() for line in source.lstrip("﻿").replace("\r\n", "\n").split("\n")]
    return [row for row in rows if row and not row.startswith("//")]


def edited(rows, edits):
    """把改法套到改动前的代码行上;改动前的样子和契约对不上时返回 None。"""
    out = list(rows)
    for how, anchor, added in edits:
        if how == "replace_all":
            if anchor not in out:
                return None
            out = [item for row in out for item in (added if row == anchor else [row])]
            continue
        if out.count(anchor) != 1:
            return None
        at = out.index(anchor)
        if how == "after":
            out[at + 1:at + 1] = added
        elif how == "before":
            out[at:at] = added
        else:
            out[at:at + 1] = added
    return out


def file_problems(path, new, old, edits):
    if not old:
        return [f"{path} 改动前不存在,和契约对不上,交 blocked"]
    if not new:
        return [f"缺文件 {path}"]
    want = edited(code_lines(old), edits)
    if want is None:
        return [f"{path} 改动前的样子和契约对不上,交 blocked"]
    got = code_lines(new)
    if got == want:
        return []
    for number, (a, b) in enumerate(zip(got, want, strict=False), 1):
        if a != b:
            return [f"{path} 和定稿不一样:第 {number} 个代码行(空行、注释行不算)应为「{b[:110]}」,现在是「{a[:110]}」"]
    return [f"{path} 和定稿不一样:代码行数应为 {len(want)},现在是 {len(got)}"]


def shape_problems(new, old):
    bad = []
    for path, edits in EDITS.items():
        bad += file_problems(path, new[path], old[path], edits)
    return bad


def shape():
    return shape_problems({path: text(path) for path in EDITS}, {path: before(path) for path in EDITS})


def lines(source):
    out = [line.rstrip() for line in source.replace("\r\n", "\n").split("\n")]
    while out and not out[-1]:
        out.pop()
    return out


def test_problems(path, actual, reference):
    if not reference:
        return [f"缺文件 {TESTS[path]},和契约对不上,交 blocked"]
    if not actual:
        return [f"缺文件 {path}"]
    got, want = lines(actual), lines(reference)
    if got == want:
        return []
    for number, (a, b) in enumerate(zip(got, want, strict=False), 1):
        if a != b:
            return [f"{path} 第 {number} 行应为「{b[:100]}」,现在是「{a[:100]}」;测试文件不许手改,用 write-tests 写出"]
    return [f"{path} 行数应为 {len(want)},现在是 {len(got)};测试文件不许手改,用 write-tests 写出"]


def tests():
    bad = []
    for path, reference in TESTS.items():
        bad += test_problems(path, text(path), text(reference))
    return bad


def scope():
    names = [line.strip() for line in git("diff", "--name-only", base()).splitlines() if line.strip()]
    names += [line.strip() for line in git("ls-files", "--others", "--exclude-standard").splitlines() if line.strip()]
    return [f"改了圈外文件 {p}" for p in sorted(set(names) - ALLOWED)]


def write_tests():
    bad = []
    for path, reference in TESTS.items():
        content = text(reference)
        if not content:
            bad.append(f"缺文件 {reference}")
            continue
        (ROOT / path).write_text(content, encoding="utf-8", newline="\n")
        print(f"已把 {reference} 写成 {path}")
    return bad


if __name__ == "__main__":
    problems = {"shape": shape, "tests": tests, "scope": scope, "write-tests": write_tests}[sys.argv[1]]()
    for line in problems:
        print(line)
    print("通过" if not problems else f"不通过:{len(problems)} 项")
    sys.exit(1 if problems else 0)
