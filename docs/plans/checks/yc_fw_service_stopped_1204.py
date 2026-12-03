"""验收脚本:Windows 防火墙服务没在运行时,连接点明原因;诊断带上服务细节,输出只含 ASCII(WINCLIENT-FW-SERVICE-STOPPED-1204)。
用法:python <本文件> shape|tests|scope|write-tests"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PLANNER = "winclient/WinClient.Core/Firewall/KillSwitchPlanner.cs"
APPLIER = "winclient/WinClient.Core/Firewall/KillSwitchApplier.cs"
CONTROLLER = "winclient/WinClient.Core/Client/ClientController.cs"
FIREWALL_PROBE = "winclient/WinClient.Core/Diagnostics/FirewallStateProbe.cs"
NETWORK_PROBE = "winclient/WinClient.Core/Diagnostics/NetworkStateProbe.cs"
COLLECTOR = "winclient/WinClient.Core/Diagnostics/DiagnosticsCollector.cs"
TESTS = "winclient/WinClient.Tests/FirewallServiceStoppedTests.cs"
REFERENCE = "docs/plans/checks/yc_fw_service_stopped_1204_tests.txt"
ALLOWED = {PLANNER, APPLIER, CONTROLLER, FIREWALL_PROBE, NETWORK_PROBE, COLLECTOR, TESTS}

# 每个文件的改法,一条是(怎么改, 改动前文件里正好出现一次的那一行, 要加进去或换上去的行)。
# after 是加在那一行后面,before 是加在那一行前面,replace 是把那一行换掉。
# 比对时每行去掉首尾空白;空行、以 // 开头的注释行不算。
PLANNER_EDITS = [
    ("before", 'script.AppendLine("[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($statePath)) | Out-Null");', [
        "script.AppendLine(\"$fwService = try { [string](Get-Service -Name MpsSvc -ErrorAction Stop).Status } catch { 'Missing' }\");",
        "script.AppendLine(\"if ($fwService -ne 'Running') { Write-Output ('YUANC-FW-SERVICE=' + $fwService); exit 4 }\");",
    ]),
]
APPLIER_EDITS = [
    ("after", "public sealed class RouteGuardUnavailableException(string message) : FirewallIneffectiveException(message);", [
        "public sealed class FirewallServiceStoppedException(string status)",
        ': FirewallIneffectiveException("Windows 防火墙服务没在运行（状态：" + StatusText(status)'
        ' + "），断网保护用不了。请重启电脑后再连接；还不行，导出诊断发给管理员。")',
        "{",
        "public string Status { get; } = status;",
        "public static string StatusText(string status) => status switch",
        "{",
        '"Stopped" => "已停止",',
        '"StopPending" => "正在停止",',
        '"StartPending" => "正在启动",',
        '"Paused" => "已暂停",',
        '"PausePending" => "正在暂停",',
        '"ContinuePending" => "正在恢复",',
        '"Missing" => "系统里没有这个服务",',
        '_ => "不明"',
        "};",
        "}",
    ]),
    ("after", "public const int VerifyFailedExitCode = 3;", [
        "public const int ServiceStoppedExitCode = 4;",
        'public const string ServiceStatusPrefix = "YUANC-FW-SERVICE=";',
    ]),
    ("before", "public static ProcessStartInfo CreateStartInfo(string script)", [
        "public static string ReadServiceStatus(string output)",
        "{",
        "var line = output.Split('\\n').Select(item => item.Trim())"
        ".LastOrDefault(item => item.StartsWith(ServiceStatusPrefix, StringComparison.Ordinal));",
        'var status = line is null ? "" : line[ServiceStatusPrefix.Length..];',
        'return status.Length is > 0 and <= 32 && status.All(char.IsAsciiLetter) ? status : "";',
        "}",
    ]),
    ("before", "if (result.ExitCode == VerifyFailedExitCode && actions.Any(action => action is VerifyRules))", [
        "if (result.ExitCode == ServiceStoppedExitCode)",
        "throw new FirewallServiceStoppedException(ReadServiceStatus(result.Output));",
    ]),
]
CONTROLLER_EDITS = [
    ("before", 'FirewallIneffectiveException => "原因：系统防火墙没有开启，或被策略覆盖。",', [
        'FirewallServiceStoppedException stopped => "原因：" + stopped.Message,',
    ]),
    ("before", 'FirewallIneffectiveException => "系统防火墙没生效",', [
        'FirewallServiceStoppedException => "防火墙服务没在运行",',
    ]),
]
FIREWALL_PROBE_EDITS = [
    ("before", "public const string Script =", [
        "public const string AsciiJsonFunction =",
        "\"function ConvertTo-AsciiJson($value) { $json = ConvertTo-Json -InputObject $value -Depth 5 -Compress; "
        "[regex]::Replace($json, '[^\\\\x00-\\\\x7e]', { param($match) '\\\\u' + ([int][char]$match.Value).ToString('x4') }) }\\n\";",
    ]),
    ("after", "\"$service = try { [string](Get-Service -Name MpsSvc).Status } catch { 'unknown' }\\n\" +", [
        "\"$startType = try { [string](Get-Service -Name MpsSvc).StartType } catch { 'unknown' }\\n\" +",
        "\"$bfe = try { [string](Get-Service -Name BFE).Status } catch { 'unknown' }\\n\" +",
        "\"$watched = @('MpsSvc', 'BFE') + @('MpsSvc', 'BFE' | ForEach-Object "
        "{ try { [string](Get-Service -Name $_).DisplayName } catch { } })\\n\" +",
        "\"$events = try { @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; "
        "Id = 7000, 7001, 7009, 7011, 7022, 7023, 7024, 7031, 7034, 7040, 7043; StartTime = (Get-Date).AddDays(-7) } "
        "-MaxEvents 200 -ErrorAction Stop | Where-Object { $values = @($_.Properties | ForEach-Object { [string]$_.Value }); "
        "@($values | Where-Object { $watched -contains $_ }).Count -gt 0 } | Select-Object -First 20 | ForEach-Object "
        "{ $text = ([string]$_.Message -split '\\\\r?\\\\n')[0]; if ($text.Length -gt 300) { $text = $text.Substring(0, 300) }; "
        "[ordered]@{ time = $_.TimeCreated.ToUniversalTime().ToString('o'); id = [int]$_.Id; text = $text } }) } "
        "catch { @() }\\n\" +",
    ]),
    ("replace",
     "\"$result = [ordered]@{ service = $service; profiles_local = @(Read-Profiles 'PersistentStore'); "
     "profiles_effective = @(Read-Profiles 'ActiveStore'); own_rules = @($own); outbound_rules_total = $outbound.Count; "
     "outbound_rules_enabled = @($outbound | Where-Object { [string]$_.Enabled -eq 'True' }).Count; "
     "outbound_allow_enabled = @($outbound | Where-Object { [string]$_.Enabled -eq 'True' -and [string]$_.Action -eq 'Allow' }).Count }\\n\" +",
     [
         "\"$result = [ordered]@{ service = $service; service_start_type = $startType; bfe_service = $bfe; "
         "service_events = @($events); profiles_local = @(Read-Profiles 'PersistentStore'); "
         "profiles_effective = @(Read-Profiles 'ActiveStore'); own_rules = @($own); outbound_rules_total = $outbound.Count; "
         "outbound_rules_enabled = @($outbound | Where-Object { [string]$_.Enabled -eq 'True' }).Count; "
         "outbound_allow_enabled = @($outbound | Where-Object { [string]$_.Enabled -eq 'True' -and [string]$_.Action -eq 'Allow' }).Count }\\n\" +",
     ]),
    ("replace", '"ConvertTo-Json -InputObject $result -Depth 5 -Compress";', [
        'AsciiJsonFunction + "ConvertTo-AsciiJson $result";',
    ]),
]
NETWORK_PROBE_EDITS = [
    ("replace", '"ConvertTo-Json -InputObject $result -Depth 5 -Compress";', [
        'FirewallStateProbe.AsciiJsonFunction + "ConvertTo-AsciiJson $result";',
    ]),
]
COLLECTOR_EDITS = [
    ("replace", "try { firewallNode = JsonNode.Parse(firewallJson); }", [
        "try { firewallNode = RedactNetwork(JsonNode.Parse(firewallJson)); }",
    ]),
]
EDITS = {
    PLANNER: PLANNER_EDITS,
    APPLIER: APPLIER_EDITS,
    CONTROLLER: CONTROLLER_EDITS,
    FIREWALL_PROBE: FIREWALL_PROBE_EDITS,
    NETWORK_PROBE: NETWORK_PROBE_EDITS,
    COLLECTOR: COLLECTOR_EDITS,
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


def tests_problems(actual, reference):
    if not reference:
        return [f"缺文件 {REFERENCE},和契约对不上,交 blocked"]
    if not actual:
        return [f"缺文件 {TESTS}"]
    got, want = lines(actual), lines(reference)
    if got == want:
        return []
    for number, (a, b) in enumerate(zip(got, want, strict=False), 1):
        if a != b:
            return [f"{TESTS} 第 {number} 行应为「{b[:100]}」,现在是「{a[:100]}」;测试文件不许手改,用 write-tests 写出"]
    return [f"{TESTS} 行数应为 {len(want)},现在是 {len(got)};测试文件不许手改,用 write-tests 写出"]


def tests():
    return tests_problems(text(TESTS), text(REFERENCE))


def scope():
    names = [line.strip() for line in git("diff", "--name-only", base()).splitlines() if line.strip()]
    names += [line.strip() for line in git("ls-files", "--others", "--exclude-standard").splitlines() if line.strip()]
    return [f"改了圈外文件 {p}" for p in sorted(set(names) - ALLOWED)]


def write_tests():
    reference = text(REFERENCE)
    if not reference:
        return [f"缺文件 {REFERENCE}"]
    (ROOT / TESTS).write_text(reference, encoding="utf-8", newline="\n")
    print(f"已把 {REFERENCE} 写成 {TESTS}")
    return []


if __name__ == "__main__":
    problems = {"shape": shape, "tests": tests, "scope": scope, "write-tests": write_tests}[sys.argv[1]]()
    for line in problems:
        print(line)
    print("通过" if not problems else f"不通过:{len(problems)} 项")
    sys.exit(1 if problems else 0)
