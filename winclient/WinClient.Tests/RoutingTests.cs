using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using WinClient.Core.Client;
using WinClient.Core.Firewall;
using WinClient.Core.Pairing;
using Xunit;

namespace WinClient.Tests;

public sealed class RoutingTests
{
    [Fact]
    public void LearnedRuleSetIsInsertedAfterAppsAndBeforeDirect()
    {
        var input = LocalConfigRenderer.Render(TestData.Node());
        var old = RoutingRenderer.Render(input, Apps, Service);
        Assert.Equal(old.GetRawText(), RoutingRenderer.Render(input, Apps, Service, learnedRuleSetPath: null).GetRawText());
        var rendered = RoutingRenderer.Render(input, Apps, Service, learnedRuleSetPath: @"C:\run\apps-learned.json");
        var route = rendered.GetProperty("route");
        var rules = route.GetProperty("rules").EnumerateArray().ToArray();
        var learned = Array.FindIndex(rules, rule => rule.TryGetProperty("rule_set", out _));
        Assert.True(learned >= 2);
        Assert.Equal("{\"rule_set\":[\"apps-learned\"],\"ip_version\":6,\"action\":\"reject\"}", rules[learned].GetRawText());
        Assert.Equal("{\"rule_set\":[\"apps-learned\"],\"outbound\":\"proxy\"}", rules[learned + 1].GetRawText());
        Assert.Equal("direct", rules[learned + 2].GetProperty("outbound").GetString());
        Assert.Equal(@"C:\run\apps-learned.json", route.GetProperty("rule_set")[0].GetProperty("path").GetString());
        Assert.Equal("{\"type\":\"local\",\"tag\":\"apps-learned\",\"format\":\"source\",\"path\":\"C:\\\\run\\\\apps-learned.json\"}", route.GetProperty("rule_set")[0].GetRawText());
    }
    [Fact]
    public void ChildrenDefaultsAndFalseRoundTrip()
    {
        using var temp = new TempDirectory();
        var store = new RoutingSettingsStore(temp.Path);
        Assert.True(store.Read().IncludeChildren);
        store.Write(Apps);
        var path = Path.Combine(temp.Path, "routing.json");
        var original = File.ReadAllText(path);
        store.Write(RoutingPolicy.Create("apps", [Chrome], false));
        Assert.False(store.Read().IncludeChildren);
        Assert.Equal(original[..^1] + ",\"children\":false}", File.ReadAllText(path));
        File.WriteAllText(path, "{\"mode\":\"apps\",\"apps\":[],\"children\":0}");
        Assert.Equal(RoutingMode.Global, store.Read().Mode);
    }
    internal const string Chrome = @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe";
    internal const string Service = @"C:\Program Files\YuanC\WinClient.App.exe";
    internal static RoutingPolicy Apps => RoutingPolicy.Create("apps", [Chrome]);

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void 两种模式均先识别协议且不使用旧特殊出站(bool apps, bool authenticated)
    {
        var auth = authenticated ? new AuthEndpoint(IPAddress.Parse("192.0.2.5"), 8080, Service) : null;
        var result = RoutingRenderer.Render(LocalConfigRenderer.Render(TestData.Node()),
            apps ? Apps : RoutingPolicy.Global, Service, auth);
        var rules = result.GetProperty("route").GetProperty("rules");
        Assert.Equal("{\"action\":\"sniff\"}", rules[0].GetRawText());
        Assert.DoesNotContain(rules.EnumerateArray(), rule => rule.TryGetProperty("outbound", out var outbound)
            && outbound.GetString() is "block" or "dns-out");
    }
    [Theory]
    [InlineData("bad", "C:\\app.exe", "代理范围只能是全部流量、仅指定程序或指定程序直连。")]
    [InlineData("apps", "app.exe", "程序路径必须是以 .exe 结尾的完整路径。")]
    [InlineData("apps", "C:\\app.txt", "程序路径必须是以 .exe 结尾的完整路径。")]
    [InlineData("apps", "C:\\dir\\..\\app.exe", "程序路径必须是以 .exe 结尾的完整路径。")]
    [InlineData("apps", "C:\\dir/../app.exe", "程序路径必须是以 .exe 结尾的完整路径。")]
    [InlineData("apps", "C:\\a\nb.exe", "程序路径必须是以 .exe 结尾的完整路径。")]
    public void RejectsInvalidPolicy(string mode, string path, string message)
        => Assert.Equal(message, Assert.Throws<ArgumentException>(() => RoutingPolicy.Create(mode, [path])).Message);

    [Fact]
    public void TrimsDeduplicatesAndKeepsListInGlobalMode()
    {
        var policy = RoutingPolicy.Create("GLOBAL", [" " + Chrome + " ", Chrome.ToUpperInvariant()]);
        Assert.Equal(RoutingMode.Global, policy.Mode); Assert.Equal(Chrome, Assert.Single(policy.Apps));
        Assert.Equal(32, RoutingPolicy.Create("apps", Enumerable.Range(1, 32).Select(i => $@"C:\a{i}.exe")).Apps.Count);
        Assert.Equal("最多选择 32 个程序。", Assert.Throws<ArgumentException>(() =>
            RoutingPolicy.Create("apps", Enumerable.Range(1, 33).Select(i => $@"C:\a{i}.exe"))).Message);
        Assert.Throws<ArgumentException>(() => RoutingPolicy.Create("apps", [@"C:\" + new string('a', 254) + ".exe"]));
    }

    [Fact]
    public void StoreFallsBackAndWritesAtomically()
    {
        using var temp = new TempDirectory();
        var store = new RoutingSettingsStore(temp.Path);
        Assert.Equal(RoutingMode.Global, store.Read().Mode);
        var path = Path.Combine(temp.Path, "routing.json");
        foreach (var bad in new[] { "{bad", "{}", "{\"mode\":\"apps\",\"apps\":[\"relative.exe\"]}" })
        {
            File.WriteAllText(path, bad);
            Assert.Equal(RoutingMode.Global, store.Read().Mode); Assert.Empty(store.Read().Apps);
        }
        store.Write(Apps);
        Assert.Equal(Apps.Mode, store.Read().Mode); Assert.Equal(Apps.Apps, store.Read().Apps);
        Assert.False(File.Exists(path + ".tmp"));
        store.Write(RoutingPolicy.Create("global", [Chrome]));
        Assert.Equal(Chrome, Assert.Single(store.Read().Apps));
        Assert.False(File.Exists(path + ".tmp"));
    }

    [Fact]
    public void GlobalReturnsIdenticalBytes()
    {
        var input = LocalConfigRenderer.Render(TestData.Node());
        Assert.Equal(input.GetRawText(), RoutingRenderer.Render(input, RoutingPolicy.Global, Service).GetRawText());
    }

    [Fact]
    public void GlobalAddsAuthDirectRuleForServiceOnly()
    {
        var input = LocalConfigRenderer.Render(TestData.Node());
        var auth = new AuthEndpoint(IPAddress.Parse("192.0.2.5"), 8080, Service);
        var result = RoutingRenderer.Render(input, RoutingPolicy.Global, Service, auth);
        var outbounds = result.GetProperty("outbounds");
        Assert.Equal(input.GetProperty("outbounds").GetArrayLength() + 1, outbounds.GetArrayLength());
        Assert.Equal("direct", outbounds[outbounds.GetArrayLength() - 1].GetProperty("type").GetString());
        Assert.Equal("direct", outbounds[outbounds.GetArrayLength() - 1].GetProperty("tag").GetString());
        var rules = result.GetProperty("route").GetProperty("rules");
        Assert.Equal(RoutingRenderer.PathPattern(Service), Assert.Single(rules[1].GetProperty("process_path_regex").EnumerateArray()).GetString());
        Assert.Equal("192.0.2.5/32", Assert.Single(rules[1].GetProperty("ip_cidr").EnumerateArray()).GetString());
        Assert.Equal(8080, Assert.Single(rules[1].GetProperty("port").EnumerateArray()).GetInt32());
        Assert.Equal("direct", rules[1].GetProperty("outbound").GetString());
        Assert.Equal(input.GetProperty("route").GetProperty("rules").EnumerateArray().Select(x => x.GetRawText()),
            rules.EnumerateArray().Where((_, index) => index != 1).Select(x => x.GetRawText()));
        Assert.Equal("proxy", result.GetProperty("route").GetProperty("final").GetString());
        foreach (var key in new[] { "dns", "inbounds" })
            Assert.Equal(input.GetProperty(key).GetRawText(), result.GetProperty(key).GetRawText());
        var again = RoutingRenderer.Render(result, RoutingPolicy.Global, Service, auth);
        Assert.Equal(outbounds.GetArrayLength(), again.GetProperty("outbounds").GetArrayLength());
        Assert.Equal(rules.GetArrayLength(), again.GetProperty("route").GetProperty("rules").GetArrayLength());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AppsPreservesDnsAndInboundsAndOrdersRules(bool authenticated)
    {
        var input = LocalConfigRenderer.Render(TestData.Node());
        var auth = authenticated ? new AuthEndpoint(IPAddress.Parse("192.0.2.5"), 8080, Service) : null;
        var result = RoutingRenderer.Render(input, Apps, Service, auth);
        Assert.Equal(input.GetProperty("dns").GetRawText(), result.GetProperty("dns").GetRawText());
        Assert.Equal(input.GetProperty("inbounds").GetRawText(), result.GetProperty("inbounds").GetRawText());
        Assert.Equal(input.GetProperty("outbounds").GetArrayLength() + 1, result.GetProperty("outbounds").GetArrayLength());
        Assert.Equal("direct", result.GetProperty("route").GetProperty("final").GetString());
        Assert.True(result.GetProperty("route").GetProperty("auto_detect_interface").GetBoolean());
        var rules = result.GetProperty("route").GetProperty("rules").EnumerateArray().ToArray();
        Assert.Equal(authenticated ? 7 : 6, rules.Length);
        Assert.Equal("dns", rules[1].GetProperty("protocol").GetString());
        if (authenticated)
        {
            Assert.Equal("direct", rules[2].GetProperty("outbound").GetString());
            Assert.Equal("192.0.2.5/32", rules[2].GetProperty("ip_cidr")[0].GetString());
            Assert.Equal(8080, rules[2].GetProperty("port")[0].GetInt32());
            Assert.Equal(RoutingRenderer.PathPattern(Service), Assert.Single(rules[2].GetProperty("process_path_regex").EnumerateArray()).GetString());
        }
        Assert.Equal(6, rules[^4].GetProperty("ip_version").GetInt32());
        Assert.Equal("reject", rules[^4].GetProperty("action").GetString());
        Assert.False(rules[^4].TryGetProperty("outbound", out _));
        Assert.Equal("proxy", rules[^3].GetProperty("outbound").GetString());
        var expected = new[] { Chrome, Service }.Order(StringComparer.Ordinal).Select(RoutingRenderer.PathPattern);
        foreach (var rule in rules.Skip(rules.Length - 4).Take(2)) Assert.Equal(expected, rule.GetProperty("process_path_regex").EnumerateArray().Select(x => x.GetString()));
        Assert.DoesNotContain(rules, rule => rule.TryGetProperty("ip_version", out _) && !rule.TryGetProperty("process_path_regex", out _));
        var again = RoutingRenderer.Render(result, Apps, Service, auth);
        Assert.Equal(result.GetProperty("outbounds").GetArrayLength(), again.GetProperty("outbounds").GetArrayLength());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AppsRejectsUnidentifiedAndDirectsIdentifiedOthers(bool authenticated)
    {
        var auth = authenticated ? new AuthEndpoint(IPAddress.Parse("192.0.2.5"), 8080, Service) : null;
        var result = RoutingRenderer.Render(LocalConfigRenderer.Render(TestData.Node()), Apps, Service, auth);
        var route = result.GetProperty("route");
        var rules = route.GetProperty("rules").EnumerateArray().ToArray();
        Assert.Equal("direct", route.GetProperty("final").GetString());
        Assert.Equal("{\"action\":\"sniff\"}", rules[0].GetRawText());
        Assert.Equal("dns", rules[1].GetProperty("protocol").GetString());
        var kinds = rules.Select(rule => rule.TryGetProperty("ip_version", out _) ? "v6"
            : rule.TryGetProperty("ip_cidr", out _) ? "auth"
            : rule.TryGetProperty("action", out var action) && action.GetString() == "reject" ? (rule.EnumerateObject().Count() == 1 ? "reject" : "?")
            : rule.TryGetProperty("outbound", out var outbound) ? outbound.GetString() : "other").ToArray();
        Assert.Equal(authenticated ? new[] { "other", "other", "auth", "v6", "proxy", "direct", "reject" }
            : new[] { "other", "other", "v6", "proxy", "direct", "reject" }, kinds);
        var direct = rules[^2].EnumerateObject().ToArray();
        Assert.Equal(new[] { "process_path_regex", "outbound" }, direct.Select(p => p.Name));
        Assert.Equal("(?i)^.+$", Assert.Single(direct[0].Value.EnumerateArray()).GetString());
        Assert.Equal("direct", direct[1].Value.GetString());
        Assert.Equal("{\"action\":\"reject\"}", rules[^1].GetRawText());
    }

    [Fact]
    public void AppsUsesScopePatternsWhenProvided()
    {
        const string scopePattern = @"(?i)^C:\\Apps\\Tool\\.+\.exe$";
        var result = RoutingRenderer.Render(LocalConfigRenderer.Render(TestData.Node()), Apps, Service, null, [scopePattern]);
        var rules = result.GetProperty("route").GetProperty("rules").EnumerateArray().ToArray();
        var expected = new[] { scopePattern, RoutingRenderer.PathPattern(Service) }.Order(StringComparer.Ordinal).ToArray();
        foreach (var rule in rules.Skip(rules.Length - 4).Take(2))
            Assert.Equal(expected, rule.GetProperty("process_path_regex").EnumerateArray().Select(x => x.GetString()));
        Assert.DoesNotContain(RoutingRenderer.PathPattern(Chrome), result.GetRawText());
        // 全部流量模式不受影响。
        var global = RoutingRenderer.Render(LocalConfigRenderer.Render(TestData.Node()), RoutingPolicy.Global, Service,
            new AuthEndpoint(IPAddress.Parse("192.0.2.5"), 8080, Service));
        Assert.Equal(global.GetRawText(), RoutingRenderer.Render(LocalConfigRenderer.Render(TestData.Node()), RoutingPolicy.Global, Service,
            new AuthEndpoint(IPAddress.Parse("192.0.2.5"), 8080, Service), [scopePattern]).GetRawText());
    }

    [Fact]
    public void PatternEscapesOnlyRe2Metacharacters()
    {
        const string path = @"C:\Program Files (x86)\a+b.exe";
        var pattern = RoutingRenderer.PathPattern(path);
        Assert.Equal(@"(?i)^C:\\Program Files \(x86\)\\a\+b\.exe$", pattern);
        Assert.DoesNotContain(@"\ ", pattern);
        Assert.Matches(pattern, path.ToUpperInvariant()); Assert.DoesNotMatch(pattern, path + "x");
    }

    [Fact]
    public void KeepsDnsWhitespaceAndDeduplicatesServicePath()
    {
        var raw = LocalConfigRenderer.Render(TestData.Node()).GetRawText().Replace("\"dns\":{", "\"dns\":{\n  ");
        var input = JsonSerializer.Deserialize<JsonElement>(raw);
        var policy = RoutingPolicy.Create("apps", [Chrome, Service, Service.ToUpperInvariant()]);
        var result = RoutingRenderer.Render(input, policy, Service);
        Assert.Equal(input.GetProperty("dns").GetRawText(), result.GetProperty("dns").GetRawText());
        Assert.Equal(2, result.GetProperty("route").GetProperty("rules")[2].GetProperty("process_path_regex").GetArrayLength());
    }

    [Theory]
    [InlineData("route")]
    [InlineData("dns")]
    [InlineData("outbounds")]
    [InlineData("detour")]
    public void RejectsMissingRequiredConfiguration(string field)
    {
        var json = JsonNode.Parse(LocalConfigRenderer.Render(TestData.Node()).GetRawText())!.AsObject();
        if (field == "detour") json["dns"]!["servers"]![0]!["detour"] = "direct";
        else json.Remove(field);
        var error = Assert.Throws<InvalidDataException>(() => RoutingRenderer.Render(JsonSerializer.SerializeToElement(json), Apps, Service));
        Assert.Contains("配置", error.Message);
        if (field == "detour") Assert.Equal("服务器配置缺少经隧道的 DNS,无法启用仅指定程序模式。", error.Message);
    }
}
