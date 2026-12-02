using WinClient.Core.Client;
using Xunit;

namespace WinClient.Tests;

public sealed class LearnedProgramStoreTests
{
    [Fact]
    public void InvalidEntriesAreDiscardedAndDuplicatesAndLimitAreHandled()
    {
        using var temp = new TempDirectory();
        var store = new LearnedProgramStore(temp.Path);
        var entries = Enumerable.Range(0, 130).Select(i => new { path = $@"C:\Tools\{i}.exe", by = @"C:\App\main.exe" }).ToList();
        entries.Insert(1, new { path = @"C:\TOOLS\0.EXE", by = @"C:\App\main.exe" });
        entries.Insert(2, new { path = "relative.exe", by = @"C:\App\main.exe" });
        File.WriteAllText(Path.Combine(temp.Path, "routing-learned.json"), System.Text.Json.JsonSerializer.Serialize(new { items = entries }));
        var loaded = store.Load();
        Assert.Equal(128, loaded.Count);
        Assert.Single(loaded, item => item.Path.Equals(@"C:\Tools\0.exe", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(loaded, item => item.Path == "relative.exe");
    }

    [Fact]
    public void InvalidShapeAndInvalidPathsAreIgnored()
    {
        using var temp = new TempDirectory();
        var store = new LearnedProgramStore(temp.Path);
        var memory = Path.Combine(temp.Path, "routing-learned.json");
        foreach (var invalid in new[] { "{}", "{\"items\":null}", "{\"items\":{}}", "not json" })
        {
            File.WriteAllText(memory, invalid);
            Assert.Empty(store.Load());
        }
        var values = new object[] {
            new { path = @"C:\a.exe", by = "relative.exe" }, new { path = @"C:\a.txt", by = @"C:\a.exe" },
            new { path = "C:\\bad\n.exe", by = @"C:\a.exe" }, new { path = @"C:\" + new string('x', 257) + ".exe", by = @"C:\a.exe" },
            new { path = @"C:\good.exe", by = @"C:\root.exe" }, new { path = 1, by = @"C:\root.exe" }, new { path = @"C:\other.exe" }
        };
        File.WriteAllText(memory, System.Text.Json.JsonSerializer.Serialize(new { items = values }));
        Assert.Equal(new LearnedProgram(@"C:\good.exe", @"C:\root.exe"), Assert.Single(store.Load()));
    }
    [Fact]
    public void RoundTripAndRuleSetAreAtomic()
    {
        using var temp = new TempDirectory();
        var store = new LearnedProgramStore(temp.Path);
        Assert.Empty(store.Load());
        store.Save([]);
        Assert.Equal("{\"version\":3,\"rules\":[]}", File.ReadAllText(store.RuleSetPath));
        var item = new LearnedProgram(@"C:\Tools\curl.exe", @"C:\App\main.exe");
        store.Save([item]);
        Assert.Equal(item, Assert.Single(store.Load()));
        Assert.Equal(System.Text.Json.JsonSerializer.Serialize(new { version = 3, rules = new[] { new { process_path_regex = new[] { RoutingRenderer.PathPattern(item.Path) } } } }), File.ReadAllText(store.RuleSetPath));
        Assert.False(File.Exists(store.RuleSetPath + ".tmp"));
        Assert.False(File.Exists(Path.Combine(temp.Path, "routing-learned.json.tmp")));
        File.WriteAllText(Path.Combine(temp.Path, "routing-learned.json"), "{bad");
        Assert.Empty(store.Load());
    }

    [Fact]
    public void RuleSetUsesCaseInsensitivePathOrder()
    {
        using var temp = new TempDirectory();
        var store = new LearnedProgramStore(temp.Path);
        var a = new LearnedProgram(@"C:\Tools\alpha.exe", @"C:\App\main.exe");
        var z = new LearnedProgram(@"C:\Tools\Z.exe", @"C:\App\main.exe");
        store.Save([z, a]);
        var expected = System.Text.Json.JsonSerializer.Serialize(new { version = 3,
            rules = new[] { new { process_path_regex = new[] { RoutingRenderer.PathPattern(a.Path), RoutingRenderer.PathPattern(z.Path) } } } });
        Assert.Equal(expected, File.ReadAllText(store.RuleSetPath));
    }
}
