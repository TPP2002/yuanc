using System.ComponentModel;
using System.Text.Json;
using System.Text.RegularExpressions;
using WinClient.Core.Firewall;
using WinClient.Core.Process;

namespace WinClient.Core.Client;

public sealed record LearnedProgram(string Path, string By);

public sealed class ChildProgramTracker(IReadOnlyList<AppScope> scopes, string windowsDirectory, IReadOnlyList<string> neverDirectories)
{
    private sealed record Tracked(string By, long? GoneTicks);
    private readonly Dictionary<(int, long), Tracked> tracked = [];
    private readonly HashSet<(int, long)> done = []; // 判过的进程结论不会再变,每轮只看新出现的
    private readonly (string Selected, Regex Pattern)[] roots = scopes.Select(s => (s.Selected, new Regex(s.Pattern, RegexOptions.CultureInvariant))).ToArray();
    private static readonly HashSet<string> Hosts = new(StringComparer.OrdinalIgnoreCase)
    { "svchost.exe", "services.exe", "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "explorer.exe", "dwm.exe", "sihost.exe", "RuntimeBroker.exe", "taskhostw.exe", "spoolsv.exe", "SearchHost.exe", "SearchIndexer.exe", "StartMenuExperienceHost.exe", "ShellExperienceHost.exe", "ctfmon.exe", "fontdrvhost.exe", "conhost.exe", "dllhost.exe", "WerFault.exe", "consent.exe", "userinit.exe" };

    internal static bool Under(string path, string directory) => !string.IsNullOrEmpty(directory) &&
        path.StartsWith(directory.TrimEnd('\\', '/') + "\\", StringComparison.OrdinalIgnoreCase);
    internal static bool Valid(string? path) => path is not null && path.Length <= 260 &&
        path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && Path.IsPathFullyQualified(path) && !path.Any(char.IsControl);

    public IReadOnlyList<LearnedProgram> Update(IReadOnlyList<ProcessEntry> processes, long nowTicks)
    {
        var present = processes.Select(p => (p.Pid, p.StartTicks)).ToHashSet();
        done.IntersectWith(present);
        foreach (var key in tracked.Keys.ToArray())
        {
            var item = tracked[key];
            if (present.Contains(key)) tracked[key] = item with { GoneTicks = null };
            else if (item.GoneTicks is null) tracked[key] = item with { GoneTicks = nowTicks };
            else if (nowTicks - item.GoneTicks.Value >= TimeSpan.FromSeconds(60).Ticks) tracked.Remove(key);
        }
        var result = new List<LearnedProgram>();
        foreach (var process in processes.OrderBy(p => p.StartTicks))
        {
            var key = (process.Pid, process.StartTicks);
            if (!done.Add(key)) continue;
            var root = process.Path is null ? null : roots.FirstOrDefault(r => r.Pattern.IsMatch(process.Path)).Selected;
            if (root is not null) { tracked[key] = new(root, null); continue; }
            if (tracked.ContainsKey(key)) continue;
            var parent = tracked.Where(p => p.Key.Item1 == process.ParentPid && p.Key.Item2 <= process.StartTicks &&
                (p.Value.GoneTicks is null || process.StartTicks <= p.Value.GoneTicks.Value))
                .OrderByDescending(p => p.Key.Item2).Select(p => p.Value).FirstOrDefault();
            if (parent is null) continue;
            if (process.Path is { } path && Under(path, windowsDirectory) && Hosts.Contains(Path.GetFileName(path))) continue;
            tracked[key] = new(parent.By, null);
            if (Valid(process.Path) && !neverDirectories.Any(dir => Under(process.Path!, dir))) result.Add(new(process.Path!, parent.By));
        }
        return result;
    }
}

public sealed class LearnedProgramStore(string? runRoot = null)
{
    private readonly string root = runRoot ?? Path.Combine(ClientSettings.DataDirectory, "run");
    public string RuleSetPath => Path.Combine(root, "apps-learned.json");
    private string MemoryPath => Path.Combine(root, "routing-learned.json");

    public IReadOnlyList<LearnedProgram> Load()
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(MemoryPath));
            var result = new List<LearnedProgram>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in doc.RootElement.GetProperty("items").EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty("path", out var path) || path.ValueKind != JsonValueKind.String ||
                    !item.TryGetProperty("by", out var by) || by.ValueKind != JsonValueKind.String) continue;
                var p = path.GetString(); var b = by.GetString();
                if (ChildProgramTracker.Valid(p) && ChildProgramTracker.Valid(b) && seen.Add(p!)) result.Add(new(p!, b!));
                if (result.Count == ChildProgramGuard.MaxLearned) break;
            }
            return result;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException or KeyNotFoundException) { return []; }
    }

    public void Save(IReadOnlyList<LearnedProgram> items)
    {
        Directory.CreateDirectory(root);
        var sorted = items.OrderBy(item => item.Path, StringComparer.OrdinalIgnoreCase).ToArray();
        object[] rules = sorted.Length == 0 ? [] : [new { process_path_regex = sorted.Select(item => RoutingRenderer.PathPattern(item.Path)).ToArray() }];
        Write(RuleSetPath, new { version = 3, rules });
        Write(MemoryPath, new { items = sorted.Select(item => new { path = item.Path, by = item.By }).ToArray() });
    }
    private static void Write(string path, object value)
    {
        var tmp = path + ".tmp";
        try
        {
            using (var stream = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            { JsonSerializer.Serialize(stream, value); stream.Flush(true); }
            File.Move(tmp, path, true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }
}

public sealed class ChildProgramGuard : IDisposable
{
    public const int MaxLearned = 128;
    internal static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(100);
    internal static readonly TimeSpan ResetDelay = TimeSpan.FromMilliseconds(150);
    private readonly object sync = new();
    private readonly IProcessSnapshot processes;
    private readonly LearnedProgramStore store;
    private readonly string windowsDirectory;
    private readonly IReadOnlyList<string> neverDirectories;
    private readonly Func<TimeSpan, CancellationToken, Task> delayAsync;
    private readonly Func<long> nowTicks;
    private readonly Func<string, bool> fileExists;
    private List<LearnedProgram>? items;
    private readonly List<LearnedProgram> pending = [];
    private readonly HashSet<Type> failures = [];
    private ChildProgramTracker? tracker;
    private CancellationTokenSource? running;
    private bool fullReported, extendPending;
    public Action<IReadOnlyList<string>>? Extend { get; set; }
    public Action<IReadOnlyList<string>>? Reset { get; set; }
    public Action<string>? Journal { get; set; }
    public Action? Changed { get; set; }
    public string RuleSetPath => store.RuleSetPath;
    public IReadOnlyList<string> Learned { get { lock (sync) return Paths(); } }
    private string[] Paths() => (items ??= store.Load().ToList()).Select(item => item.Path).Order(StringComparer.OrdinalIgnoreCase).ToArray();

    public ChildProgramGuard(IProcessSnapshot processes, LearnedProgramStore store, string windowsDirectory, IReadOnlyList<string> neverDirectories,
        Func<TimeSpan, CancellationToken, Task>? delayAsync = null, Func<long>? nowTicks = null, Func<string, bool>? fileExists = null)
    {
        this.processes = processes; this.store = store; this.windowsDirectory = windowsDirectory; this.neverDirectories = neverDirectories;
        this.delayAsync = delayAsync ?? Task.Delay; this.nowTicks = nowTicks ?? (() => DateTime.UtcNow.ToFileTimeUtc()); this.fileExists = fileExists ?? File.Exists;
    }

    public void Begin(IReadOnlyList<AppScope> scopes)
    {
        Stop();
        lock (sync)
        {
            items = store.Load().Where(item => scopes.Any(s => string.Equals(s.Selected, item.By, StringComparison.OrdinalIgnoreCase)) &&
                fileExists(item.Path) && !scopes.Any(s => Regex.IsMatch(item.Path, s.Pattern, RegexOptions.CultureInvariant))).ToList();
            pending.Clear(); fullReported = false;
            tracker = new(scopes, windowsDirectory, neverDirectories);
            store.Save(items);
        }
    }
    public void Start()
    {
        lock (sync)
        {
            if (tracker is null || running is not null) return;
            var cts = new CancellationTokenSource(); running = cts;
            _ = Task.Run(async () =>
            {
                try
                {
                    while (!cts.IsCancellationRequested)
                    {
                        var added = ScanOnce();
                        if (added.Count > 0) { await delayAsync(ResetDelay, cts.Token).ConfigureAwait(false); if (!cts.IsCancellationRequested) Reset?.Invoke(added); }
                        await delayAsync(PollInterval, cts.Token).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
            });
        }
    }
    public void Stop() { lock (sync) { running?.Cancel(); running = null; } }
    public void Dispose() => Stop();

    internal IReadOnlyList<string> ScanOnce()
    {
        string? message = null; bool full = false; bool changed = false; string[] added = [];
        try
        {
            lock (sync)
            {
                if (tracker is null) return [];
                items ??= store.Load().ToList();
                pending.AddRange(tracker.Update(processes.Snapshot(), nowTicks()));
                var seen = items.Select(item => item.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var candidates = pending.Where(item => seen.Add(item.Path)).ToArray();
                var next = candidates.Take(MaxLearned - items.Count).ToArray();
                if (next.Length < candidates.Length && !fullReported) { fullReported = true; full = true; }
                if (next.Length > 0)
                {
                    var updated = items.Concat(next).ToList();
                    store.Save(updated); items = updated; pending.Clear();
                    added = next.Select(item => item.Path).ToArray();
                    extendPending = changed = true;
                }
                else pending.Clear();
                if (extendPending) { Extend?.Invoke(Paths()); extendPending = false; } // 没装上下一轮再装
                if (added.Length > 0) message = "自动带上：" + string.Join("、", added.Select(Path.GetFileName));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or WfpException or InvalidOperationException or ArgumentException)
        {
            lock (sync)
            {
                if (failures.Add(ex.GetType()))
                {
                    var code = ex is Win32Exception win32 ? win32.NativeErrorCode : ex.HResult;
                    message = "自动带上程序没成功：" + ex.GetType().Name +
                        (ex is Win32Exception or WfpException ? $" 0x{unchecked((uint)code):X8}" : "");
                }
            }
        }
        if (full) Journal?.Invoke("自动带上的程序已满 128 个，新的不再带上");
        if (message is not null) Journal?.Invoke(message);
        if (changed) Changed?.Invoke();
        return added;
    }
    public void Configure(RoutingPolicy policy)
    {
        lock (sync)
        {
            items ??= store.Load().ToList();
            List<LearnedProgram> next = !policy.IncludeChildren ? [] : policy.Mode == RoutingMode.Apps
                ? items.Where(item => policy.Apps.Contains(item.By, StringComparer.OrdinalIgnoreCase)).ToList() : items.ToList();
            if (next.Count != items.Count) { store.Save(next); items = next; }
        }
    }
}
