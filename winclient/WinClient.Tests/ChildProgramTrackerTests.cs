using WinClient.Core.Client;
using WinClient.Core.Process;
using Xunit;

namespace WinClient.Tests;

public sealed class ChildProgramTrackerTests
{
    private const string Root = @"C:\Apps\root.exe";
    private const string Cmd = @"C:\Windows\System32\cmd.exe";
    private const string Curl = @"C:\Windows\System32\curl.exe";
    private static ChildProgramTracker Tracker() => new([AppScope.Exact(Root)], @"C:\Windows", [@"C:\YuanC"]);
    private static ProcessEntry P(int pid, int parent, long ticks, string? path) => new(pid, parent, ticks, path);

    [Fact]
    public void LearnsDescendantsOnceAndPreservesRoot()
    {
        var tracker = Tracker();
        var processes = new[] { P(3, 2, 3, Curl), P(1, 0, 1, Root), P(2, 1, 2, Cmd) };
        Assert.Equal(new[] { new LearnedProgram(Cmd, Root), new LearnedProgram(Curl, Root) }, tracker.Update(processes, 4));
        Assert.Empty(tracker.Update(processes, 5));
    }

    [Fact]
    public void PidReuseAndGoneParentRespectTimes()
    {
        var tracker = Tracker();
        tracker.Update([P(1, 0, 10, Root)], 10);
        Assert.Empty(tracker.Update([P(2, 1, 9, Curl)], 11));
        Assert.Single(tracker.Update([P(3, 1, 11, Curl)], 12));
        Assert.Empty(tracker.Update([P(4, 1, 12, Cmd)], 13));
        Assert.Empty(tracker.Update([P(5, 1, 11, Cmd)], 11 + TimeSpan.FromSeconds(60).Ticks));
    }

    [Fact]
    public void HostsStopTrackingButOtherPathsAndInvisibleIntermediatesContinue()
    {
        var tracker = Tracker();
        var result = tracker.Update([
            P(1, 0, 1, Root), P(2, 1, 2, @"C:\Windows\explorer.exe"), P(3, 2, 3, Curl),
            P(4, 1, 4, @"C:\Other\explorer.exe"), P(5, 1, 5, null), P(6, 5, 6, Curl),
            P(7, 1, 7, @"C:\YuanC\tool.exe"), P(8, 1, 8, @"C:\YuanC2\tool.exe"),
            P(9, 1, 9, @"C:\Other\intermediate.com"), P(10, 9, 10, Cmd)
        ], 11);
        Assert.Equal(new[] { @"C:\Other\explorer.exe", Curl, @"C:\YuanC2\tool.exe", Cmd }, result.Select(x => x.Path));
    }

    [Fact]
    public void RootIsNotEmittedAndInvalidPathsStillPropagate()
    {
        var tracker = Tracker();
        var values = tracker.Update([
            P(1, 0, 1, Root), P(2, 1, 2, "relative.exe"), P(3, 2, 3, Curl),
            P(4, 1, 4, "C:\\bad\n.exe"), P(5, 4, 5, Cmd),
            P(6, 1, 6, @"C:\" + new string('a', 257) + ".exe")
        ], 7);
        Assert.Equal(new[] { Curl, Cmd }, values.Select(x => x.Path));
        Assert.All(values, value => Assert.Equal(Root, value.By));
    }
}
