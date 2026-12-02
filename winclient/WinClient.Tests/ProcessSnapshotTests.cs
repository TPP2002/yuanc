using WinClient.Core.Process;
using Xunit;

namespace WinClient.Tests;

public sealed class ProcessSnapshotTests
{
    [Fact]
    public void FindsCurrentProcess()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var process = System.Diagnostics.Process.GetCurrentProcess();
        var entry = Assert.Single(new SystemProcessSnapshot().Snapshot(), item => item.Pid == process.Id);
        Assert.Equal(Environment.ProcessPath, entry.Path, ignoreCase: true);
        Assert.Equal(process.StartTime.ToFileTimeUtc(), entry.StartTicks);
        Assert.True(entry.ParentPid > 0);
    }
}
