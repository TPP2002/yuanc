using System.ServiceProcess;
using System.Windows;
using System.Windows.Threading;
using WinClient.App;
using WinClient.App.Presentation;
using WinClient.Core.Ipc;
using WinClient.Core.State;
using Xunit;

namespace WinClient.UiTests;

[Collection("界面线程")]
public class ViewModelReattachTests(UiThreadFixture ui)
{
    private static readonly TimeSpan Interval = TimeSpan.FromMilliseconds(20);

    private static ControlSnapshot Snapshot() => new(ConnectionState.Disconnected, "未连接", "", false);

    // 轮询期间只歇 xunit 这条线程,界面线程照常跑消息。
    private static async Task<bool> WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition() && DateTime.UtcNow < deadline) await Task.Delay(10);
        return condition();
    }

    [Fact]
    public async Task ReattachesAfterServiceRecovers()
    {
        MainViewModel model = null!;
        var statusCalls = 0;
        var attaches = 0;
        ui.Invoke(() =>
        {
            model = new MainViewModel(() => null, () => null);
            model.ReattachInterval = Interval;
            model.ServiceStatusProvider = () => ++statusCalls <= 2 ? ServiceControllerStatus.Stopped : ServiceControllerStatus.Running;
            model.AttachProvider = () =>
            {
                Interlocked.Increment(ref attaches);
                model.ApplyPreview(Snapshot(), ServiceAvailability.Ready, connectionUsable: true);
                return Task.CompletedTask;
            };
            model.ApplyPreview(Snapshot(), ServiceAvailability.Ready, connectionUsable: true);
            model.OnConnectionClosed();
        });
        Assert.True(await WaitUntilAsync(() => Volatile.Read(ref attaches) == 1, TimeSpan.FromSeconds(5)));
        Assert.Equal(1, Volatile.Read(ref attaches));
        await Task.Delay(TimeSpan.FromMilliseconds(Interval.TotalMilliseconds * 5));
        Assert.Equal(1, Volatile.Read(ref attaches));
        ui.Invoke(() => model.Dispose());
    }

    [Fact]
    public async Task DoesNotAttachWhileServiceStaysStopped()
    {
        MainViewModel model = null!;
        var statusCalls = 0;
        var attaches = 0;
        ui.Invoke(() =>
        {
            model = new MainViewModel(() => null, () => null);
            model.ReattachInterval = Interval;
            model.ServiceStatusProvider = () => { Interlocked.Increment(ref statusCalls); return ServiceControllerStatus.Stopped; };
            model.AttachProvider = () => { Interlocked.Increment(ref attaches); return Task.CompletedTask; };
            model.ApplyPreview(Snapshot(), ServiceAvailability.Ready, connectionUsable: true);
            model.OnConnectionClosed();
        });
        Assert.True(await WaitUntilAsync(() => Volatile.Read(ref statusCalls) > 0, TimeSpan.FromSeconds(5)));
        await Task.Delay(TimeSpan.FromMilliseconds(Interval.TotalMilliseconds * 10));
        Assert.Equal(0, Volatile.Read(ref attaches));
        Assert.True(Volatile.Read(ref statusCalls) > 1);
        ui.Invoke(() => model.Dispose());
    }

    [Fact]
    public async Task ManualReconnectStopsReattach()
    {
        MainViewModel model = null!;
        var attaches = 0;
        ui.Invoke(() =>
        {
            model = new MainViewModel(() => null, () => null);
            model.ReattachInterval = Interval;
            model.ServiceStatusProvider = () => ServiceControllerStatus.Running;
            model.AttachProvider = () => { Interlocked.Increment(ref attaches); return Task.CompletedTask; };
            model.ApplyPreview(Snapshot(), ServiceAvailability.Ready, connectionUsable: true);
            model.OnConnectionClosed();
        });
        // 和「中断」同一优先级排队,执行顺序在它之后,等同用户看到中断后马上点了重新连接。
        Application.Current!.Dispatcher.Invoke(
            () => model.ApplyPreview(Snapshot(), ServiceAvailability.Ready, connectionUsable: true), DispatcherPriority.Normal);
        await Task.Delay(TimeSpan.FromMilliseconds(Interval.TotalMilliseconds * 10));
        Assert.Equal(0, Volatile.Read(ref attaches));
        ui.Invoke(() => model.Dispose());
    }
}
