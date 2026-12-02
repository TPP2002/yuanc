using WinClient.Core.Firewall;
using Xunit;

namespace WinClient.Tests;

public sealed class DeviceAppIdTests
{
    [Fact]
    public void ConvertsDriveAndRejectsUnresolvablePaths()
    {
        Assert.Equal(@"\device\harddiskvolume2\apps\test.exe", WfpEngine.DeviceAppId(@"C:\Apps\Test.exe", _ => @"\Device\HarddiskVolume2"));
        Assert.Null(WfpEngine.DeviceAppId(@"relative\test.exe", _ => "x"));
        Assert.Null(WfpEngine.DeviceAppId(@"C:\Apps\Test.exe", _ => null));
        Assert.Null(WfpEngine.DeviceAppId(@"C:\Apps\Test.exe", _ => ""));
    }
}
