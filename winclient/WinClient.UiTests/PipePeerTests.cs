using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using WinClient.App.Hosting;
using Xunit;

namespace WinClient.UiTests;

public class PipePeerTests
{
    private static readonly string SystemRoot = Environment.SystemDirectory;
    private static readonly string Host = Path.Combine(SystemRoot, "svchost.exe");

    [Fact]
    public void FilteredUserRecognizesServiceBehindPipe() => WithPipe(pipe =>
    {
        // 前提:普通权限打不开系统服务进程。不成立时这条测试测不到东西,要红。
        Assert.Null(PipePeer.ProcessImage(PipePeer.ServerProcessId(pipe)!.Value));
        Assert.True(PipePeer.VerifyServer(pipe, "LanmanServer", Host, SystemRoot));
    });

    [Fact]
    public void FilteredUserRejectsOtherServiceProcess() => WithPipe(pipe =>
    {
        Assert.NotNull(ServiceProcess.RunningId("RpcSs"));
        Assert.False(PipePeer.VerifyServer(pipe, "RpcSs", Host, SystemRoot));
    });

    [Fact]
    public void FilteredUserRejectsMissingService() => WithPipe(pipe =>
    {
        Assert.Null(ServiceProcess.RunningId("YuanC-NoSuchService"));
        Assert.False(PipePeer.VerifyServer(pipe, "YuanC-NoSuchService", Host, SystemRoot));
    });

    [Fact]
    public void FilteredUserRejectsExecutableOutsideRoot() => WithPipe(pipe =>
    {
        Assert.False(PipePeer.VerifyServer(pipe, "LanmanServer", Host, Path.Combine(SystemRoot, "drivers")));
        Assert.False(PipePeer.VerifyServer(pipe, "LanmanServer", null, SystemRoot));
    });

    [Fact]
    public async Task OwnPipeServerIsNotTheService()
    {
        var name = "YuanC-PipePeerTests-" + Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var waiting = server.WaitForConnectionAsync();
        using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        client.Connect(5000);
        await waiting.WaitAsync(TimeSpan.FromSeconds(5));
        // 本测试进程的进程号与服务管理器报告的 LanmanServer 进程号对不上。
        Assert.False(PipePeer.VerifyServer(client, "LanmanServer", Host, SystemRoot));
    }

    /// <summary>在模拟出的普通权限（UAC 过滤后的令牌）下连上系统自带的管道 srvsvc，交给 check。</summary>
    private static void WithPipe(Action<NamedPipeClientStream> check)
    {
        using var token = FilteredToken.Create();
        WindowsIdentity.RunImpersonated(token, () =>
        {
            using var pipe = new NamedPipeClientStream(".", "srvsvc", PipeDirection.InOut, PipeOptions.Asynchronous);
            pipe.Connect(5000);
            check(pipe);
        });
    }

    /// <summary>造一个 UAC 过滤后的令牌：受限（LUA_TOKEN）加上中完整性级别。</summary>
    private static class FilteredToken
    {
        private const uint TokenAllAccess = 0x000001FF;
        private const uint LuaToken = 0x00000004;
        private const int TokenIntegrityLevel = 25;
        private const uint SeGroupIntegrity = 0x00000020;
        private const int SecurityImpersonation = 2;
        private const int TokenImpersonation = 2;

        public static SafeAccessTokenHandle Create()
        {
            if (!NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(), TokenAllAccess, out var processToken))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using (processToken)
            {
                if (!NativeMethods.CreateRestrictedToken(processToken, LuaToken, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out var restricted))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                using (restricted)
                {
                    SetMediumIntegrity(restricted);
                    if (!NativeMethods.DuplicateTokenEx(restricted, TokenAllAccess, IntPtr.Zero, SecurityImpersonation, TokenImpersonation, out var impersonation))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    return impersonation;
                }
            }
        }

        private static void SetMediumIntegrity(SafeAccessTokenHandle token)
        {
            var sid = new SecurityIdentifier("S-1-16-8192");
            var sidBytes = new byte[sid.BinaryLength];
            sid.GetBinaryForm(sidBytes, 0);
            var size = Marshal.SizeOf<NativeMethods.SidAndAttributes>();
            var length = (uint)(size + sidBytes.Length);
            var buffer = Marshal.AllocHGlobal((int)length);
            try
            {
                var sidPointer = buffer + size;
                Marshal.Copy(sidBytes, 0, sidPointer, sidBytes.Length);
                Marshal.StructureToPtr(new NativeMethods.SidAndAttributes { Sid = sidPointer, Attributes = SeGroupIntegrity }, buffer, false);
                if (!NativeMethods.SetTokenInformation(token, TokenIntegrityLevel, buffer, length))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
    }

    private static class NativeMethods
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct SidAndAttributes
        {
            public IntPtr Sid;
            public uint Attributes;
        }

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out SafeAccessTokenHandle token);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CreateRestrictedToken(SafeAccessTokenHandle existingToken, uint flags,
            uint disableSidCount, IntPtr sidsToDisable, uint deletePrivilegeCount, IntPtr privilegesToDelete,
            uint restrictedSidCount, IntPtr sidsToRestrict, out SafeAccessTokenHandle newToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetTokenInformation(SafeAccessTokenHandle token, int informationClass, IntPtr information, uint informationLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DuplicateTokenEx(SafeAccessTokenHandle existingToken, uint desiredAccess, IntPtr tokenAttributes,
            int impersonationLevel, int tokenType, out SafeAccessTokenHandle newToken);
    }
}
