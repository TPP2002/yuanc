using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using WinClient.Core.EnvironmentSupport;
using Xunit;

namespace WinClient.Tests;

/// <summary>
/// IPv6 直连探测:隧道虚拟网卡会在本机先接下 TCP 握手(2026-12-04 防火墙服务停着的虚拟机上实测),
/// 所以只有对方真的回了 TLS 握手才算 IPv6 能直连。
/// </summary>
public sealed class Ipv6ProbeTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(3);

    [Fact]
    public async Task HandshakeAcceptedLocallyThenClosedIsNotReachable()
    {
        using var listener = new TcpListener(IPAddress.IPv6Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            client.Close();
        });
        var probe = new SocketIpv6Probe(new IPEndPoint(IPAddress.IPv6Loopback, port), "localhost", Limit);
        Assert.False(await probe.CanReachAsync(CancellationToken.None));
        await server;
    }

    [Fact]
    public async Task HandshakeAcceptedLocallyButSilentIsNotReachable()
    {
        using var listener = new TcpListener(IPAddress.IPv6Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var release = new CancellationTokenSource();
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            try { await Task.Delay(Timeout.Infinite, release.Token); } catch (OperationCanceledException) { }
        });
        var probe = new SocketIpv6Probe(new IPEndPoint(IPAddress.IPv6Loopback, port), "localhost", TimeSpan.FromSeconds(1));
        var watch = System.Diagnostics.Stopwatch.StartNew();
        Assert.False(await probe.CanReachAsync(CancellationToken.None));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), "探测要按时限放弃");
        release.Cancel();
        await server;
    }

    [Fact]
    public async Task RemoteThatAnswersTlsIsReachable()
    {
        using var certificate = SelfSigned();
        using var listener = new TcpListener(IPAddress.IPv6Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var tls = new SslStream(client.GetStream(), false);
            try { await tls.AuthenticateAsServerAsync(certificate); } catch (Exception) { }
        });
        var probe = new SocketIpv6Probe(new IPEndPoint(IPAddress.IPv6Loopback, port), "localhost", Limit);
        Assert.True(await probe.CanReachAsync(CancellationToken.None));
        await server;
    }

    [Fact]
    public async Task NothingListeningIsNotReachable()
    {
        int port;
        using (var listener = new TcpListener(IPAddress.IPv6Loopback, 0))
        {
            listener.Start();
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        var probe = new SocketIpv6Probe(new IPEndPoint(IPAddress.IPv6Loopback, port), "localhost", Limit);
        Assert.False(await probe.CanReachAsync(CancellationToken.None));
    }

    [Fact]
    public async Task CancelledByCallerIsNotReachable()
    {
        using var listener = new TcpListener(IPAddress.IPv6Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        var probe = new SocketIpv6Probe(new IPEndPoint(IPAddress.IPv6Loopback, port), "localhost", Limit);
        Assert.False(await probe.CanReachAsync(cancelled.Token));
    }

    private static X509Certificate2 SelfSigned()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), null);
    }
}
