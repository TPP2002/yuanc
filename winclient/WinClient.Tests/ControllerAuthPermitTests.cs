using System.Diagnostics;
using System.Net;
using System.Text.Json;
using WinClient.Core.Auth;
using WinClient.Core.Client;
using WinClient.Core.Firewall;
using WinClient.Core.Network;
using WinClient.Core.State;
using WinClient.Core.Storage;
using Xunit;

namespace WinClient.Tests;

public sealed class ControllerAuthPermitTests
{
    private static string KernelPath => Path.GetFullPath("sing-box.exe");
    private static string OldService => Path.GetFullPath("old/service.exe");
    private static string NewService => Path.GetFullPath("new/service.exe");

    private static Task Never(TimeSpan delay, CancellationToken token) => new TaskCompletionSource().Task;

    private static HttpClient SessionHttp(PermitFirewall firewall) => new(new AuthTests.Handler(_ =>
    {
        firewall.Order.Add("session");
        if (!string.Equals(firewall.AllowedProgram, NewService, StringComparison.OrdinalIgnoreCase))
            throw new HttpRequestException("blocked");
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(TestData.Session(),
                new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower }))
        };
    })) { BaseAddress = new("https://unit.invalid") };

    private static InMemoryCredentialStore Credentials()
    {
        var store = new InMemoryCredentialStore();
        store.Save("refresh");
        return store;
    }

    [Fact]
    public async Task KeptStartRefreshesAuthPermitBeforeFetchingSession()
    {
        var order = new List<string>();
        var journal = new List<string>();
        var firewall = new PermitFirewall(order) { HasPendingState = true, AllowedProgram = OldService };
        using var http = SessionHttp(firewall);
        var endpoint = new AuthEndpoint(IPAddress.Parse("192.0.2.1"), 8443, NewService);
        using var controller = new ClientController(new AuthServerSessionSource(new AuthApiClient(http), Credentials()),
            firewall, new PermitTunnel(order), NewService, TestData.Device, Never, authEndpoint: endpoint)
            { Journal = journal.Add };
        await controller.InitializeAsync(autoConnect: false, keepProtection: true);
        Assert.Equal(new[] { "refresh-auth", "session", "apply", "start" }, order);
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
        Assert.Equal(endpoint, Assert.Single(firewall.Refreshed));
        Assert.Contains("启动：登录服务器的放行已换成当前程序", journal);
    }

    [Fact]
    public async Task KeptStartWithoutRefreshCannotFetchSession()
    {
        var order = new List<string>();
        var journal = new List<string>();
        var firewall = new PermitFirewall(order)
        {
            HasPendingState = true, AllowedProgram = OldService,
            RefreshError = new InvalidOperationException("拒绝")
        };
        using var http = SessionHttp(firewall);
        var endpoint = new AuthEndpoint(IPAddress.Parse("192.0.2.1"), 8443, NewService);
        using var controller = new ClientController(new AuthServerSessionSource(new AuthApiClient(http), Credentials()),
            firewall, new PermitTunnel(order), NewService, TestData.Device, Never, authEndpoint: endpoint)
            { Journal = journal.Add };
        await controller.InitializeAsync(autoConnect: false, keepProtection: true);
        Assert.Contains("session", order);
        Assert.DoesNotContain("apply", order);
        Assert.NotEqual(ConnectionState.Connected, controller.Snapshot.State);
        Assert.True(controller.Snapshot.ProtectionActive);
        Assert.Contains(journal, line => line.StartsWith("启动：登录服务器的放行没换成：", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SameProgramJournalsNoChange()
    {
        var order = new List<string>();
        var journal = new List<string>();
        var firewall = new PermitFirewall(order) { HasPendingState = true, AllowedProgram = NewService };
        using var http = SessionHttp(firewall);
        var endpoint = new AuthEndpoint(IPAddress.Parse("192.0.2.1"), 8443, NewService);
        using var controller = new ClientController(new AuthServerSessionSource(new AuthApiClient(http), Credentials()),
            firewall, new PermitTunnel(order), NewService, TestData.Device, Never, authEndpoint: endpoint)
            { Journal = journal.Add };
        await controller.InitializeAsync(autoConnect: false, keepProtection: true);
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
        Assert.Contains("启动：登录服务器的放行不用换", journal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PairingModeOrMissingEndpointDoesNotRefresh(bool pairing)
    {
        var order = new List<string>();
        var firewall = new PermitFirewall(order) { HasPendingState = true, AllowedProgram = NewService };
        using var http = SessionHttp(firewall);
        ISessionSource source = pairing
            ? new PairingSessionSource(PairingTests.ValidPairing())
            : new AuthServerSessionSource(new AuthApiClient(http), Credentials());
        using var controller = new ClientController(source, firewall, new PermitTunnel(order), NewService, TestData.Device,
            Never, authEndpoint: null);
        await controller.InitializeAsync(autoConnect: false, keepProtection: true);
        Assert.DoesNotContain("refresh-auth", order);
        Assert.Equal(ConnectionState.Connected, controller.Snapshot.State);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task StartWithoutKeptProtectionDoesNotRefresh(bool keepProtection, bool pending)
    {
        var order = new List<string>();
        var firewall = new PermitFirewall(order) { HasPendingState = pending, AllowedProgram = NewService };
        using var http = SessionHttp(firewall);
        var endpoint = new AuthEndpoint(IPAddress.Parse("192.0.2.1"), 8443, NewService);
        using var controller = new ClientController(new AuthServerSessionSource(new AuthApiClient(http), Credentials()),
            firewall, new PermitTunnel(order), NewService, TestData.Device, Never, authEndpoint: endpoint)
            { Journal = new List<string>().Add };
        await controller.InitializeAsync(autoConnect: false, keepProtection: keepProtection);
        Assert.DoesNotContain("refresh-auth", order);
        Assert.Empty(firewall.Refreshed);
    }

    [Fact]
    public async Task MissingCredentialsParksWithoutRefresh()
    {
        var order = new List<string>();
        var firewall = new PermitFirewall(order) { HasPendingState = true, AllowedProgram = OldService };
        using var http = SessionHttp(firewall);
        var endpoint = new AuthEndpoint(IPAddress.Parse("192.0.2.1"), 8443, NewService);
        using var controller = new ClientController(new AuthServerSessionSource(new AuthApiClient(http), new InMemoryCredentialStore()),
            firewall, new PermitTunnel(order), NewService, TestData.Device, Never, authEndpoint: endpoint)
            { Journal = new List<string>().Add };
        await controller.InitializeAsync(autoConnect: false, keepProtection: true);
        Assert.DoesNotContain("refresh-auth", order);
        Assert.Equal(ConnectionState.NeedsManual, controller.Snapshot.State);
        Assert.True(controller.Snapshot.ProtectionActive);
    }

    private sealed class PermitFirewall(List<string> order) : IKillSwitch
    {
        public List<string> Order { get; } = order;
        public bool HasPendingState { get; set; }
        public string? AllowedProgram { get; set; }
        public Exception? RefreshError { get; set; }
        public List<AuthEndpoint> Refreshed { get; } = [];
        public async Task<bool> RefreshAuthAsync(AuthEndpoint auth)
        {
            order.Add("refresh-auth");
            Refreshed.Add(auth);
            if (RefreshError is not null) throw RefreshError;
            var changed = !string.Equals(AllowedProgram, auth.Program, StringComparison.OrdinalIgnoreCase);
            AllowedProgram = auth.Program;
            await Task.CompletedTask;
            return changed;
        }
        public Task ApplyAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port, AuthEndpoint? auth = null)
        { order.Add("apply"); if (auth?.Program is { Length: > 0 } path) AllowedProgram = path; return Task.CompletedTask; }
        public Task UpdateNodeAsync(IReadOnlyList<IPAddress> ips, string program, int hy2Port)
        { order.Add("update"); return Task.CompletedTask; }
        public Task RemoveAsync() { order.Add("remove"); return Task.CompletedTask; }
        public Task<string?> RecoverAsync() { order.Add("recover"); return Task.FromResult<string?>(null); }
    }

    private sealed class PermitTunnel(List<string> order) : ITunnelTransport
    {
        public event EventHandler? TunnelDown { add { } remove { } }
        public Task StartAsync(JsonElement configuration, CancellationToken cancellationToken)
        { order.Add("start"); return Task.CompletedTask; }
        public void Stop() => order.Add("stop");
        public void Dispose() { }
    }
}
