using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using BrowserGuard.Network;
using BrowserGuard.Network.Navigation;
using Microsoft.Extensions.Logging.Abstractions;
using BrowserGuard.Core.Broker;
using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;
using BrowserGuard.Infrastructure;
using BrowserGuard.Security;

namespace BrowserGuard.IntegrationTests;

/// <summary>
/// Windows-only checks. They must be run on a real Windows machine; on Linux they are
/// expected to be skipped by the runtime and are reported as NOT_RUN.
/// </summary>
public sealed class WindowsSecurityTests
{
    [WindowsFact]
    public async Task BrokerResponse_RemainsReadableUntilClientCloses()
    {
        var name = $"claudium-test-{Guid.NewGuid():N}";
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 8192, 8192);
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var connection = server.WaitForConnectionAsync(timeout.Token);
        await client.ConnectAsync(timeout.Token);
        await connection;

        var payload = BrokerJson.Serialize(new BrokerResponse { Ok = true });
        var response = ReplyAndDisconnectAsync();
        Assert.Equal(payload, await BrokerFraming.ReadAsync(client, timeout.Token));
        Assert.False(response.IsCompleted);

        await client.DisposeAsync();
        await response;

        async Task ReplyAndDisconnectAsync()
        {
            await BrokerFraming.WriteResponseAsync(server, payload, timeout.Token);
            server.Disconnect();
        }
    }

    [WindowsFact]
    public async Task DpapiStore_RoundTripsSecret_AndNeverStoresPlaintext()
    {
        var directory = Path.Combine(Path.GetTempPath(), "bg-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var file = Path.Combine(directory, "secrets.dat");

        try
        {
            var store = new DpapiSecretStore(file);
            await store.SetAsync("proxy.password", "super-secret-value");

            Assert.Equal("super-secret-value", await store.GetAsync("proxy.password"));

            var raw = await File.ReadAllBytesAsync(file);
            Assert.DoesNotContain("super-secret-value", System.Text.Encoding.UTF8.GetString(raw));

            await store.DeleteAsync("proxy.password");
            Assert.Null(await store.GetAsync("proxy.password"));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task SettingsRepository_DoesNotPersistAnySecretField()
    {
        var directory = Path.Combine(Path.GetTempPath(), "bg-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var file = Path.Combine(directory, "config.json");

        try
        {
            var repository = new JsonSettingsRepository(
                file,
                Microsoft.Extensions.Logging.Abstractions.NullLogger<JsonSettingsRepository>.Instance);

            await repository.SaveAsync(AppSettings.Default with
            {
                Proxy = new ProxySettings
                {
                    Host = "203.0.113.10",
                    Port = 1080,
                    Username = "some-user",
                },
            });

            var json = await File.ReadAllTextAsync(file);
            Assert.Contains("203.0.113.10", json, StringComparison.Ordinal);
            Assert.DoesNotContain("password", json, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task FirewallJournal_IsAbsentOrOwnedByBrowserGuard()
    {
        var journal = AppPaths.FirewallJournalFile;

        if (!File.Exists(journal))
        {
            return; // No isolation run yet on this machine.
        }

        var json = await File.ReadAllTextAsync(journal);
        Assert.True(
            BrowserGuard.Core.Firewall.FirewallJournalSerializer.TryParse(json, out var parsed),
            "Журнал правил имеет некорректный формат.");

        Assert.True(parsed.IsSchemaSupported, "Версия схемы журнала не поддерживается.");
        Assert.All(parsed.GetRemovableRuleNames(), name =>
            Assert.StartsWith(BrowserGuard.Core.Firewall.FirewallPlanBuilder.RulePrefix, name));
    }

    [Fact]
    public void BrokerAndJournalUseFixedMachineWidePaths()
    {
        Assert.Equal(Path.Combine(FirewallStorage.DirectoryPath, "bin", FirewallStorage.BrokerFileName),
            AppPaths.FirewallBrokerExecutable);
        Assert.Equal(FirewallStorage.DirectoryPath, Path.GetDirectoryName(AppPaths.FirewallJournalFile));
    }
    [WindowsFact]
    public async Task RelayAcceptsSocketFromJobDuringNormalBrowserProtocol()
    {
        using var upstream = new TcpListener(IPAddress.Loopback, 0);
        upstream.Start();
        await using var relay = new LocalProxyRelay(NullLogger<LocalProxyRelay>.Instance);
        var endpoint = await relay.StartAsync(new ProxySettings
        {
            Host = "127.0.0.1",
            Port = ((IPEndPoint)upstream.LocalEndpoint).Port,
        }, null);
        Assert.False(relay.OwnsBrowserProcess(Environment.ProcessId));
        await using var navigation = new NavigationGuard(
            NullLogger<NavigationGuard>.Instance, relay.OwnsBrowserConnection);
        await navigation.StartAsync(endpoint.Port);

        var powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var start = new ProcessStartInfo(powershell) { UseShellExecute = false, CreateNoWindow = true };
        start.ArgumentList.Add("-NoProfile");
        start.ArgumentList.Add("-NonInteractive");
        start.ArgumentList.Add("-Command");
        start.ArgumentList.Add($$"""
            $client = [Net.Sockets.TcpClient]::new('127.0.0.1', {{endpoint.Port}})
            try {
                $stream = $client.GetStream()
                $stream.ReadTimeout = 5000
                $stream.Write([byte[]]@(5, 1, 0), 0, 3)
                if ($stream.ReadByte() -ne 5 -or $stream.ReadByte() -ne 0) { exit 1 }
            } finally { $client.Dispose() }
            $client = [Net.Sockets.TcpClient]::new('127.0.0.1', {{navigation.PacPort}})
            try {
                $stream = $client.GetStream()
                $stream.ReadTimeout = 5000
                $request = [Text.Encoding]::ASCII.GetBytes("GET /proxy.pac HTTP/1.1`r`nHost: localhost`r`n`r`n")
                $stream.Write($request, 0, $request.Length)
                $reader = [IO.StreamReader]::new($stream)
                if (-not $reader.ReadLine().StartsWith('HTTP/1.1 200')) { exit 1 }
            } finally { $client.Dispose() }
            $client = [Net.Sockets.TcpClient]::new('127.0.0.1', {{navigation.BlockPort}})
            try {
                $stream = $client.GetStream()
                $stream.ReadTimeout = 5000
                $request = [Text.Encoding]::ASCII.GetBytes("CONNECT external.example:443 HTTP/1.1`r`nHost: external.example:443`r`n`r`n")
                $stream.Write($request, 0, $request.Length)
                $reader = [IO.StreamReader]::new($stream)
                if (-not $reader.ReadLine().StartsWith('HTTP/1.1 403')) { exit 1 }
            } finally { $client.Dispose() }
            """);
        using var browser = await relay.StartRelayedBrowserAsync(start, (pid, _) =>
        {
            Assert.Equal(powershell, WindowsPath.ReadProcessImage(pid), ignoreCase: true);
            return Task.CompletedTask;
        });
        Assert.NotNull(browser);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await browser.WaitForExitAsync(deadline.Token);
            Assert.Equal(0, browser.ExitCode);
            await relay.WaitForBrowserJobExitAsync(deadline.Token);
            Assert.False(relay.HasActiveBrowserProcesses());
        }
        finally
        {
            if (!browser.HasExited)
            {
                browser.Kill(entireProcessTree: true);
            }
        }

        Assert.False(upstream.Pending());
    }
}
