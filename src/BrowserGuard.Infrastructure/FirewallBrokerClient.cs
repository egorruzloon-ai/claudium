using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;
using BrowserGuard.Core.Broker;
using BrowserGuard.Core.Firewall;
using BrowserGuard.Core.Models;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;

namespace BrowserGuard.Infrastructure;

/// <summary>Sends one framed request to the registered Windows service.</summary>
public sealed class FirewallBrokerClient
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ResponseTimeout = TimeSpan.FromSeconds(45);

    private readonly string _brokerPath;
    private readonly string _journalPath;
    private readonly ILogger<FirewallBrokerClient> _logger;

    public FirewallBrokerClient(string brokerPath, string journalPath, ILogger<FirewallBrokerClient> logger)
    {
        _brokerPath = brokerPath;
        _journalPath = journalPath;
        _logger = logger;
    }

    public bool IsAvailable =>
        OperatingSystem.IsWindows() && IsTrustedInstallation() && FirewallServiceIdentity.GetRunningProcessId() != 0;

    private bool IsTrustedInstallation() =>
        string.Equals(_brokerPath, FirewallStorage.BrokerPath, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(_journalPath, FirewallStorage.JournalPath, StringComparison.OrdinalIgnoreCase) &&
        FirewallStorage.IsInstalled();

    public async Task<BrokerResponse> SendAsync(
        BrokerCommand command,
        string? browserPath = null,
        CancellationToken cancellationToken = default,
        int? browserProcessId = null)
    {
        if (!OperatingSystem.IsWindows() || !IsTrustedInstallation())
        {
            throw new IsolationException("Служба брандмауэра Claudium недоступна. Проверьте установку.");
        }

        var expectedPid = FirewallServiceIdentity.GetRunningProcessId();
        if (expectedPid == 0)
        {
            throw new IsolationException("Служба брандмауэра Claudium остановлена.");
        }

        await using var pipe = CreateClientPipe();
        using var connect = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connect.CancelAfter(ConnectTimeout);
        try
        {
            await pipe.ConnectAsync(connect.Token).ConfigureAwait(false);
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var actualPid) ||
                actualPid != expectedPid || FirewallServiceIdentity.GetRunningProcessId() != expectedPid)
            {
                throw new IsolationException("Ответчик канала не совпадает с зарегистрированной службой Claudium.");
            }

            var request = new BrokerRequest
            {
                Command = command,
                Mode = command == BrokerCommand.Apply ? IsolationMode.LoopbackOnly : IsolationMode.Disabled,
                BrowserPath = browserPath,
                BrowserProcessId = browserProcessId,
            };

            using var responseTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            responseTimeout.CancelAfter(ResponseTimeout);
            await BrokerFraming.WriteAsync(pipe, BrokerJson.Serialize(request), responseTimeout.Token).ConfigureAwait(false);
            var bytes = await BrokerFraming.ReadAsync(pipe, responseTimeout.Token).ConfigureAwait(false)
                ?? throw new IsolationException("Служба брандмауэра закрыла канал без ответа.");
            var response = BrokerJson.Deserialize<BrokerResponse>(bytes)
                ?? throw new IsolationException("Служба брандмауэра вернула пустой ответ.");
            if (!response.Ok)
            {
                _logger.LogWarning("Служба брандмауэра вернула ошибку: {Error}", response.Error);
                throw new IsolationException(response.Error ?? "Операция изоляции не выполнена.");
            }

            return response;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new IsolationException("Служба брандмауэра Claudium не ответила вовремя.");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or JsonException)
        {
            throw new IsolationException("Не удалось обменяться данными со службой брандмауэра Claudium.", ex);
        }
    }

    [SupportedOSPlatform("windows")]
    private static NamedPipeClientStream CreateClientPipe() =>
        new(".", FirewallServiceIdentity.PipeName, PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out int processId);
}
