using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using BrowserGuard.Core.Models;
using BrowserGuard.Network.Upstream;

namespace BrowserGuard.Network;

public static class ProxyProtocolDetector
{
    public static async Task<ProxyProtocol?> DetectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(3));

        ProxyProtocol[] preference = [ProxyProtocol.Https, ProxyProtocol.Socks5, ProxyProtocol.Http];
        var results = await Task.WhenAll(preference.Select(protocol =>
            DetectOnConnectionAsync(protocol, host, port, timeout.Token))).ConfigureAwait(false);

        cancellationToken.ThrowIfCancellationRequested();
        return results.FirstOrDefault(protocol => protocol.HasValue);
    }

    private static async Task<ProxyProtocol?> DetectOnConnectionAsync(
        ProxyProtocol protocol, string host, int port, CancellationToken cancellationToken)
    {
        try
        {
            using var client = new TcpClient { NoDelay = true };
            await client.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
            using var stream = client.GetStream();

            if (protocol == ProxyProtocol.Socks5)
            {
                return await Socks5UpstreamConnector.IsSocks5Async(stream, cancellationToken).ConfigureAwait(false)
                    ? protocol
                    : null;
            }

            using var tls = protocol == ProxyProtocol.Https ? new SslStream(stream, leaveInnerStreamOpen: true) : null;
            if (tls is not null)
            {
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host },
                    cancellationToken).ConfigureAwait(false);
            }

            var target = $"{ProxyProbe.TestHost}:{ProxyProbe.TestPort}";
            var (status, _) = await HttpConnectUpstreamConnector.ExchangeConnectAsync(
                tls ?? (Stream)stream, target, username: null, password: null, cancellationToken).ConfigureAwait(false);
            return status[0] == '2' || status == "407" ? protocol : null;
        }
        catch (Exception error) when (error is SocketException or IOException or AuthenticationException
            or ProxyException or OperationCanceledException)
        {
            return null;
        }
    }
}
