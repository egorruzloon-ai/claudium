using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BrowserGuard.Core.Abstractions;

namespace BrowserGuard.Security;

/// <summary>
/// Windows DPAPI-backed secret storage (scope: current user).
/// Secrets are encrypted per value and never written in plaintext.
/// </summary>
public sealed class DpapiSecretStore : ISecretStore
{
    /// <summary>
    /// Additional entropy is not a secret; it only binds the blob to this application.
    /// Losing it (e.g. a reinstall with a different constant) makes old blobs unreadable.
    /// </summary>
    private static readonly byte[] Entropy =
    [
        0x42, 0x72, 0x6F, 0x77, 0x73, 0x65, 0x72, 0x47, 0x75, 0x61, 0x72, 0x64, 0x2D, 0x76, 0x31, 0x00,
        0x9C, 0x11, 0xA4, 0x5E, 0x2B, 0x77, 0xD0, 0x3F, 0x61, 0x18, 0xC9, 0x8E, 0x45, 0x00, 0x7A, 0xB2,
    ];

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
    };

    private readonly string _filePath;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public DpapiSecretStore(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("Путь к хранилищу секретов не задан.", nameof(filePath));
        }

        _filePath = filePath;
    }

    public async Task<string?> GetAsync(string key, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var values = await LoadAsync(cancellationToken).ConfigureAwait(false);
            if (!values.TryGetValue(key, out var encoded))
            {
                return null;
            }

            var protectedBytes = Convert.FromBase64String(encoded);
            byte[] plain = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
            try
            {
                return Encoding.UTF8.GetString(plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch (Exception ex) when (ex is JsonException or FormatException or CryptographicException)
        {
            // A corrupt or foreign blob must not crash the app; it is treated as "no secret".
            return null;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SetAsync(string key, string secret, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        ArgumentNullException.ThrowIfNull(secret);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var values = await LoadAsync(cancellationToken).ConfigureAwait(false);
            var plain = Encoding.UTF8.GetBytes(secret);
            try
            {
                var protectedBytes = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
                values[key] = Convert.ToBase64String(protectedBytes);
                await SaveAsync(values, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task DeleteAsync(string key, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var values = await LoadAsync(cancellationToken).ConfigureAwait(false);
            if (values.Remove(key))
            {
                await SaveAsync(values, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<Dictionary<string, string>> LoadAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(_filePath))
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        await using var stream = File.OpenRead(_filePath);
        var values = await JsonSerializer
            .DeserializeAsync<Dictionary<string, string>>(stream, JsonOptions, cancellationToken)
            .ConfigureAwait(false);

        return values ?? new Dictionary<string, string>(StringComparer.Ordinal);
    }

    private async Task SaveAsync(Dictionary<string, string> values, CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var json = JsonSerializer.SerializeToUtf8Bytes(values, JsonOptions);

        // Values are already DPAPI-protected individually; the file itself is plain JSON
        // with base64 blobs. Encrypting the whole file as well would make it unreadable
        // because the loader parses JSON directly.
        var tempPath = _filePath + ".tmp";

        try
        {
            await File.WriteAllBytesAsync(tempPath, json, cancellationToken).ConfigureAwait(false);
            File.Move(tempPath, _filePath, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
            if (File.Exists(tempPath))
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch (IOException)
                {
                    // Best effort cleanup; the main file is already consistent.
                }
            }
        }
    }
}
