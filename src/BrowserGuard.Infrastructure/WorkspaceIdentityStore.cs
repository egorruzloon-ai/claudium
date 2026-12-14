using System.Text.Json;
using BrowserGuard.Core.Chromium;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Infrastructure;

/// <summary>
/// Remembers which browser profile the current isolation rules belong to. The firewall journal
/// is written by the elevated helper and does not carry the profile, but the "is the managed
/// browser still alive?" question cannot be answered without it — especially after a crash,
/// when the app no longer has a process handle.
/// <para>
/// Contains no secrets: only two file-system paths.
/// </para>
/// </summary>
public sealed class WorkspaceIdentityStore
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
    };

    private readonly string _path;
    private readonly ILogger<WorkspaceIdentityStore> _logger;

    public WorkspaceIdentityStore(string path, ILogger<WorkspaceIdentityStore> logger)
    {
        _path = path;
        _logger = logger;
    }

    public void Save(ManagedBrowserIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);

        try
        {
            var directory = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var payload = new Payload
            {
                ExecutablePath = identity.ExecutablePath,
                ProfileDirectory = identity.ProfileDirectory,
            };

            File.WriteAllText(_path, JsonSerializer.Serialize(payload, Options));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Losing this file only makes a later restore more conservative.
            _logger.LogWarning(ex, "Не удалось сохранить идентификатор рабочего пространства.");
        }
    }

    public ManagedBrowserIdentity? TryLoad()
    {
        try
        {
            if (!File.Exists(_path))
            {
                return null;
            }

            var payload = JsonSerializer.Deserialize<Payload>(File.ReadAllText(_path), Options);
            return payload is null
                ? null
                : ManagedBrowserIdentity.TryCreate(payload.ExecutablePath, payload.ProfileDirectory);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            _logger.LogWarning(ex, "Не удалось прочитать идентификатор рабочего пространства.");
            return null;
        }
    }

    public void Delete()
    {
        try
        {
            if (File.Exists(_path))
            {
                File.Delete(_path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Не удалось удалить идентификатор рабочего пространства.");
        }
    }

    private sealed record Payload
    {
        public string? ExecutablePath { get; init; }

        public string? ProfileDirectory { get; init; }
    }
}
