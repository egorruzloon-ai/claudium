using System.Text.Json;
using System.Text.Json.Serialization;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Infrastructure;

/// <summary>
/// Plain JSON settings (no secrets). Writes are atomic to survive a crash mid-save.
/// </summary>
public sealed class JsonSettingsRepository : ISettingsRepository
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    private readonly string _filePath;
    private readonly ILogger<JsonSettingsRepository> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public JsonSettingsRepository(string filePath, ILogger<JsonSettingsRepository> logger)
    {
        _filePath = filePath;
        _logger = logger;
    }

    public async Task<AppSettings> LoadAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(_filePath))
            {
                return AppSettings.Default;
            }

            await using var stream = File.OpenRead(_filePath);
            var settings = await JsonSerializer
                .DeserializeAsync<AppSettings>(stream, Options, cancellationToken)
                .ConfigureAwait(false);

            return settings ?? AppSettings.Default;
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Файл настроек повреждён, используются значения по умолчанию.");
            TryBackupCorruptFile();
            return AppSettings.Default;
        }
        catch (IOException ex)
        {
            _logger.LogWarning(ex, "Не удалось прочитать настройки, используются значения по умолчанию.");
            return AppSettings.Default;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveAsync(AppSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var directory = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var json = JsonSerializer.SerializeToUtf8Bytes(settings, Options);
            var tempPath = _filePath + ".tmp";
            await File.WriteAllBytesAsync(tempPath, json, cancellationToken).ConfigureAwait(false);
            File.Move(tempPath, _filePath, overwrite: true);
            _logger.LogDebug("Настройки сохранены.");
        }
        finally
        {
            _gate.Release();
        }
    }

    private void TryBackupCorruptFile()
    {
        try
        {
            var backup = _filePath + $".corrupt-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}";
            File.Copy(_filePath, backup, overwrite: true);
        }
        catch (IOException)
        {
            // Diagnostics only; never block startup.
        }
    }
}
