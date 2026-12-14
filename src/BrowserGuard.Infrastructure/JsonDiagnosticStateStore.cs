using System.Text.Json;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Models;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.Infrastructure;

/// <summary>
/// Stores the public-address baseline in the state directory. The file contains no secrets.
/// A broken file is ignored rather than blocking diagnostics.
/// </summary>
public sealed class JsonDiagnosticStateStore : IDiagnosticStateStore
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _filePath;
    private readonly ILogger<JsonDiagnosticStateStore> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public JsonDiagnosticStateStore(string filePath, ILogger<JsonDiagnosticStateStore> logger)
    {
        _filePath = filePath;
        _logger = logger;
    }

    public async Task<DiagnosticState> LoadAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(_filePath))
            {
                return DiagnosticState.Empty;
            }

            await using var stream = File.OpenRead(_filePath);
            var state = await JsonSerializer
                .DeserializeAsync<DiagnosticState>(stream, Options, cancellationToken)
                .ConfigureAwait(false);

            return state ?? DiagnosticState.Empty;
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "Файл состояния диагностики повреждён, база адреса будет создана заново.");
            return DiagnosticState.Empty;
        }
        catch (IOException ex)
        {
            _logger.LogWarning(ex, "Не удалось прочитать состояние диагностики.");
            return DiagnosticState.Empty;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveAsync(DiagnosticState state, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(state);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var directory = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var json = JsonSerializer.SerializeToUtf8Bytes(state, Options);
            var tempPath = _filePath + ".tmp";
            await File.WriteAllBytesAsync(tempPath, json, cancellationToken).ConfigureAwait(false);
            File.Move(tempPath, _filePath, overwrite: true);
        }
        catch (IOException ex)
        {
            _logger.LogWarning(ex, "Не удалось сохранить состояние диагностики.");
        }
        finally
        {
            _gate.Release();
        }
    }
}
