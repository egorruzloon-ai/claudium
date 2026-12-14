using BrowserGuard.App.Localization;
using BrowserGuard.Core.Models;

namespace BrowserGuard.App.ViewModels;

/// <summary>One row in the diagnostics list. Never renders "not run" as success.</summary>
public sealed class DiagnosticItemViewModel
{
    public DiagnosticItemViewModel(DiagnosticCheck check)
    {
        Title = check.Title;
        State = check.State;
        Details = FormatDetails(check);
    }

    public string Title { get; }

    public CheckState State { get; }

    public string Details { get; }

    public string Glyph => State switch
    {
        CheckState.Success => "●",
        CheckState.Failure => "✕",
        _ => "○",
    };

    public System.Windows.Media.Brush Brush => State switch
    {
        CheckState.Success => (System.Windows.Media.Brush)System.Windows.Application.Current.Resources["SuccessBrush"],
        CheckState.Failure => (System.Windows.Media.Brush)System.Windows.Application.Current.Resources["ErrorBrush"],
        _ => (System.Windows.Media.Brush)System.Windows.Application.Current.Resources["MutedBrush"],
    };

    private static string FormatDetails(DiagnosticCheck check)
    {
        var details = check.Details ?? check.State switch
        {
            CheckState.NotRun => UiText.T("Проверка не выполнялась."),
            CheckState.Success => UiText.T("Успешно."),
            _ => UiText.T("Ошибка."),
        };

        if (check.Duration is { } duration)
        {
            details = $"{details} ({duration.TotalMilliseconds:0} ms)";
        }

        return details;
    }
}
