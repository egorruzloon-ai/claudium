using System.Windows;
using System.Windows.Controls;

namespace BrowserGuard.App.Views;

/// <summary>Diagnostics detail panel inside the main window (DESIGN.md).</summary>
public partial class DiagnosticsView : UserControl
{
    public DiagnosticsView()
    {
        InitializeComponent();
    }

    /// <summary>Raised when the panel should be dismissed with Esc or the close button.</summary>
    public event EventHandler? CloseRequested;

    private void OnClose(object sender, RoutedEventArgs e) => CloseRequested?.Invoke(this, EventArgs.Empty);
}
