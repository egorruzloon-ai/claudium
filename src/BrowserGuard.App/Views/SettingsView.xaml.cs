using System.Windows;
using System.Windows.Controls;
using BrowserGuard.App.Localization;
using BrowserGuard.App.ViewModels;

namespace BrowserGuard.App.Views;

/// <summary>
/// Settings as a modal panel inside the main window (DESIGN.md): no second window,
/// no extra taskbar entry, Esc/close returns to the previous screen.
/// </summary>
public partial class SettingsView : UserControl
{
    private readonly SettingsViewModel _viewModel;
    private bool _passwordVisible;

    public SettingsView(SettingsViewModel viewModel)
    {
        InitializeComponent();
        _viewModel = viewModel;
        DataContext = viewModel;
    }

    /// <summary>Raised when the panel should be dismissed (saved or cancelled).</summary>
    public event EventHandler? CloseRequested;

    /// <summary>Raised after a successful save so the shell can reload its settings.</summary>
    public event EventHandler? Saved;

    public bool IsSaving => _viewModel.IsBusy;

    private string CurrentPassword => _passwordVisible ? VisiblePasswordInput.Text : PasswordInput.Password;

    private void OnTogglePassword(object sender, RoutedEventArgs e)
    {
        _passwordVisible = !_passwordVisible;
        if (_passwordVisible)
        {
            VisiblePasswordInput.Text = PasswordInput.Password;
            PasswordInput.Visibility = Visibility.Collapsed;
            VisiblePasswordInput.Visibility = Visibility.Visible;
        }
        else
        {
            PasswordInput.Password = VisiblePasswordInput.Text;
            VisiblePasswordInput.Visibility = Visibility.Collapsed;
            PasswordInput.Visibility = Visibility.Visible;
        }

        ShowPasswordButton.Content = UiText.Key(
            _passwordVisible ? "Onboarding.Hide" : "Onboarding.Show");
    }

    private async void OnSave(object sender, RoutedEventArgs e)
    {
        if (await _viewModel.TrySaveAsync(CurrentPassword))
        {
            Saved?.Invoke(this, EventArgs.Empty);
            CloseRequested?.Invoke(this, EventArgs.Empty);
        }
    }

    private void OnCancel(object sender, RoutedEventArgs e) => CloseRequested?.Invoke(this, EventArgs.Empty);
}
