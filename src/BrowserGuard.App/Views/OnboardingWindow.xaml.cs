using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using BrowserGuard.App.ViewModels;

namespace BrowserGuard.App.Views;

public partial class OnboardingWindow : Window
{
    private readonly OnboardingViewModel _viewModel;
    private bool _passwordVisible;
    private readonly CancellationTokenSource _lifetime = new();
    private Task? _action;
    private bool _closeRequested;

    public OnboardingWindow(OnboardingViewModel viewModel)
    {
        InitializeComponent();
        _viewModel = viewModel;
        DataContext = viewModel;
        _viewModel.PropertyChanged += OnViewModelPropertyChanged;
        _viewModel.ObserveSession();
        Closed += (_, _) =>
        {
            _viewModel.DetachSession();
            _viewModel.PropertyChanged -= OnViewModelPropertyChanged;
            _lifetime.Dispose();
        };
        Closing += OnClosing;
        UpdateStep();
    }

    private async void OnPrimaryAction(object sender, RoutedEventArgs e)
    {
        if (_closeRequested || _viewModel.IsBusy)
        {
            return;
        }

        _action = _viewModel.PageIndex switch
        {
            0 => _viewModel.TestProxyAsync(CurrentPassword, _lifetime.Token),
            1 => _viewModel.OpenWorkspaceAsync(_lifetime.Token),
            _ => _viewModel.FinishAsync(),
        };
        try
        {
            await _action;
        }
        catch (OperationCanceledException) when (_closeRequested)
        {
        }
    }

    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_viewModel.Finished)
        {
            return;
        }

        e.Cancel = true;
        if (_closeRequested)
        {
            return;
        }

        _closeRequested = true;
        _lifetime.Cancel();
        if (_action is not null)
        {
            try
            {
                await _action;
            }
            catch (OperationCanceledException)
            {
            }
        }

        // Closing must finish before the dialog can be closed again.
        await Dispatcher.InvokeAsync(() =>
        {
            if (!_viewModel.Finished)
            {
                Closing -= OnClosing;
                Close();
            }
        });
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(OnboardingViewModel.PageIndex) or nameof(OnboardingViewModel.IsBusy))
        {
            UpdateStep();
        }

        if (e.PropertyName == nameof(OnboardingViewModel.Finished) && _viewModel.Finished)
        {
            DialogResult = true;
        }
    }

    private void UpdateStep()
    {
        StepLabel.Text = BrowserGuard.App.Localization.Localization.Instance.Format(
            "Onboarding.Step", _viewModel.PageIndex + 1, 3);
        PrimaryButton.Content = _viewModel.PageIndex switch
        {
            0 => BrowserGuard.App.Localization.Localization.Instance.Get("Onboarding.TestContinue"),
            1 => BrowserGuard.App.Localization.Localization.Instance.Get("Onboarding.OpenClaudeSignIn"),
            _ => BrowserGuard.App.Localization.Localization.Instance.Get("Onboarding.Done"),
        };
        PrimaryButton.IsEnabled = !_viewModel.IsBusy;
    }

    private void OnTogglePassword(object sender, RoutedEventArgs e)
    {
        _passwordVisible = !_passwordVisible;
        if (_passwordVisible)
        {
            VisiblePasswordInput.Text = PasswordInput.Password;
            PasswordInput.Visibility = Visibility.Collapsed;
            VisiblePasswordInput.Visibility = Visibility.Visible;
            ShowPasswordButton.Content = BrowserGuard.App.Localization.Localization.Instance.Get("Onboarding.Hide");
        }
        else
        {
            PasswordInput.Password = VisiblePasswordInput.Text;
            VisiblePasswordInput.Visibility = Visibility.Collapsed;
            PasswordInput.Visibility = Visibility.Visible;
            ShowPasswordButton.Content = BrowserGuard.App.Localization.Localization.Instance.Get("Onboarding.Show");
        }
    }

    private string CurrentPassword =>
        _passwordVisible ? VisiblePasswordInput.Text : PasswordInput.Password;
}
