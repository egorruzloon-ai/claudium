using System.ComponentModel;
using System.Windows;
using System.Windows.Media.Animation;
using System.Windows.Input;
using System.Windows.Threading;
using BrowserGuard.App.Services;
using BrowserGuard.App.ViewModels;

namespace BrowserGuard.App.Views;

public partial class MainWindow : Window
{
    private bool _shutdownStarted;
    private IInputElement? _focusBeforeOverlay;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        DataContext = viewModel;
        Loaded += OnLoaded;
        Closing += OnClosing;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel viewModel)
        {
            TitleBarTheme.Apply(this, viewModel.CurrentTheme);
            ApplyLogo(viewModel.IsWorkspaceOpen, animate: false);
            viewModel.PropertyChanged += OnViewModelPropertyChanged;
            await viewModel.InitializeAsync();
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.IsWorkspaceOpen) && sender is MainViewModel viewModel)
        {
            ApplyLogo(viewModel.IsWorkspaceOpen, animate: true);
        }

        if (e.PropertyName == nameof(MainViewModel.CurrentTheme) && sender is MainViewModel themed)
        {
            TitleBarTheme.Apply(this, themed.CurrentTheme);
        }

        if (e.PropertyName == nameof(MainViewModel.OverlayContent))
        {
            SetOverlayOpen((sender as MainViewModel)?.OverlayContent is not null);
        }
    }

    private void SetOverlayOpen(bool open)
    {
        if (open)
        {
            if (Overlay.Visibility == Visibility.Visible)
            {
                return;
            }

            _focusBeforeOverlay = Keyboard.FocusedElement;
            ShellContent.IsEnabled = false;
            Overlay.Visibility = Visibility.Visible;
            Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(() =>
            {
                if (Overlay.Visibility == Visibility.Visible)
                {
                    OverlayHost.MoveFocus(new TraversalRequest(FocusNavigationDirection.First));
                }
            }));
            return;
        }

        Overlay.Visibility = Visibility.Collapsed;
        ShellContent.IsEnabled = true;
        if (_focusBeforeOverlay is { } previous)
        {
            Keyboard.Focus(previous);
            _focusBeforeOverlay = null;
        }
    }

    private void ApplyLogo(bool workspaceOpen, bool animate)
    {
        var target = workspaceOpen ? 1d : 0d;
        SetLogoOpacity(LogoConnected, target, animate);
        SetLogoOpacity(LogoDefault, 1 - target, animate);
    }

    private static void SetLogoOpacity(UIElement logo, double target, bool animate)
    {
        var current = logo.Opacity;
        logo.BeginAnimation(OpacityProperty, null);
        logo.Opacity = target;

        if (animate && SystemParameters.ClientAreaAnimation)
        {
            logo.BeginAnimation(OpacityProperty, new DoubleAnimation(current, target, TimeSpan.FromMilliseconds(400))
            {
                EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseInOut },
                FillBehavior = FillBehavior.Stop,
            });
        }
    }

    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        e.Cancel = true;
        if (_shutdownStarted)
        {
            return;
        }

        _shutdownStarted = true;

        if (DataContext is MainViewModel viewModel)
        {
            if (!await viewModel.ShutdownAsync())
            {
                _shutdownStarted = false;
                return;
            }

            viewModel.PropertyChanged -= OnViewModelPropertyChanged;
        }

        // Shutdown can finish synchronously while WPF is still raising Closing.
        await Dispatcher.InvokeAsync(() =>
        {
            Closing -= OnClosing;
            Close();
        });
    }
}
