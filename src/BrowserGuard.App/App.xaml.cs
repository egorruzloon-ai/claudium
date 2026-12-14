using System.Windows;
using System.Windows.Threading;
using BrowserGuard.App.Services;
using BrowserGuard.App.ViewModels;
using BrowserGuard.App.Views;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Infrastructure;
using BrowserGuard.Network;
using BrowserGuard.Network.WebRtc;
using BrowserGuard.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Serilog;

namespace BrowserGuard.App;

public partial class App : Application
{
    private ServiceProvider? _provider;
    private Serilog.ILogger? _serilog;
    private bool _isShowingFatalError;
    private Mutex? _singleInstance;
    private bool _ownsSingleInstance;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        try
        {
            // One instance owns the isolated profile. A second window would share
            // the same Chromium profile directory and corrupt it.
            _singleInstance = new Mutex(initiallyOwned: true, @"Global\Claudium.SingleInstance", out var isFirstInstance);
            _ownsSingleInstance = isFirstInstance;
            if (!isFirstInstance)
            {
                // The running instance owns the profile. Exit before touching it.
                Shutdown(0);
                return;
            }

            AppPaths.EnsureCreated();
            _serilog = AppLogging.Create(AppPaths.LogsDirectory);
            Log.Logger = _serilog;

            var services = new ServiceCollection();
            services.AddLogging(builder => builder.AddSerilog(_serilog, dispose: false));

            services.AddSingleton<ISettingsRepository>(sp => new JsonSettingsRepository(
                AppPaths.ConfigFile,
                sp.GetRequiredService<ILogger<JsonSettingsRepository>>()));
            services.AddSingleton<ISecretStore>(_ => new DpapiSecretStore(AppPaths.SecretsFile));
            services.AddSingleton<BrowserGuard.Core.Proxy.ProxyPasswordStore>();
            services.AddSingleton<IProxyProbe, ProxyProbe>();
            services.AddSingleton<IProxyRelay, LocalProxyRelay>();
            services.AddSingleton<IRelayBrowserLauncher>(sp => (IRelayBrowserLauncher)sp.GetRequiredService<IProxyRelay>());
            services.AddSingleton<ExternalIpChecker>();
            services.AddSingleton<IExternalIpProvider>(sp => sp.GetRequiredService<ExternalIpChecker>());
            services.AddSingleton<IExternalIpv6Provider>(sp => sp.GetRequiredService<ExternalIpChecker>());
            services.AddSingleton<IDnsProbe, DnsResolverProbe>();
            services.AddSingleton<IWebRtcProbe, WebRtcProbe>();
            services.AddSingleton<IDiagnosticStateStore>(sp => new JsonDiagnosticStateStore(
                AppPaths.StateFile,
                sp.GetRequiredService<ILogger<JsonDiagnosticStateStore>>()));
            services.AddSingleton<IConnectivityDiagnostics, ConnectivityDiagnostics>();
            services.AddSingleton<IBrowserProcessProbe, WindowsBrowserProcessProbe>();
            services.AddSingleton<IBrowserLauncher, ChromiumProcessManager>();
            services.AddSingleton(sp => new WorkspaceIdentityStore(
                AppPaths.WorkspaceIdentityFile,
                sp.GetRequiredService<ILogger<WorkspaceIdentityStore>>()));
            services.AddSingleton<IFirewallController>(sp => new FirewallController(
                new FirewallBrokerClient(
                    AppPaths.FirewallBrokerExecutable,
                    AppPaths.FirewallJournalFile,
                    sp.GetRequiredService<ILogger<FirewallBrokerClient>>()),
                AppPaths.FirewallJournalFile,
                sp.GetRequiredService<ILogger<FirewallController>>()));
            services.AddSingleton<ThemeService>();
            services.AddSingleton<NavigationCoordinator>();
            services.AddSingleton<WorkspaceWindowTracker>();
            services.AddSingleton<WorkspaceSession>();
            services.AddSingleton<MainViewModel>();
            services.AddSingleton<MainWindow>();
            services.AddTransient<SettingsViewModel>();
            services.AddTransient<OnboardingViewModel>();

            _provider = services.BuildServiceProvider(new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            });

            DispatcherUnhandledException += OnDispatcherUnhandledException;
            AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
            TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

            var settingsRepository = _provider.GetRequiredService<ISettingsRepository>();
            var settings = await settingsRepository.LoadAsync();

            BrowserGuard.App.Localization.LocalizationService.Apply(settings.Language);
            _provider.GetRequiredService<ThemeService>().Apply(settings.Theme);

            var proxyConfigured = !string.IsNullOrWhiteSpace(settings.Proxy.Host) &&
                                  BrowserGuard.Core.Proxy.ProxySettingsValidator.Validate(settings.Proxy).IsValid;
            var session = _provider.GetRequiredService<WorkspaceSession>();
            if (!session.HasPendingRules &&
                (!settings.OnboardingCompleted || !settings.ClaudeSignInConfirmedByUser || !proxyConfigured))
            {
                // The wizard is the first window, so WPF would treat its close as the main
                // window closing. Keep the process alive until the real window is ready.
                ShutdownMode = ShutdownMode.OnExplicitShutdown;

                var onboardingViewModel = _provider.GetRequiredService<OnboardingViewModel>();
                await onboardingViewModel.LoadAsync();
                var onboarding = new OnboardingWindow(onboardingViewModel);
                onboarding.Loaded += (_, _) => Services.TitleBarTheme.Apply(onboarding, settings.Theme);
                var completed = onboarding.ShowDialog() == true;
                if (!completed)
                {
                    var result = await session.StopAsync();
                    if (!result.NeedsManualRestore)
                    {
                        Shutdown(0);
                        return;
                    }
                }
                else
                {
                    _provider.GetRequiredService<MainViewModel>().AdoptOnboardingWorkspace();
                }

                MainWindow = null;
                ShutdownMode = ShutdownMode.OnMainWindowClose;
            }

            var window = _provider.GetRequiredService<MainWindow>();
            MainWindow = window;
            window.Show();

            _serilog.Information("Claudium запущен.");
        }
        catch (Exception ex)
        {
            try
            {
                if (_provider is not null)
                {
                    await _provider.GetRequiredService<WorkspaceSession>().StopAsync();
                }
            }
            catch (Exception cleanupError)
            {
                _serilog?.Warning(cleanupError, "Ошибка при остановке рабочего пространства.");
            }

            ShowFatalError("Не удалось запустить Claudium.", ex);
            Shutdown(1);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try
        {
            _serilog?.Information("Claudium завершается.");
            if (_provider is not null)
            {
                _provider.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
        }
        finally
        {
            if (_ownsSingleInstance)
            {
                _singleInstance?.ReleaseMutex();
            }

            _singleInstance?.Dispose();
            Log.CloseAndFlush();
            base.OnExit(e);
        }
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        _serilog?.Error(e.Exception, "Необработанная ошибка интерфейса.");
        e.Handled = true;
        ShowFatalError("Произошла ошибка. Подробности записаны в журнал.", e.Exception);
    }

    private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e) =>
        _serilog?.Error(e.ExceptionObject as Exception, "Необработанная ошибка приложения.");

    private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        _serilog?.Error(e.Exception, "Необработанная ошибка фоновой задачи.");
        e.SetObserved();
    }

    private void ShowFatalError(string message, Exception ex)
    {
        if (_isShowingFatalError)
        {
            return;
        }

        _isShowingFatalError = true;
        _serilog?.Error(ex, message);
        MessageBox.Show(
            $"{message}\n\n{ex.Message}\n\nЖурнал: {AppPaths.LogsDirectory}",
            "Claudium",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        _isShowingFatalError = false;
    }
}
