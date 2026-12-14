using Serilog;
using Serilog.Events;

namespace BrowserGuard.Infrastructure;

public static class AppLogging
{
    /// <summary>
    /// Structured rolling file log. Secrets are never passed to the logger; the redactor
    /// in Core is applied to user-facing messages and any diagnostic text.
    /// </summary>
    public static Serilog.ILogger Create(string logDirectory)
    {
        Directory.CreateDirectory(logDirectory);

        return new LoggerConfiguration()
            .MinimumLevel.Information()
            .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
            .Enrich.WithProperty("app", AppPaths.ProductName)
            .WriteTo.File(
                Path.Combine(logDirectory, "browserguard-.log"),
                rollingInterval: RollingInterval.Day,
                retainedFileCountLimit: 14,
                rollOnFileSizeLimit: true,
                fileSizeLimitBytes: 10 * 1024 * 1024,
                shared: false,
                outputTemplate:
                "{Timestamp:yyyy-MM-dd HH:mm:ss.fff} [{Level:u3}] {Message:lj}{NewLine}{Exception}")
            .CreateLogger();
    }
}
