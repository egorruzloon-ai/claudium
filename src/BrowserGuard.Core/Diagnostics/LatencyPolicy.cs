namespace BrowserGuard.Core.Diagnostics;

/// <summary>
/// Latency classes for the proxy tunnel. The threshold is deliberately generous:
/// a remote residential proxy is expected to answer slower than a local server.
/// </summary>
public static class LatencyPolicy
{
    public static readonly TimeSpan GoodThreshold = TimeSpan.FromMilliseconds(1500);

    public static readonly TimeSpan PoorThreshold = TimeSpan.FromSeconds(3);

    public enum Rating
    {
        Good = 0,
        Acceptable = 1,
        Poor = 2,
    }

    public static Rating Rate(TimeSpan latency)
    {
        if (latency < GoodThreshold)
        {
            return Rating.Good;
        }

        return latency < PoorThreshold ? Rating.Acceptable : Rating.Poor;
    }

    public static string Describe(Rating rating) => rating switch
    {
        Rating.Good => "низкая",
        Rating.Acceptable => "умеренная",
        _ => "высокая",
    };
}
