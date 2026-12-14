namespace BrowserGuard.Core.Models;

/// <summary>
/// Raised when isolation cannot be applied or removed. The message is user-facing and must
/// never be replaced by a silent success.
/// </summary>
public sealed class IsolationException : Exception
{
    public IsolationException(string message)
        : base(message)
    {
    }

    public IsolationException(string message, Exception inner)
        : base(message, inner)
    {
    }
}
