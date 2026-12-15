using System.Diagnostics;
using System.Windows;
using BrowserGuard.App.Views;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Channels;
using System.Windows.Automation;
using BrowserGuard.Core.Abstractions;
using BrowserGuard.Core.Policy;
using Microsoft.Extensions.Logging;

namespace BrowserGuard.App.Services;

/// <summary>Observes the relay job's Chromium windows and keeps them under the Claudium taskbar entry.</summary>
public sealed class WorkspaceWindowTracker(ILogger<WorkspaceWindowTracker> logger, IRelayBrowserLauncher browser) : IDisposable
{
    private const uint ObjectShow = 0x8002;
    private const uint ObjectNameChange = 0x800C;
    private const int GwlExStyle = -20;
    private const int WsExAppWindow = 0x00040000;
    private const int WsExToolWindow = 0x00000080;
    private const uint WmClose = 0x0010;

    private WinEventProc? _callback;
    private IntPtr _showHook;
    private IntPtr _nameHook;
    private CancellationTokenSource? _lifetime;
    private TaskCompletionSource? _firstVisibleWindow;

    // Install and remove the out-of-context hooks on the WPF message-pump thread.
    public void Start()
    {
        if (_lifetime is not null)
        {
            return;
        }

        var firstVisibleWindow = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _firstVisibleWindow = firstVisibleWindow;
        var windows = Channel.CreateBounded<IntPtr>(new BoundedChannelOptions(128)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.DropOldest,
        });
        _callback = (_, _, window, objectId, childId, _, _) =>
        {
            if (objectId == 0 && childId == 0 && IsChromiumWindow(window))
            {
                if (IsWindowVisible(window))
                {
                    firstVisibleWindow.TrySetResult();
                }

                windows.Writer.TryWrite(window);
            }
        };
        _showHook = SetWinEventHook(ObjectShow, ObjectShow, IntPtr.Zero, _callback, 0, 0, 0);
        _nameHook = SetWinEventHook(ObjectNameChange, ObjectNameChange, IntPtr.Zero, _callback, 0, 0, 0);
        if (_showHook == IntPtr.Zero || _nameHook == IntPtr.Zero)
        {
            Stop();
            throw new InvalidOperationException("Не удалось начать наблюдение за окнами Chromium.");
        }

        _lifetime = new CancellationTokenSource();
        var token = _lifetime.Token;
        _ = Task.Run(() => InspectWindowsAsync(windows.Reader, token));
    }

    public Task WaitForVisibleWindowAsync(CancellationToken cancellationToken) =>
        (_firstVisibleWindow ?? throw new InvalidOperationException("Наблюдение за окнами Chromium не начато."))
        .Task.WaitAsync(cancellationToken);

    private async Task InspectWindowsAsync(ChannelReader<IntPtr> windows, CancellationToken token)
    {
        try
        {
            await foreach (var window in windows.ReadAllAsync(token).ConfigureAwait(false))
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    if (!IsChromiumWindow(window))
                    {
                        continue;
                    }

                    var style = GetWindowLong(window, GwlExStyle);
                    var updated = (style | WsExToolWindow) & ~WsExAppWindow;
                    if (updated != style)
                    {
                        SetWindowLong(window, GwlExStyle, updated);
                    }

                    var element = AutomationElement.FromHandle(window);
                    var address = element?.FindFirst(TreeScope.Descendants,
                        new PropertyCondition(AutomationElement.AutomationIdProperty, "view_1012"));
                    if (address is null || address.Current.ControlType != ControlType.Edit ||
                        address.Current.BoundingRectangle.IsEmpty || !IsInBrowserChrome(address, element!) ||
                        !address.TryGetCurrentPattern(ValuePattern.Pattern, out var pattern))
                    {
                        continue;
                    }

                    var text = ((ValuePattern)pattern).Current.Value?.Trim();
                    if (string.IsNullOrEmpty(text))
                    {
                        continue;
                    }

                    var completeUrl = Uri.TryCreate(text, UriKind.Absolute, out var url) &&
                        ExternalLinkPolicy.IsSafeExternalUrl(text);
                    if (token.IsCancellationRequested ||
                        !ExternalLinkPolicy.RequiresConfirmation(completeUrl ? text : "https://" + text) ||
                        !IsChromiumWindow(window) || !PostMessage(window, WmClose, IntPtr.Zero, IntPtr.Zero))
                    {
                        continue;
                    }

                    if (completeUrl && url!.UserInfo.Length == 0)
                    {
                        await Application.Current.Dispatcher.InvokeAsync(() => ConfirmExternalLink(url),
                            System.Windows.Threading.DispatcherPriority.Normal, token).Task.ConfigureAwait(false);
                    }
                }
                catch (Exception ex)
                {
                    logger.LogDebug(ex, "Ошибка наблюдения за окном Chromium.");
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
    }

    private static bool IsInBrowserChrome(AutomationElement address, AutomationElement window)
    {
        for (var element = address; element is not null; element = TreeWalker.RawViewWalker.GetParent(element))
        {
            if (element.Current.ControlType == ControlType.Document)
            {
                return false;
            }

            if (element.Equals(window))
            {
                return true;
            }
        }

        return false;
    }

    private static void ConfirmExternalLink(Uri url)
    {
        var action = ExternalLinkWindow.Show(Application.Current.MainWindow, url.AbsoluteUri);
        if (action == ExternalLinkAction.OpenInBrowser)
        {
            Process.Start(new ProcessStartInfo(url.AbsoluteUri) { UseShellExecute = true })?.Dispose();
        }
        else if (action == ExternalLinkAction.Copy)
        {
            Clipboard.SetText(url.AbsoluteUri);
        }
    }

    private bool IsChromiumWindow(IntPtr window)
    {
        if (window == IntPtr.Zero || GetAncestor(window, 2) != window)
        {
            return false;
        }

        var name = new StringBuilder(32);
        if (GetClassName(window, name, name.Capacity) == 0 || name.ToString() != "Chrome_WidgetWin_1")
        {
            return false;
        }

        GetWindowThreadProcessId(window, out var pid);
        return pid != 0 && browser.OwnsBrowserProcess((int)pid);
    }

    public void Stop()
    {
        if (_showHook != IntPtr.Zero)
        {
            UnhookWinEvent(_showHook);
            _showHook = IntPtr.Zero;
        }

        if (_nameHook != IntPtr.Zero)
        {
            UnhookWinEvent(_nameHook);
            _nameHook = IntPtr.Zero;
        }

        _callback = null;
        _firstVisibleWindow?.TrySetCanceled();
        _firstVisibleWindow = null;
        _lifetime?.Cancel();
        _lifetime?.Dispose();
        _lifetime = null;
    }

    public void Dispose() => Stop();

    private delegate void WinEventProc(IntPtr hook, uint type, IntPtr window,
        int objectId, int childId, uint threadId, uint eventTime);

    [DllImport("user32.dll")]
    private static extern IntPtr SetWinEventHook(uint minEvent, uint maxEvent, IntPtr module,
        WinEventProc callback, uint processId, uint threadId, uint flags);

    [DllImport("user32.dll")]
    private static extern bool UnhookWinEvent(IntPtr hook);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr window, StringBuilder name, int capacity);

    [DllImport("user32.dll")]
    private static extern IntPtr GetAncestor(IntPtr window, uint flags);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr window);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    [DllImport("user32.dll")]
    private static extern int GetWindowLong(IntPtr window, int index);

    [DllImport("user32.dll")]
    private static extern int SetWindowLong(IntPtr window, int index, int value);

    [DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
}
