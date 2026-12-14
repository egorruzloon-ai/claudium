using BrowserGuard.Core.Models;

namespace BrowserGuard.App.Localization;

/// <summary>Maps the persisted <see cref="UiLanguageCode"/> to the runtime language.</summary>
public static class LocalizationService
{
    public static void Apply(UiLanguageCode code) =>
        Localization.Instance.SetLanguage(code == UiLanguageCode.English
            ? UiLanguage.English
            : UiLanguage.Russian);

    public static UiLanguageCode ToCode(UiLanguage language) =>
        language == UiLanguage.English ? UiLanguageCode.English : UiLanguageCode.Russian;
}
