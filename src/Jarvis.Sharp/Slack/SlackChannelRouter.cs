namespace Jarvis.Sharp.Slack;

public sealed class SlackChannelRouter
{
    private static readonly string[] RoutineActivityPrefixes =
    [
        ":arrow_down:",
        ":sparkles:",
        ":outbox_tray:",
        ":white_check_mark:",
        ":tada:",
        ":package:",
        "🎬",
        "Dispatched "
    ];

    public SlackChannelRouter(Func<string, string?>? getEnvironmentVariable = null)
    {
        var getter = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        AlertsChannelId = (getter("SLACK_ALERTS_CHANNEL") ?? string.Empty).Trim();
        var activity = (getter("SLACK_ACTIVITY_CHANNEL") ?? string.Empty).Trim();
        ActivityChannelId = !string.IsNullOrWhiteSpace(activity) ? activity : AlertsChannelId;
        HasDedicatedActivityChannel = !string.IsNullOrWhiteSpace(activity) &&
                                      !string.Equals(activity, AlertsChannelId, StringComparison.Ordinal);
    }

    public string AlertsChannelId { get; }

    public string ActivityChannelId { get; }

    public bool HasDedicatedActivityChannel { get; }

    public static bool IsRoutineActivityMessage(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var trimmed = text.TrimStart();
        foreach (var prefix in RoutineActivityPrefixes)
        {
            if (trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
