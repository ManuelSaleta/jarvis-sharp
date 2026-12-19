namespace Jarvis.Sharp.Slack;

/// <summary>
/// Configurable context dictionary keys attached to Slack agent prompts.
/// Bound from the <c>SlackContext</c> section in <c>appsettings.json</c>.
/// </summary>
public sealed class SlackContextOptions
{
    public const string SectionName = "SlackContext";

    public string SlackUserKey { get; set; } = "slack_user";
    public string ChannelIdKey { get; set; } = "channel_id";
    public string CommandKey { get; set; } = "command";
    public string DefaultChannelValue { get; set; } = "direct";
}
