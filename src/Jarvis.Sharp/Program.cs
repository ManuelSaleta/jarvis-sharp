namespace Jarvis.Sharp;

public static class Program
{
    public static readonly string[] RequiredEnvironmentVariables =
    {
        "SLACK_APP_TOKEN",
        "SLACK_BOT_TOKEN",
        "USER_WHITELIST",
        "WEBHOOK_SECRET_TOKEN",
        "MEDIA_SYNC_WEBHOOK_URL"
    };

    public static IReadOnlyList<string> ValidateRequiredEnvironment(Func<string, string?>? getEnvironmentVariable = null)
    {
        var getter = getEnvironmentVariable ?? Environment.GetEnvironmentVariable;
        var missing = new List<string>();
        foreach (var name in RequiredEnvironmentVariables)
        {
            if (string.IsNullOrWhiteSpace(getter(name)))
            {
                missing.Add(name);
            }
        }
        return missing.AsReadOnly();
    }

    public static Task<int> Main(string[] args) => JarvisSharpHost.RunAsync(args);
}
