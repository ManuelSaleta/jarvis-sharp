namespace Jarvis.Sharp.Mcp;

using Jarvis.Sharp.Security;
using Microsoft.AspNetCore.Http;

public static class McpBearerAuth
{
    public static string? ResolveExpectedToken(Func<string, string?>? envGetter = null)
    {
        var getter = envGetter ?? Environment.GetEnvironmentVariable;
        var mcpToken = getter("MCP_AUTH_TOKEN")?.Trim();
        if (!string.IsNullOrWhiteSpace(mcpToken))
        {
            return mcpToken;
        }

        var webhookToken = getter("WEBHOOK_SECRET_TOKEN")?.Trim();
        return !string.IsNullOrWhiteSpace(webhookToken) ? webhookToken : null;
    }

    public static bool IsAuthorized(HttpContext context, Func<string, string?>? envGetter = null)
    {
        var expected = ResolveExpectedToken(envGetter);
        if (string.IsNullOrWhiteSpace(expected))
        {
            return false;
        }

        var authHeader = context.Request.Headers.Authorization.ToString();
        return HmacSigner.VerifyBearerToken(expected, authHeader);
    }
}
