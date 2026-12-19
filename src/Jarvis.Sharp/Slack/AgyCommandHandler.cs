namespace Jarvis.Sharp.Slack;

using System.Net.Http.Json;
using Jarvis.Sharp.Security;
using Jarvis.Sharp.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SlackNet.Interaction;
using SlackNet.WebApi;

public class AgyCommandHandler(
    ILogger<AgyCommandHandler> logger,
    AuthorizationGuard authGuard,
    RateLimiter rateLimiter,
    IAgentBridge agentBridge,
    string agyCommandName = "/agy",
    IHttpClientFactory? httpClientFactory = null,
    HttpClient? httpClient = null,
    IOptions<SlackContextOptions>? contextOptions = null) : ISlashCommandHandler
{
    private readonly SlackContextOptions _contextOptions = contextOptions?.Value ?? new SlackContextOptions();
    public async Task<SlashCommandResponse> Handle(SlashCommand command)
    {
        var userId = command.UserId;
        try
        {
            var verifiedUser = authGuard.RequireAuthorized(userId);
            rateLimiter.Check(verifiedUser);

            var prompt = command.Text?.Trim() ?? string.Empty;
            if (string.IsNullOrWhiteSpace(prompt))
            {
                return new SlashCommandResponse
                {
                    ResponseType = ResponseType.Ephemeral,
                    Message = new Message { Text = $"⚠️ Please provide a prompt for Antigravity (e.g. `{agyCommandName} check cluster status`)." }
                };
            }

            var context = new Dictionary<string, string>
            {
                [_contextOptions.SlackUserKey] = verifiedUser,
                [_contextOptions.ChannelIdKey] = command.ChannelId ?? _contextOptions.DefaultChannelValue,
                [_contextOptions.CommandKey] = agyCommandName
            };

            if (!string.IsNullOrWhiteSpace(command.ResponseUrl))
            {
                logger.LogInformation("🤖 Received {Command} command from '{UserId}'; dispatching async reply.", agyCommandName, verifiedUser);
                var responseUrl = command.ResponseUrl;
                _ = Task.Run(async () => await DispatchAsyncReply(responseUrl, prompt, context));

                return new SlashCommandResponse
                {
                    ResponseType = ResponseType.Ephemeral,
                    Message = new Message { Text = "⏳ Asking Antigravity..." }
                };
            }

            var reply = await agentBridge.AskAsync(prompt, context);

            return new SlashCommandResponse
            {
                ResponseType = ResponseType.InChannel,
                Message = new Message { Text = reply }
            };
        }
        catch (UnauthorizedAccessException uex)
        {
            logger.LogWarning("Unauthorized agyCommandName command attempt from user '{UserId}': {Message}", userId, uex.Message);
            return new SlashCommandResponse
            {
                ResponseType = ResponseType.Ephemeral,
                Message = new Message { Text = $"⛔ {uex.Message}" }
            };
        }
        catch (RateLimitExceededException rex)
        {
            logger.LogWarning("Rate limit exceeded for user '{UserId}': {Message}", userId, rex.Message);
            return new SlashCommandResponse
            {
                ResponseType = ResponseType.Ephemeral,
                Message = new Message { Text = $"⛔ {rex.Message}" }
            };
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Unexpected error processing agyCommandName command from user '{UserId}'", userId);
            return new SlashCommandResponse
            {
                ResponseType = ResponseType.Ephemeral,
                Message = new Message { Text = $"⚠️ Error communicating with Antigravity: {ex.Message}" }
            };
        }
    }

    private async Task DispatchAsyncReply(string responseUrl, string prompt, Dictionary<string, string> context)
    {
        var client = httpClientFactory?.CreateClient() ?? httpClient ?? new HttpClient();
        try
        {
            var reply = await agentBridge.AskAsync(prompt, context);
            var payload = new
            {
                text = reply,
                response_type = "in_channel"
            };
            using var response = await client.PostAsJsonAsync(responseUrl, payload);
            if (!response.IsSuccessStatusCode)
            {
                logger.LogWarning("Slack ResponseUrl returned HTTP {StatusCode} for agyCommandName reply.", (int)response.StatusCode);
            }
            else
            {
                logger.LogInformation("✅ Posted agyCommandName reply to Slack ResponseUrl.");
            }
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to dispatch async agyCommandName reply to ResponseUrl");
            try
            {
                await client.PostAsJsonAsync(responseUrl, new
                {
                    text = $"⚠️ Error communicating with Antigravity: {ex.Message}",
                    response_type = "ephemeral"
                });
            }
            catch
            {
                // Best effort error notification
            }
        }
    }
}
