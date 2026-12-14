namespace Jarvis.Sharp.Slack;

using Jarvis.Sharp.Security;
using Jarvis.Sharp.Services;
using Jarvis.Sharp.State;
using Microsoft.Extensions.Logging;
using SlackNet;
using SlackNet.Interaction;
using SlackNet.WebApi;

public class DownloadCommandHandler : ISlashCommandHandler
{
    private readonly ILogger<DownloadCommandHandler> _logger;
    private readonly AuthorizationGuard _authGuard;
    private readonly RateLimiter _rateLimiter;
    private readonly CandidateStateStore _stateStore;
    private readonly IMediaSyncDispatcher _dispatcher;
    private readonly ISlackApiClient? _slackClient;
    private readonly SlackChannelRouter _channelRouter;

    public DownloadCommandHandler(
        ILogger<DownloadCommandHandler> logger,
        AuthorizationGuard authGuard,
        RateLimiter rateLimiter,
        CandidateStateStore stateStore,
        IMediaSyncDispatcher dispatcher,
        ISlackApiClient? slackClient = null,
        SlackChannelRouter? channelRouter = null)
    {
        _logger = logger;
        _authGuard = authGuard;
        _rateLimiter = rateLimiter;
        _stateStore = stateStore;
        _dispatcher = dispatcher;
        _slackClient = slackClient;
        _channelRouter = channelRouter ?? new SlackChannelRouter();
    }

    public async Task<SlashCommandResponse> Handle(SlashCommand command)
    {
        var userId = command.UserId;
        try
        {
            var verifiedUser = _authGuard.RequireAuthorized(userId);
            _rateLimiter.Check(verifiedUser);

            var rawText = command.Text?.Trim() ?? string.Empty;
            if (string.IsNullOrWhiteSpace(rawText))
            {
                return new SlashCommandResponse
                {
                    ResponseType = ResponseType.Ephemeral,
                    Message = new Message
                    {
                        Text = "⚠️ Please specify candidate item numbers, a title, or a subcommand (e.g. `/download 1 3 6`, `/download Inception 2010`, `/download status`, or `/download organize [--apply]`)."
                    }
                };
            }

            if (string.Equals(rawText, "status", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(rawText, "progress", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(rawText, "queue", StringComparison.OrdinalIgnoreCase))
            {
                var statusText = await _dispatcher.GetSyncStatusAsync();
                return new SlashCommandResponse
                {
                    ResponseType = ResponseType.InChannel,
                    Message = new Message { Text = statusText }
                };
            }

            if (rawText.StartsWith("organize", StringComparison.OrdinalIgnoreCase))
            {
                var apply = rawText.Contains("--apply", StringComparison.OrdinalIgnoreCase) ||
                            rawText.Contains("apply", StringComparison.OrdinalIgnoreCase);
                var organizeSummary = await _dispatcher.TriggerLibraryOrganizeAsync(dryRun: !apply);
                return new SlashCommandResponse
                {
                    ResponseType = ResponseType.InChannel,
                    Message = new Message { Text = organizeSummary }
                };
            }

            var isIndexSelection = IsPureIndexSelection(rawText);
            var indices = isIndexSelection ? CommandParser.ParseDownloadCommand(rawText) : Array.Empty<int>();
            if (indices.Count == 0)
            {
                var directResult = await _dispatcher.DispatchDirectQueryAsync(
                    rawText,
                    requestedBy: $"slack:{verifiedUser}");

                await MirrorActivityToDedicatedChannelAsync(command.ChannelId, directResult.SummaryText);

                return new SlashCommandResponse
                {
                    ResponseType = ResponseType.InChannel,
                    Message = new Message { Text = directResult.SummaryText }
                };
            }

            var latestBatch = _stateStore.GetLatestBatch();
            if (latestBatch == null)
            {
                return new SlashCommandResponse
                {
                    ResponseType = ResponseType.Ephemeral,
                    Message = new Message { Text = "⚠️ No active candidate batch found or candidate window has expired (24h TTL)." }
                };
            }

            var result = await _dispatcher.DispatchApprovedCandidatesAsync(
                latestBatch?.BatchId,
                indices,
                requestedBy: $"slack:{verifiedUser}");

            await MirrorActivityToDedicatedChannelAsync(command.ChannelId, result.SummaryText);

            return new SlashCommandResponse
            {
                ResponseType = ResponseType.InChannel,
                Message = new Message { Text = result.SummaryText }
            };
        }
        catch (UnauthorizedAccessException uex)
        {
            _logger.LogWarning("Unauthorized /download command attempt from user '{UserId}': {Message}", userId, uex.Message);
            return new SlashCommandResponse
            {
                ResponseType = ResponseType.Ephemeral,
                Message = new Message { Text = $"⛔ {uex.Message}" }
            };
        }
        catch (RateLimitExceededException rex)
        {
            _logger.LogWarning("Rate limit exceeded for user '{UserId}': {Message}", userId, rex.Message);
            return new SlashCommandResponse
            {
                ResponseType = ResponseType.Ephemeral,
                Message = new Message { Text = $"⛔ {rex.Message}" }
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error processing /download command from user '{UserId}'", userId);
            return new SlashCommandResponse
            {
                ResponseType = ResponseType.Ephemeral,
                Message = new Message { Text = $"⚠️ Failed to process /download command: {ex.Message}" }
            };
        }
    }

    private async Task MirrorActivityToDedicatedChannelAsync(string? sourceChannelId, string summaryText)
    {
        var activityChannel = _channelRouter.ActivityChannelId;
        if (_slackClient == null ||
            string.IsNullOrWhiteSpace(activityChannel) ||
            string.Equals(sourceChannelId, activityChannel, StringComparison.Ordinal))
        {
            return;
        }

        try
        {
            await _slackClient.Chat.PostMessage(new Message
            {
                Channel = activityChannel,
                Text = $"🎬 {summaryText}"
            });
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to mirror media activity summary to SLACK_ACTIVITY_CHANNEL '{Channel}'.", activityChannel);
        }
    }

    private static bool IsPureIndexSelection(string text)
    {
        var trimmed = text.Trim();
        if (trimmed.StartsWith("/download", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[9..].Trim();
        }

        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return false;
        }

        foreach (var ch in trimmed)
        {
            if (!char.IsAsciiDigit(ch) && ch != ',' && !char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        return true;
    }
}
