namespace Jarvis.Sharp.Slack;

using Jarvis.Sharp.Security;
using Jarvis.Sharp.Services;
using Microsoft.Extensions.Logging;
using SlackNet.Interaction;
using SlackNet.WebApi;

public class ProgressCommandHandler : ISlashCommandHandler
{
    private readonly ILogger<ProgressCommandHandler> _logger;
    private readonly AuthorizationGuard _authGuard;
    private readonly RateLimiter _rateLimiter;
    private readonly IMediaSyncDispatcher _dispatcher;

    public ProgressCommandHandler(
        ILogger<ProgressCommandHandler> logger,
        AuthorizationGuard authGuard,
        RateLimiter rateLimiter,
        IMediaSyncDispatcher dispatcher)
    {
        _logger = logger;
        _authGuard = authGuard;
        _rateLimiter = rateLimiter;
        _dispatcher = dispatcher;
    }

    public async Task<SlashCommandResponse> Handle(SlashCommand command)
    {
        var userId = command.UserId;
        try
        {
            var verifiedUser = _authGuard.RequireAuthorized(userId);
            _rateLimiter.Check(verifiedUser);

            var statusSummary = await _dispatcher.GetSyncStatusAsync();
            return new SlashCommandResponse
            {
                ResponseType = ResponseType.InChannel,
                Message = new Message { Text = statusSummary }
            };
        }
        catch (UnauthorizedAccessException uex)
        {
            _logger.LogWarning("Unauthorized /progress command attempt from user '{UserId}': {Message}", userId, uex.Message);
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
            _logger.LogError(ex, "Unexpected error processing /progress command from user '{UserId}'", userId);
            return new SlashCommandResponse
            {
                ResponseType = ResponseType.Ephemeral,
                Message = new Message { Text = $"⚠️ Failed to query media-sync progress: {ex.Message}" }
            };
        }
    }
}
