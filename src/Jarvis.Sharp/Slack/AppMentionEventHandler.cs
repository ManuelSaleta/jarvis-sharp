namespace Jarvis.Sharp.Slack;

using System.Text;
using System.Text.RegularExpressions;
using Jarvis.Sharp.Harness;
using Jarvis.Sharp.Security;
using Jarvis.Sharp.Services;
using Jarvis.Sharp.State;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Simple.Sdk.Abstractions;
using Simple.Sdk.Models;
using Simple.Sdk.Slack;
using SlackNet;
using SlackNet.Events;

[method: ActivatorUtilitiesConstructor]
public class AppMentionEventHandler(
    ILogger<AppMentionEventHandler> logger,
    AuthorizationGuard authGuard,
    RateLimiter rateLimiter,
    IAgentBridge agentBridge,
    ISlackApiClient slackClient,
    IncidentStateStore? incidentStore = null,
    IAlertTriageHarness? triageHarness = null,
    IClientProvider<SlackClient>? slackProvider = null) : IEventHandler<AppMention>
{
    private static readonly Regex MentionPrefixRegex = new(@"^<@[A-Z0-9]+>\s*", RegexOptions.Compiled);

    public AppMentionEventHandler(
        ILogger<AppMentionEventHandler> logger,
        AuthorizationGuard authGuard,
        RateLimiter rateLimiter,
        IAgentBridge agentBridge,
        ISlackApiClient slackClient)
        : this(logger, authGuard, rateLimiter, agentBridge, slackClient, null, null, null)
    {
    }

    public async Task Handle(AppMention slackEvent)
    {
        var userId = slackEvent.User;
        var threadTs = !string.IsNullOrWhiteSpace(slackEvent.ThreadTs) ? slackEvent.ThreadTs : slackEvent.Ts;

        try
        {
            var verifiedUser = authGuard.RequireAuthorized(userId);
            rateLimiter.Check(verifiedUser);

            var rawText = slackEvent.Text ?? string.Empty;
            var prompt = MentionPrefixRegex.Replace(rawText, string.Empty).Trim();

            if (string.IsNullOrWhiteSpace(prompt))
            {
                await PostReplyAsync(slackEvent.Channel, threadTs, "👋 How can I help you? Ask any question or refine an active incident proposal.");
                return;
            }

            // Check if this @jarvis mention is inside an active #homelab-alerts incident thread
            var trackedIncident = !string.IsNullOrWhiteSpace(slackEvent.ThreadTs)
                ? incidentStore?.GetBySlackThread(slackEvent.Channel, slackEvent.ThreadTs)
                : null;

            if (trackedIncident != null && triageHarness != null && incidentStore != null)
            {
                await HandleIncidentThreadRefinementAsync(trackedIncident, prompt, verifiedUser, slackEvent.Channel, threadTs);
                return;
            }

            var context = new Dictionary<string, string>
            {
                ["slack_user"] = verifiedUser,
                ["channel_id"] = slackEvent.Channel ?? "direct",
                ["thread_ts"] = threadTs
            };

            var reply = await agentBridge.AskAsync(prompt, context);
            await PostReplyAsync(slackEvent.Channel, threadTs, reply);
        }
        catch (UnauthorizedAccessException uex)
        {
            logger.LogWarning("Unauthorized app_mention attempt from '{UserId}': {Message}", userId, uex.Message);
            await PostReplyAsync(slackEvent.Channel, threadTs, $"⛔ {uex.Message}");
        }
        catch (RateLimitExceededException rex)
        {
            logger.LogWarning("Rate limit exceeded for user '{UserId}': {Message}", userId, rex.Message);
            await PostReplyAsync(slackEvent.Channel, threadTs, $"⛔ {rex.Message}");
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Failed to handle app_mention event for user '{UserId}'", userId);
            await PostReplyAsync(slackEvent.Channel, threadTs, $"⚠️ Failed to process request: {ex.Message}");
        }
    }

    private async Task HandleIncidentThreadRefinementAsync(
        IncidentRecord incident,
        string adminPrompt,
        string verifiedUser,
        string? channelId,
        string threadTs)
    {
        string? threadHistoryText = null;
        if (slackProvider != null && !string.IsNullOrWhiteSpace(channelId))
        {
            var threadRead = await slackProvider.ReadAsync(new ReadRequest
            {
                Channel = channelId,
                ThreadTs = threadTs,
                Limit = 15
            });
            if (threadRead?.Messages is { Count: > 0 })
            {
                var sb = new StringBuilder();
                foreach (var msg in threadRead.Messages)
                {
                    sb.AppendLine($"[{msg.User ?? "bot"}]: {msg.Text}");
                }
                threadHistoryText = sb.ToString().TrimEnd();
            }
        }

        var revisedProposal = await triageHarness!.RefineProposalAsync(incident, adminPrompt, threadHistoryText);
        var updatedIncident = incidentStore!.UpdateProposal(incident.IncidentId, revisedProposal);
        if (updatedIncident == null)
        {
            await PostReplyAsync(channelId, threadTs, $"⚠️ Incident `{incident.IncidentId}` is no longer available or changed state; proposal was not updated.");
            return;
        }

        var cardUpdateNote = string.Empty;
        if (slackProvider != null &&
            !string.IsNullOrWhiteSpace(updatedIncident.SlackChannelId) &&
            !string.IsNullOrWhiteSpace(updatedIncident.SlackMessageTs))
        {
            var updateResp = await slackProvider.UpdateAsync(updatedIncident.SlackMessageTs, new Message
            {
                Channel = updatedIncident.SlackChannelId,
                Text = $"🔄 Updated Proposal [{updatedIncident.IncidentId}]: {updatedIncident.AlertTitle}",
                Blocks = BlockKitBuilder.BuildIncidentProposalRawBlocks(updatedIncident)
            });

            if (updateResp is { IsSuccess: false })
            {
                logger.LogWarning("Failed to update proposal card for incident {IncidentId}: {Error}",
                    updatedIncident.IncidentId, updateResp.Error);
                cardUpdateNote = "\n\n_⚠️ Note: Failed to refresh the parent proposal card in-place._";
            }
        }

        var replyText = $"🔄 *Updated Triage Proposal for `{updatedIncident.IncidentId}`* (requested by <@{verifiedUser}>):\n" +
                        $"{revisedProposal.Summary}\n\n*Root Cause:* {revisedProposal.RootCause}{cardUpdateNote}";
        await PostReplyAsync(channelId, threadTs, replyText);
    }

    private async Task PostReplyAsync(string? channelId, string threadTs, string text)
    {
        if (!string.IsNullOrWhiteSpace(channelId) && slackProvider != null)
        {
            var sdkResp = await slackProvider.PostAsync(new Message
            {
                Channel = channelId,
                ThreadTs = threadTs,
                Text = text
            });
            if (sdkResp is { IsSuccess: true })
            {
                return;
            }
        }

        await slackClient.Chat.PostMessage(new SlackNet.WebApi.Message
        {
            Channel = channelId,
            ThreadTs = threadTs,
            Text = text
        });
    }
}
