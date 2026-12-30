namespace Jarvis.Sharp.Slack;

using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Jarvis.Sharp.Harness;
using Jarvis.Sharp.Mcp;
using Jarvis.Sharp.Security;
using Jarvis.Sharp.Services;
using Jarvis.Sharp.State;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Simple.Sdk.Abstractions;
using Simple.Sdk.Slack;
using SlackNet;
using SlackNet.Blocks;
using SlackNet.Interaction;

public class RemediationActionPayload
{
    public string Namespace { get; set; } = "media";
    public string Deployment { get; set; } = string.Empty;
    public string Pod { get; set; } = string.Empty;
}

public sealed class HitlActionPayload
{
    public string IncidentId { get; set; } = string.Empty;
    public int ActionIndex { get; set; }
}

[method: ActivatorUtilitiesConstructor]
public class RemediationActionHandler(
    ILogger<RemediationActionHandler> logger,
    AuthorizationGuard authGuard,
    RateLimiter rateLimiter,
    IKubernetesDiagnostics k8sDiagnostics,
    HttpClient httpClient,
    ISlackApiClient slackClient,
    IncidentStateStore? incidentStore = null,
    IMcpClientFactory? mcpClientFactory = null,
    IClientProvider<SlackClient>? slackProvider = null) : IBlockActionHandler<ButtonAction>
{
    private static readonly JsonSerializerOptions PayloadJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public RemediationActionHandler(
        ILogger<RemediationActionHandler> logger,
        AuthorizationGuard authGuard,
        RateLimiter rateLimiter,
        IKubernetesDiagnostics k8sDiagnostics,
        HttpClient httpClient,
        ISlackApiClient slackClient)
        : this(logger, authGuard, rateLimiter, k8sDiagnostics, httpClient, slackClient, null, null, null)
    {
    }

    public static bool HandlesActionId(string? actionId)
    {
        if (string.IsNullOrWhiteSpace(actionId))
        {
            return false;
        }

        return actionId.StartsWith("hitl_", StringComparison.OrdinalIgnoreCase) ||
               actionId.StartsWith("remediate_", StringComparison.OrdinalIgnoreCase);
    }

    public async Task Handle(ButtonAction action, BlockActionRequest request)
    {
        var actionId = action.ActionId ?? string.Empty;
        if (!HandlesActionId(actionId))
        {
            return;
        }

        var userId = request.User?.Id;

        try
        {
            var verifiedUser = authGuard.RequireAuthorized(userId);
            rateLimiter.Check(verifiedUser);

            if (actionId.StartsWith("hitl_", StringComparison.OrdinalIgnoreCase))
            {
                await HandleHitlActionAsync(actionId, action.Value, verifiedUser, request);
                return;
            }

            await HandleLegacyActionAsync(actionId, action.Value, verifiedUser, request);
        }
        catch (UnauthorizedAccessException uex)
        {
            logger.LogWarning("Unauthorized remediation attempt from '{UserId}': {Message}", userId, uex.Message);
            await SendResponseAsync(request, $"⛔ {uex.Message}", isEphemeral: true);
        }
        catch (RateLimitExceededException rex)
        {
            logger.LogWarning("Rate limit exceeded for user '{UserId}': {Message}", userId, rex.Message);
            await SendResponseAsync(request, $"⛔ {rex.Message}", isEphemeral: true);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Error executing remediation action '{ActionId}'", actionId);
            await SendResponseAsync(request, $"⚠️ Remediation failed: {ex.Message}", isEphemeral: true);
        }
    }

    private async Task HandleHitlActionAsync(
        string actionId,
        string? rawValue,
        string verifiedUser,
        BlockActionRequest request)
    {
        if (incidentStore == null)
        {
            await SendResponseAsync(request, "⚠️ Incident state store is not configured.", isEphemeral: true);
            return;
        }

        HitlActionPayload? payload = null;
        if (!string.IsNullOrWhiteSpace(rawValue))
        {
            payload = JsonSerializer.Deserialize<HitlActionPayload>(rawValue, PayloadJsonOptions);
        }

        if (payload == null || string.IsNullOrWhiteSpace(payload.IncidentId))
        {
            await SendResponseAsync(request, "⚠️ Missing incident reference on HITL action payload.", isEphemeral: true);
            return;
        }

        var channelId = request.Channel?.Id;
        var messageTs = request.Message?.Ts;

        if (actionId.Equals("hitl_view_trace", StringComparison.OrdinalIgnoreCase))
        {
            var incident = incidentStore.GetById(payload.IncidentId);
            if (incident == null)
            {
                await SendResponseAsync(request, $"⚠️ Incident `{payload.IncidentId}` expired or was not found.", isEphemeral: true);
                return;
            }

            var traceSb = new StringBuilder($"📜 *MCP Read-Only Diagnostic Trace for `{incident.IncidentId}`* (requested by <@{verifiedUser}>):\n");
            if (incident.DiagnosticTrace.Count == 0)
            {
                traceSb.AppendLine("_No MCP tool calls recorded._");
            }
            else
            {
                for (var i = 0; i < incident.DiagnosticTrace.Count; i++)
                {
                    traceSb.AppendLine($"{i + 1}. `{incident.DiagnosticTrace[i]}`");
                }
            }

            await PostToThreadOrResponseAsync(
                incident.SlackChannelId ?? channelId,
                incident.SlackMessageTs ?? messageTs,
                request,
                traceSb.ToString().TrimEnd());
            return;
        }

        if (actionId.Equals("hitl_reject_proposal", StringComparison.OrdinalIgnoreCase))
        {
            if (!incidentStore.TryReject(payload.IncidentId, verifiedUser, out var rejectedRecord))
            {
                var statusMsg = rejectedRecord != null
                    ? $"⚠️ Incident `{payload.IncidentId}` is already `{rejectedRecord.Status}`."
                    : $"⚠️ Incident `{payload.IncidentId}` expired or was not found.";
                await SendResponseAsync(request, statusMsg, isEphemeral: true);
                return;
            }

            await UpdateProposalCardInPlaceAsync(rejectedRecord!, channelId, messageTs);
            await PostToThreadOrResponseAsync(
                rejectedRecord!.SlackChannelId ?? channelId,
                rejectedRecord.SlackMessageTs ?? messageTs,
                request,
                $"🔕 Proposal for `{rejectedRecord.IncidentId}` rejected/dismissed by <@{verifiedUser}>.");
            return;
        }

        if (actionId.StartsWith("hitl_approve_action", StringComparison.OrdinalIgnoreCase))
        {
            if (!incidentStore.TryClaimForExecution(
                    payload.IncidentId,
                    payload.ActionIndex,
                    verifiedUser,
                    out var claimedRecord,
                    out var approvedAction))
            {
                var statusMsg = claimedRecord != null
                    ? $"⚠️ Incident `{payload.IncidentId}` cannot be executed (current state: `{claimedRecord.Status}`)."
                    : $"⚠️ Incident `{payload.IncidentId}` expired or was not found.";
                await SendResponseAsync(request, statusMsg, isEphemeral: true);
                return;
            }

            await UpdateProposalCardInPlaceAsync(claimedRecord!, channelId, messageTs);

            var (succeeded, executionSummary) = await ExecuteApprovedMcpActionAsync(approvedAction!, verifiedUser);
            var finalized = incidentStore.MarkExecutionOutcome(claimedRecord!.IncidentId, succeeded, executionSummary)
                            ?? claimedRecord;

            await UpdateProposalCardInPlaceAsync(finalized, channelId, messageTs);

            var emoji = succeeded ? "✅" : "❌";
            var threadReport = $"{emoji} *HITL Action {(succeeded ? "Executed" : "Failed")}* (approved by <@{verifiedUser}>)\n" +
                               $"• *Tool:* `{approvedAction!.ToolName}`\n" +
                               $"• *Outcome:* {executionSummary}";

            await PostToThreadOrResponseAsync(
                finalized.SlackChannelId ?? channelId,
                finalized.SlackMessageTs ?? messageTs,
                request,
                threadReport);
        }
    }

    private async Task<(bool Succeeded, string Summary)> ExecuteApprovedMcpActionAsync(
        ProposedRemediationAction approvedAction,
        string verifiedUser)
    {
        if (mcpClientFactory != null)
        {
            try
            {
                await using var session = await mcpClientFactory.CreateSessionAsync();
                var mcpArgs = new Dictionary<string, object?>(StringComparer.Ordinal);
                foreach (var kvp in approvedAction.Arguments)
                {
                    mcpArgs[kvp.Key] = kvp.Value;
                }
                if (approvedAction.ToolName == "trigger_media_sync")
                {
                    mcpArgs["requestedBy"] = $"slack:{verifiedUser}";
                }

                var callResult = await session.Client.CallToolAsync(approvedAction.ToolName, mcpArgs);
                var rawOutput = AlertTriageHarness.ExtractCallToolText(callResult);
                var isSuccess = callResult.IsError != true && EvaluateToolJsonSuccess(rawOutput);
                return (isSuccess, FormatToolOutputSummary(rawOutput));
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "MCP invocation failed for approved tool '{ToolName}'.", approvedAction.ToolName);
                return (false, $"MCP execution error: {ex.Message}");
            }
        }

        // Direct service fallback if IMcpClientFactory was not injected
        if (approvedAction.ToolName == "restart_deployment")
        {
            var ns = approvedAction.Arguments.GetValueOrDefault("namespace") ?? "monitoring";
            var deploy = approvedAction.Arguments.GetValueOrDefault("deployment") ?? string.Empty;
            var res = await k8sDiagnostics.RestartDeploymentAsync(ns, deploy);
            return (res.Restarted, res.Message);
        }

        return (false, $"No executor available for MCP tool '{approvedAction.ToolName}'.");
    }

    private static bool EvaluateToolJsonSuccess(string rawJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return true;
            }
            if (root.TryGetProperty("restarted", out var restarted) && restarted.ValueKind == JsonValueKind.False)
            {
                return false;
            }
            if (root.TryGetProperty("dispatched", out var dispatched) && dispatched.ValueKind == JsonValueKind.False)
            {
                return false;
            }
            if (root.TryGetProperty("error", out var err) && err.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(err.GetString()))
            {
                return false;
            }
            return true;
        }
        catch
        {
            return true;
        }
    }

    private static string FormatToolOutputSummary(string rawJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object)
            {
                if (root.TryGetProperty("message", out var msg) && msg.ValueKind == JsonValueKind.String)
                {
                    return msg.GetString()!;
                }
                if (root.TryGetProperty("summary_text", out var sum) && sum.ValueKind == JsonValueKind.String)
                {
                    return sum.GetString()!;
                }
                if (root.TryGetProperty("error", out var err) && err.ValueKind == JsonValueKind.String)
                {
                    return err.GetString()!;
                }
            }
        }
        catch
        {
            // Return raw text below
        }

        return rawJson;
    }

    private async Task UpdateProposalCardInPlaceAsync(
        IncidentRecord record,
        string? fallbackChannelId,
        string? fallbackMessageTs)
    {
        if (slackProvider == null)
        {
            return;
        }

        var targetChannel = record.SlackChannelId ?? fallbackChannelId;
        var targetTs = record.SlackMessageTs ?? fallbackMessageTs;
        if (string.IsNullOrWhiteSpace(targetChannel) || string.IsNullOrWhiteSpace(targetTs))
        {
            return;
        }

        var blocks = BlockKitBuilder.BuildIncidentProposalRawBlocks(record);
        await slackProvider.UpdateAsync(targetTs, new Simple.Sdk.Models.Message
        {
            Channel = targetChannel,
            Text = $"[{record.Status}] {record.AlertTitle}",
            Blocks = blocks
        });
    }

    private async Task PostToThreadOrResponseAsync(
        string? channelId,
        string? threadTs,
        BlockActionRequest request,
        string text)
    {
        if (slackProvider != null && !string.IsNullOrWhiteSpace(channelId))
        {
            var postResp = await slackProvider.PostAsync(new Simple.Sdk.Models.Message
            {
                Channel = channelId,
                ThreadTs = threadTs,
                Text = text
            });

            if (postResp is { IsSuccess: true })
            {
                return;
            }
        }

        await SendResponseAsync(request, text, isEphemeral: false);
    }

    private async Task HandleLegacyActionAsync(
        string actionId,
        string? actionValue,
        string verifiedUser,
        BlockActionRequest request)
    {
        RemediationActionPayload? payload = null;
        if (!string.IsNullOrWhiteSpace(actionValue))
        {
            try
            {
                payload = JsonSerializer.Deserialize<RemediationActionPayload>(actionValue, PayloadJsonOptions);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to deserialize action value payload: '{Value}'", actionValue);
            }
        }

        var ns = payload?.Namespace ?? "media";
        var deployment = payload?.Deployment ?? string.Empty;
        var pod = payload?.Pod ?? string.Empty;

        string replyText = actionId switch
        {
            "remediate_restart_deployment" => await ExecuteLegacyRestartAsync(ns, deployment, verifiedUser),
            "remediate_view_logs" => await ExecuteLegacyLogsAsync(ns, pod, verifiedUser),
            "remediate_dismiss" => $"🔕 Alert triage dismissed by <@{verifiedUser}>.",
            _ => $"⚠️ Unknown remediation action '{actionId}'."
        };

        await SendResponseAsync(request, replyText, isEphemeral: false);
    }

    private async Task<string> ExecuteLegacyRestartAsync(string ns, string deployment, string verifiedUser)
    {
        var result = await k8sDiagnostics.RestartDeploymentAsync(ns, deployment);
        var statusEmoji = result.Restarted ? "✅" : "❌";
        return $"{statusEmoji} *Deployment Restart* triggered by <@{verifiedUser}> for `{ns}/{deployment}`:\n```{result.Message}```";
    }

    private async Task<string> ExecuteLegacyLogsAsync(string ns, string pod, string verifiedUser)
    {
        var diag = await k8sDiagnostics.GetPodDiagnosticsAsync(ns, pod, 100);
        var logsExcerpt = diag.Logs.Length > 2500
            ? diag.Logs[^2500..]
            : (string.IsNullOrWhiteSpace(diag.Logs) ? "No logs returned." : diag.Logs);
        return $"📜 *Logs for `{ns}/{pod}`* (requested by <@{verifiedUser}>):\n```{logsExcerpt}```";
    }

    private async Task SendResponseAsync(BlockActionRequest request, string text, bool isEphemeral)
    {
        if (!string.IsNullOrWhiteSpace(request.ResponseUrl))
        {
            try
            {
                var payload = new
                {
                    text,
                    response_type = isEphemeral ? "ephemeral" : "in_channel",
                    replace_original = false
                };
                using var response = await httpClient.PostAsJsonAsync(request.ResponseUrl, payload);
                if (response.IsSuccessStatusCode)
                {
                    return;
                }
                logger.LogWarning("ResponseUrl '{Url}' returned HTTP {StatusCode}; falling back to Slack Web API.",
                    request.ResponseUrl, (int)response.StatusCode);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to respond via ResponseUrl '{Url}'", request.ResponseUrl);
            }
        }

        if (request.Channel?.Id != null)
        {
            if (!isEphemeral && slackProvider != null)
            {
                var sdkResp = await slackProvider.PostAsync(new Simple.Sdk.Models.Message
                {
                    Channel = request.Channel.Id,
                    ThreadTs = request.Message?.Ts,
                    Text = text
                });
                if (sdkResp is { IsSuccess: true })
                {
                    return;
                }
            }

            try
            {
                if (isEphemeral && request.User?.Id != null)
                {
                    await slackClient.Chat.PostEphemeral(request.User.Id, new SlackNet.WebApi.Message { Text = text, Channel = request.Channel.Id });
                }
                else
                {
                    await slackClient.Chat.PostMessage(new SlackNet.WebApi.Message { Text = text, Channel = request.Channel.Id });
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Failed to post Slack message to channel '{Channel}'", request.Channel.Id);
            }
        }
    }
}
