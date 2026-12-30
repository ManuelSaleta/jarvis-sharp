namespace Jarvis.Sharp.Alerts;

using System.Collections.Concurrent;
using System.Threading.Channels;
using Jarvis.Sharp.Harness;
using Jarvis.Sharp.Slack;
using Jarvis.Sharp.State;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Simple.Sdk.Abstractions;
using Simple.Sdk.Models;
using Simple.Sdk.Slack;

public sealed class GrafanaAlertIngestionQueue
{
    private readonly Channel<GrafanaWebhookPayload> _channel;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentFingerprints = new(StringComparer.Ordinal);
    private readonly object _dedupLock = new();
    private readonly TimeSpan _cooldownWindow;

    public GrafanaAlertIngestionQueue(int capacity = 64, TimeSpan? cooldownWindow = null)
    {
        _channel = Channel.CreateBounded<GrafanaWebhookPayload>(new BoundedChannelOptions(capacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false
        });
        _cooldownWindow = cooldownWindow ?? ResolveDefaultCooldown();
    }

    public ChannelReader<GrafanaWebhookPayload> Reader => _channel.Reader;

    public ValueTask EnqueueAsync(GrafanaWebhookPayload payload, CancellationToken cancellationToken = default) =>
        _channel.Writer.WriteAsync(payload, cancellationToken);

    public bool ShouldProcessFiringFingerprint(string fingerprint, DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(fingerprint))
        {
            return true;
        }

        var current = now ?? DateTimeOffset.UtcNow;
        var clean = fingerprint.Trim();

        lock (_dedupLock)
        {
            // Evict stale cooldown entries
            foreach (var kvp in _recentFingerprints)
            {
                if (current - kvp.Value > _cooldownWindow)
                {
                    _recentFingerprints.TryRemove(kvp.Key, out _);
                }
            }

            if (_recentFingerprints.TryGetValue(clean, out var lastSeen) &&
                current - lastSeen < _cooldownWindow)
            {
                return false;
            }

            _recentFingerprints[clean] = current;
            return true;
        }
    }

    public void ClearFingerprintCooldown(string fingerprint)
    {
        if (!string.IsNullOrWhiteSpace(fingerprint))
        {
            _recentFingerprints.TryRemove(fingerprint.Trim(), out _);
        }
    }

    private static TimeSpan ResolveDefaultCooldown()
    {
        var raw = Environment.GetEnvironmentVariable("ALERT_DEDUP_COOLDOWN_SECONDS");
        if (int.TryParse(raw, out var seconds) && seconds >= 0)
        {
            return TimeSpan.FromSeconds(seconds);
        }
        return TimeSpan.FromMinutes(5);
    }
}

public sealed class GrafanaAlertCoordinator(
    GrafanaAlertIngestionQueue queue,
    IAlertTriageHarness triageHarness,
    IncidentStateStore incidentStore,
    IClientProvider<SlackClient> slackProvider,
    SlackChannelRouter channelRouter,
    ILogger<GrafanaAlertCoordinator> logger)
{
    public async Task ProcessPayloadAsync(GrafanaWebhookPayload payload, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(payload);

        var alerts = payload.Alerts is { Count: > 0 }
            ? payload.Alerts
            :
            [
                new()
                {
                    Status = payload.Status,
                    Labels = payload.CommonLabels ?? [],
                    Annotations = payload.CommonAnnotations ?? []
                }
            ];

        foreach (var alert in alerts)
        {
            var effectiveStatus = !string.IsNullOrWhiteSpace(alert.Status) ? alert.Status : payload.Status;
            var ctx = GrafanaAlertContextExtractor.Extract(alert, payload);

            try
            {
                if (string.Equals(effectiveStatus, "resolved", StringComparison.OrdinalIgnoreCase))
                {
                    await HandleResolvedAlertAsync(ctx, cancellationToken);
                }
                else
                {
                    await HandleFiringAlertAsync(ctx, alert, cancellationToken);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Failed to process Grafana alert '{Title}' (fingerprint={Fingerprint}).", ctx.AlertTitle, ctx.Fingerprint);
            }
        }
    }

    private async Task HandleResolvedAlertAsync(ExtractedAlertContext ctx, CancellationToken cancellationToken)
    {
        queue.ClearFingerprintCooldown(ctx.Fingerprint);
        var resolvedRecords = incidentStore.ResolveByFingerprint(ctx.Fingerprint);

        foreach (var record in resolvedRecords)
        {
            logger.LogInformation("🟢 Grafana alert '{Title}' ({Fingerprint}) resolved; closing incident {IncidentId}.",
                record.AlertTitle, record.Fingerprint, record.IncidentId);

            if (!string.IsNullOrWhiteSpace(record.SlackChannelId) && !string.IsNullOrWhiteSpace(record.SlackMessageTs))
            {
                var updatedBlocks = BlockKitBuilder.BuildIncidentProposalRawBlocks(record);
                var updateResp = await slackProvider.UpdateAsync(record.SlackMessageTs, new Message
                {
                    Channel = record.SlackChannelId,
                    Text = $"🟢 Resolved: {record.AlertTitle}",
                    Blocks = updatedBlocks
                }, cancellationToken);

                if (updateResp is { IsSuccess: false })
                {
                    logger.LogWarning("Failed to update resolved proposal card for incident {IncidentId}: {Error}",
                        record.IncidentId, updateResp.Error);
                }

                var postResp = await slackProvider.PostAsync(new Message
                {
                    Channel = record.SlackChannelId,
                    ThreadTs = record.SlackMessageTs,
                    Text = $"🟢 *Alert Resolved in Grafana* for `{record.Namespace}/{(string.IsNullOrWhiteSpace(record.Pod) ? record.Deployment : record.Pod)}`. Pending manual remediation actions closed."
                }, cancellationToken);

                if (postResp is { IsSuccess: false })
                {
                    logger.LogWarning("Failed to post resolution thread reply for incident {IncidentId}: {Error}",
                        record.IncidentId, postResp.Error);
                }
            }
        }
    }

    private async Task HandleFiringAlertAsync(
        ExtractedAlertContext ctx,
        GrafanaAlertItem rawAlert,
        CancellationToken cancellationToken)
    {
        var existingActive = incidentStore.GetActiveByFingerprint(ctx.Fingerprint);
        if (existingActive != null || !queue.ShouldProcessFiringFingerprint(ctx.Fingerprint))
        {
            logger.LogInformation("⏭️ Skipping duplicate firing alert '{Title}' (fingerprint={Fingerprint}).",
                ctx.AlertTitle, ctx.Fingerprint);
            return;
        }

        logger.LogInformation("🚨 Triaging Grafana alert '{Title}' (fingerprint={Fingerprint}, ns={Namespace}, deploy={Deployment}, pod={Pod})...",
            ctx.AlertTitle, ctx.Fingerprint, ctx.Namespace, ctx.Deployment, ctx.Pod);

        TriageProposal proposal;
        try
        {
            proposal = await triageHarness.AnalyzeAlertAsync(ctx, rawAlert, cancellationToken);
        }
        catch
        {
            queue.ClearFingerprintCooldown(ctx.Fingerprint);
            throw;
        }
        var record = incidentStore.SaveProposal(
            fingerprint: ctx.Fingerprint,
            alertTitle: ctx.AlertTitle,
            severity: ctx.Severity,
            ns: ctx.Namespace,
            deployment: ctx.Deployment,
            pod: ctx.Pod,
            container: ctx.Container,
            dashboardUrl: ctx.DashboardUrl,
            panelUrl: ctx.PanelUrl,
            alertSummary: ctx.Summary,
            alertDescription: ctx.Description,
            proposal: proposal);

        var targetChannel = channelRouter.AlertsChannelId;
        if (string.IsNullOrWhiteSpace(targetChannel))
        {
            logger.LogWarning("SLACK_ALERTS_CHANNEL is not configured; saved incident {IncidentId} without Slack notification.", record.IncidentId);
            return;
        }

        var blocks = BlockKitBuilder.BuildIncidentProposalRawBlocks(record);
        var postResp = await slackProvider.PostAsync(new Message
        {
            Channel = targetChannel,
            Text = $"🚨 [{record.Severity.ToUpperInvariant()}] {record.AlertTitle} — {proposal.Summary}",
            Blocks = blocks
        }, cancellationToken);

        if (postResp is { IsSuccess: true } && !string.IsNullOrWhiteSpace(postResp.MessageId))
        {
            incidentStore.AttachSlackMessage(record.IncidentId, postResp.Channel ?? targetChannel, postResp.MessageId);
            logger.LogInformation("✅ Posted HITL proposal card for incident {IncidentId} to #homelab-alerts ({Channel}/{Ts}). Waiting for admin input.",
                record.IncidentId, targetChannel, postResp.MessageId);
        }
        else
        {
            queue.ClearFingerprintCooldown(ctx.Fingerprint);
            logger.LogWarning("⚠️ Posted or attempted Slack proposal for incident {IncidentId}, response ok={Ok}, err={Error}.",
                record.IncidentId, postResp?.IsSuccess, postResp?.Error);
        }
    }
}

public sealed class GrafanaAlertBackgroundWorker(
    GrafanaAlertIngestionQueue queue,
    GrafanaAlertCoordinator coordinator,
    ILogger<GrafanaAlertBackgroundWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var payload in queue.Reader.ReadAllAsync(stoppingToken))
        {
            try
            {
                await coordinator.ProcessPayloadAsync(payload, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Unhandled error while processing Grafana webhook alert payload.");
            }
        }
    }
}
