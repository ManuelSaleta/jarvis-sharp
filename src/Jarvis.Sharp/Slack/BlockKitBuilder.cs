namespace Jarvis.Sharp.Slack;

using System.Text;
using System.Text.Json;
using Jarvis.Sharp.State;
using SlackNet.Blocks;

public static class BlockKitBuilder
{
    public const int MaxHitlActionButtons = 3;

    public static IList<Block> BuildCandidateBlocks(CandidateBatch batch)
    {
        var blocks = new List<Block>
        {
            new HeaderBlock
            {
                Text = new PlainText($"🎬 media-sync found {batch.Items.Count} candidates ({batch.BatchId}):")
            },
            new DividerBlock()
        };

        foreach (var item in batch.Items)
        {
            var yearStr = item.Year.HasValue ? $" ({item.Year.Value})" : string.Empty;
            blocks.Add(new SectionBlock
            {
                Text = new Markdown($"*[{item.Index}]* *{item.Title}*{yearStr} — _{item.MediaType}_")
            });
        }

        blocks.Add(new DividerBlock());

        var contextBlock = new ContextBlock();
        contextBlock.Elements.Add(new Markdown("Reply with `/download <numbers>` (e.g. `/download 1 3`) to initiate acquisition."));
        blocks.Add(contextBlock);

        return blocks;
    }

    public static IList<Block> BuildAlertTriageBlocks(
        string alertText,
        string ns,
        string deployment,
        string pod,
        string diagnosis)
    {
        var targetJson = JsonSerializer.Serialize(new
        {
            @namespace = ns,
            deployment = deployment,
            pod = pod
        });

        var actionsBlock = new ActionsBlock();
        actionsBlock.Elements.Add(new Button
        {
            ActionId = "remediate_restart_deployment",
            Text = new PlainText("🔄 Restart Deployment"),
            Style = ButtonStyle.Danger,
            Value = targetJson
        });
        actionsBlock.Elements.Add(new Button
        {
            ActionId = "remediate_view_logs",
            Text = new PlainText("📜 View Full Logs"),
            Value = targetJson
        });
        actionsBlock.Elements.Add(new Button
        {
            ActionId = "remediate_dismiss",
            Text = new PlainText("❌ Dismiss"),
            Value = targetJson
        });

        return
        [
            new HeaderBlock
            {
                Text = new PlainText("🚨 Homelab Incident Triage (Jarvis)")
            },
            new SectionBlock
            {
                Text = new Markdown($"*Alert Details:*\n```{alertText}```")
            },
            new SectionBlock
            {
                Text = new Markdown($"*Target Context:*\n• *Namespace:* `{ns}`\n• *Deployment:* `{deployment}`\n• *Pod:* `{pod}`")
            },
            new SectionBlock
            {
                Text = new Markdown($"*Jarvis Analysis & Proposed Action:*\n{diagnosis}")
            },
            new DividerBlock(),
            actionsBlock
        ];
    }

    /// <summary>
    /// Builds raw Slack Block Kit JSON-serializable objects compatible with <c>Simple.Sdk.Models.Message.Blocks</c>
    /// for stateful Human-in-the-Loop (HITL) alert proposals and in-place <c>chat.update</c> transitions.
    /// </summary>
    public static IReadOnlyList<object> BuildIncidentProposalRawBlocks(IncidentRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        var headerPrefix = record.Status switch
        {
            IncidentStatus.Executed when record.ProposedActions.Count == 0 => "ℹ️ Observed",
            IncidentStatus.Executed => "✅ Remediated",
            IncidentStatus.Failed => "❌ Remediation Failed",
            IncidentStatus.Rejected => "🔕 Dismissed",
            IncidentStatus.Resolved => "🟢 Resolved",
            IncidentStatus.Executing => "⏳ Executing",
            _ => "🚨 Homelab Alert Triage"
        };

        var headerText = TruncatePlainText($"{headerPrefix}: {record.AlertTitle}", 145);
        var severityBadge = record.Severity.ToLowerInvariant() switch
        {
            "critical" => "🔴 *CRITICAL*",
            "high" => "🟠 *HIGH*",
            "warning" => "🟡 *WARNING*",
            _ => $"🔵 *{record.Severity.ToUpperInvariant()}*"
        };

        var blocks = new List<object>
        {
            new
            {
                type = "header",
                text = new { type = "plain_text", text = headerText, emoji = true }
            }
        };

        var metaLines = new List<string>
        {
            $"• *Incident:* `{record.IncidentId}`  |  *Severity:* {severityBadge}",
            $"• *Namespace:* `{record.Namespace}`"
        };
        if (!string.IsNullOrWhiteSpace(record.Deployment))
        {
            metaLines[^1] += $"  |  *Workload:* `{record.Deployment}`";
        }
        if (!string.IsNullOrWhiteSpace(record.Pod))
        {
            metaLines.Add($"• *Pod:* `{record.Pod}`" +
                          (!string.IsNullOrWhiteSpace(record.Container) ? $" (`{record.Container}`)" : string.Empty));
        }

        var links = new List<string>();
        if (!string.IsNullOrWhiteSpace(record.DashboardUrl))
        {
            links.Add($"<{record.DashboardUrl}|📊 Grafana Dashboard>");
        }
        if (!string.IsNullOrWhiteSpace(record.PanelUrl))
        {
            links.Add($"<{record.PanelUrl}|📈 Alert Panel>");
        }
        if (links.Count > 0)
        {
            metaLines.Add("• *Links:* " + string.Join("  •  ", links));
        }

        blocks.Add(new
        {
            type = "section",
            text = new { type = "mrkdwn", text = string.Join('\n', metaLines) }
        });

        blocks.Add(new
        {
            type = "section",
            text = new
            {
                type = "mrkdwn",
                text = TruncateMrkdwn($"*Grafana Alert Summary:*\n>{record.AlertSummary}\n`{record.AlertDescription}`", 2800)
            }
        });

        blocks.Add(new
        {
            type = "section",
            text = new
            {
                type = "mrkdwn",
                text = TruncateMrkdwn($"*Jarvis MCP Analysis:*\n{record.RootCauseAnalysis}", 2800)
            }
        });

        var proposalSb = new StringBuilder("*Proposed Remediation Plan:*\n");
        if (record.ProposedActions.Count == 0)
        {
            proposalSb.Append("_Observe-only — no automated cluster mutation proposed._");
        }
        else
        {
            for (var i = 0; i < record.ProposedActions.Count; i++)
            {
                var act = record.ProposedActions[i];
                var argsInline = string.Join(", ", act.Arguments.Select(kv => $"{kv.Key}={kv.Value}"));
                proposalSb.AppendLine($"*{i + 1}. {act.Label}* (`{act.ToolName}({argsInline})`) — _Risk: {act.RiskLevel}_");
                proposalSb.AppendLine($"   _{act.Rationale}_");
            }
        }

        blocks.Add(new
        {
            type = "section",
            text = new { type = "mrkdwn", text = TruncateMrkdwn(proposalSb.ToString().TrimEnd(), 2800) }
        });

        blocks.Add(new { type = "divider" });

        if (record.Status == IncidentStatus.PendingApproval)
        {
            var elements = new List<object>();
            var actionCount = Math.Min(record.ProposedActions.Count, MaxHitlActionButtons);

            for (var i = 0; i < actionCount; i++)
            {
                var act = record.ProposedActions[i];
                var valueJson = JsonSerializer.Serialize(new
                {
                    incidentId = record.IncidentId,
                    actionIndex = i
                });

                elements.Add(new
                {
                    type = "button",
                    action_id = i == 0 ? "hitl_approve_action" : $"hitl_approve_action_{i}",
                    style = "primary",
                    text = new
                    {
                        type = "plain_text",
                        text = TruncatePlainText($"✅ Approve: {act.Label}", 72),
                        emoji = true
                    },
                    value = valueJson
                });
            }

            var incidentRefJson = JsonSerializer.Serialize(new { incidentId = record.IncidentId });
            elements.Add(new
            {
                type = "button",
                action_id = "hitl_view_trace",
                text = new { type = "plain_text", text = "📜 Diagnostic Trace", emoji = true },
                value = incidentRefJson
            });
            elements.Add(new
            {
                type = "button",
                action_id = "hitl_reject_proposal",
                style = "danger",
                text = new { type = "plain_text", text = "❌ Reject / Dismiss", emoji = true },
                value = incidentRefJson
            });

            blocks.Add(new
            {
                type = "actions",
                elements
            });

            blocks.Add(new
            {
                type = "context",
                elements = new object[]
                {
                    new
                    {
                        type = "mrkdwn",
                        text = $"⏳ *Waiting for Admin Input* (`{record.DiagnosticTrace.Count}` MCP diagnostic check(s) completed) — approve an action above or reply `@jarvis` in-thread to refine."
                    }
                }
            });
        }
        else
        {
            var statusBanner = BuildStatusAuditMarkdown(record);
            blocks.Add(new
            {
                type = "context",
                elements = new object[]
                {
                    new { type = "mrkdwn", text = statusBanner }
                }
            });
        }

        return blocks.AsReadOnly();
    }

    private static string BuildStatusAuditMarkdown(IncidentRecord record)
    {
        var actor = !string.IsNullOrWhiteSpace(record.DecidedByUser) ? $" by <@{record.DecidedByUser}>" : string.Empty;
        var summary = !string.IsNullOrWhiteSpace(record.ExecutionSummary) ? $" — {record.ExecutionSummary}" : string.Empty;
        return record.Status switch
        {
            IncidentStatus.Executing => $"⏳ *Executing approved MCP remediation*{actor}...",
            IncidentStatus.Executed => $"✅ *Completed*{actor} at `{record.UpdatedAt:yyyy-MM-dd HH:mm:ss} UTC`{summary}",
            IncidentStatus.Failed => $"❌ *Remediation Failed*{actor} at `{record.UpdatedAt:yyyy-MM-dd HH:mm:ss} UTC`{summary}",
            IncidentStatus.Rejected => $"🔕 *Proposal Rejected / Dismissed*{actor} at `{record.UpdatedAt:yyyy-MM-dd HH:mm:ss} UTC`.",
            IncidentStatus.Resolved => $"🟢 *Auto-Closed*: Alert resolved in Grafana at `{record.UpdatedAt:yyyy-MM-dd HH:mm:ss} UTC`.",
            _ => $"ℹ️ *Status:* `{record.Status}`{summary}"
        };
    }

    private static string TruncatePlainText(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..(maxLength - 1)] + "…";

    private static string TruncateMrkdwn(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..(maxLength - 12)] + "\n_(truncated)_";
}
