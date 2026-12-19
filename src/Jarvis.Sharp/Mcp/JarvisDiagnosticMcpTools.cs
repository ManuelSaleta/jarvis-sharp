namespace Jarvis.Sharp.Mcp;

using System.ComponentModel;
using System.Text.Json;
using Jarvis.Sharp.Services;
using ModelContextProtocol.Server;
using Simple.Sdk.Abstractions;
using Simple.Sdk.Models;
using Simple.Sdk.Slack;

/// <summary>
/// Read-only homelab observability and diagnostic MCP tools safe for autonomous agent triage.
/// </summary>
[McpServerToolType]
public sealed class JarvisDiagnosticMcpTools(
    IGrafanaLokiService lokiService,
    IKubernetesDiagnostics k8sDiagnostics,
    IPlexService plexService,
    IClientProvider<SlackClient> slackProvider)
{
    private static readonly JsonSerializerOptions ToolJsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
    };

    [McpServerTool(
        Name = "query_loki_logs",
        Title = "Query Grafana Loki Logs",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true)]
    [Description("Executes a sanitized LogQL range query against Grafana/Loki (must start with a stream selector like '{namespace=\"monitoring\"}').")]
    public async Task<string> QueryLokiLogsAsync(
        [Description("LogQL query beginning with a stream selector, e.g. '{namespace=\"networking\", container=\"cloudflared\"} |= \"ERR\"'.")] string query,
        [Description("Maximum log lines to return (1-200).")] int limit = 50,
        [Description("Optional start timestamp (RFC3339 or Unix nanoseconds).")] string? startTime = null,
        [Description("Optional end timestamp (RFC3339 or Unix nanoseconds).")] string? endTime = null,
        CancellationToken cancellationToken = default)
    {
        var safeLimit = Math.Clamp(limit, 1, 200);
        try
        {
            var result = await lokiService.QueryLogsAsync(
                query,
                startTime: startTime,
                endTime: endTime,
                limit: safeLimit,
                cancellationToken: cancellationToken);
            return JsonSerializer.Serialize(result, ToolJsonOptions);
        }
        catch (Exception ex)
        {
            return JsonSerializer.Serialize(new { status = "error", query, error = ex.Message }, ToolJsonOptions);
        }
    }

    [McpServerTool(
        Name = "get_pod_diagnostics",
        Title = "Get Kubernetes Pod Diagnostics",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true)]
    [Description("Fetches Kubernetes pod status phase, container restart counts, termination/waiting reasons, and recent stdout/stderr logs.")]
    public async Task<string> GetPodDiagnosticsAsync(
        [Description("Allowed homelab Kubernetes namespace (e.g. 'monitoring', 'networking', 'media', 'kube-system').")] string @namespace,
        [Description("Target Kubernetes pod name.")] string pod,
        [Description("Number of tail log lines to retrieve (1-300).")] int tailLines = 80,
        CancellationToken cancellationToken = default)
    {
        var result = await k8sDiagnostics.GetPodDiagnosticsAsync(@namespace, pod, Math.Clamp(tailLines, 1, 300), cancellationToken);
        return JsonSerializer.Serialize(result, ToolJsonOptions);
    }

    [McpServerTool(
        Name = "list_namespace_events",
        Title = "List Kubernetes Namespace Events",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true)]
    [Description("Lists recent Kubernetes Warning and Normal events in an allowed homelab namespace, optionally filtered by involved workload/pod name.")]
    public async Task<string> ListNamespaceEventsAsync(
        [Description("Allowed homelab Kubernetes namespace.")] string @namespace,
        [Description("Optional pod, deployment, or workload name filter.")] string? involvedObjectName = null,
        [Description("Maximum events to return (1-100).")] int limit = 25,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var events = await k8sDiagnostics.ListNamespaceEventsAsync(@namespace, involvedObjectName, Math.Clamp(limit, 1, 100), cancellationToken);
            return JsonSerializer.Serialize(new { @namespace, count = events.Count, events }, ToolJsonOptions);
        }
        catch (Exception ex)
        {
            return JsonSerializer.Serialize(new { @namespace, status = "error", error = ex.Message }, ToolJsonOptions);
        }
    }

    [McpServerTool(
        Name = "get_workload_status",
        Title = "Get Kubernetes Workload Status",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true)]
    [Description("Inspects replica readiness, availability, and rollout conditions for a Kubernetes Deployment, StatefulSet, or DaemonSet.")]
    public async Task<string> GetWorkloadStatusAsync(
        [Description("Allowed homelab Kubernetes namespace.")] string @namespace,
        [Description("Name of the Deployment, StatefulSet, or DaemonSet.")] string workloadName,
        [Description("Workload kind: 'Deployment', 'StatefulSet', or 'DaemonSet'.")] string kind = "Deployment",
        CancellationToken cancellationToken = default)
    {
        try
        {
            var status = await k8sDiagnostics.GetWorkloadStatusAsync(@namespace, workloadName, kind, cancellationToken);
            return JsonSerializer.Serialize(status, ToolJsonOptions);
        }
        catch (Exception ex)
        {
            return JsonSerializer.Serialize(new { @namespace, workloadName, kind, status = "error", error = ex.Message }, ToolJsonOptions);
        }
    }

    [McpServerTool(
        Name = "read_slack_thread",
        Title = "Read Slack Thread Context",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true)]
    [Description("Reads recent messages from a Slack channel or incident thread via Simple.Sdk.")]
    public async Task<string> ReadSlackThreadAsync(
        [Description("Slack channel ID (e.g. SLACK_ALERTS_CHANNEL).")] string channelId,
        [Description("Optional root message timestamp (thread_ts) to read replies from a specific incident thread.")] string? threadTs = null,
        [Description("Maximum messages to return (1-50).")] int limit = 15,
        CancellationToken cancellationToken = default)
    {
        var resp = await slackProvider.ReadAsync(new ReadRequest
        {
            Channel = channelId,
            ThreadTs = threadTs,
            Limit = Math.Clamp(limit, 1, 50)
        }, cancellationToken);

        if (resp == null)
        {
            return JsonSerializer.Serialize(new { configured = false, messages = Array.Empty<object>() }, ToolJsonOptions);
        }

        return JsonSerializer.Serialize(new
        {
            is_success = resp.IsSuccess,
            channel = resp.Channel,
            error = resp.Error,
            messages = resp.Messages ?? []
        }, ToolJsonOptions);
    }

    [McpServerTool(
        Name = "query_plex_library",
        Title = "Query Plex Library & Server Status",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true)]
    [Description("Checks whether a movie/TV title exists in the Plex library via Plex.Core.Http, or checks Plex server reachability if title is omitted.")]
    public async Task<string> QueryPlexLibraryAsync(
        [Description("Optional movie or TV title to search for. If empty, checks Plex server identity and library sections.")] string? title = null,
        [Description("Optional release year filter.")] int? year = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(title))
        {
            var serverStatus = await plexService.GetServerStatusAsync(cancellationToken);
            return JsonSerializer.Serialize(serverStatus, ToolJsonOptions);
        }

        var queryResult = await plexService.QueryPlexLibraryAsync(title, year, cancellationToken: cancellationToken);
        return JsonSerializer.Serialize(queryResult, ToolJsonOptions);
    }
}
