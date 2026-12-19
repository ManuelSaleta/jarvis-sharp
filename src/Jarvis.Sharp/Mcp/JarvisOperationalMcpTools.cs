namespace Jarvis.Sharp.Mcp;

using System.ComponentModel;
using System.Text.Json;
using Jarvis.Sharp.Services;
using ModelContextProtocol.Server;

/// <summary>
/// State-mutating homelab operational MCP tools. Excluded from autonomous alert triage; executed only after admin HITL approval or authorized MCP invocation.
/// </summary>
[McpServerToolType]
public sealed class JarvisOperationalMcpTools(
    IKubernetesDiagnostics k8sDiagnostics,
    IMediaSyncDispatcher mediaSyncDispatcher)
{
    private static readonly JsonSerializerOptions ToolJsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
    };

    [McpServerTool(
        Name = "restart_deployment",
        Title = "Rollout Restart Kubernetes Deployment",
        ReadOnly = false,
        Destructive = true,
        Idempotent = false)]
    [Description("Triggers a Kubernetes rollout restart annotation patch on a Deployment in an allowed homelab namespace.")]
    public async Task<string> RestartDeploymentAsync(
        [Description("Allowed homelab Kubernetes namespace (e.g. 'monitoring', 'networking', 'media').")] string @namespace,
        [Description("Target Kubernetes Deployment name.")] string deployment,
        CancellationToken cancellationToken = default)
    {
        var result = await k8sDiagnostics.RestartDeploymentAsync(@namespace, deployment, cancellationToken);
        return JsonSerializer.Serialize(result, ToolJsonOptions);
    }

    [McpServerTool(
        Name = "trigger_media_sync",
        Title = "Trigger Media-Sync Acquisition",
        ReadOnly = false,
        Destructive = true,
        Idempotent = false)]
    [Description("Dispatches an HMAC-SHA256 signed Sync.Sharp media acquisition request to media-sync after Plex library deduplication.")]
    public async Task<string> TriggerMediaSyncAsync(
        [Description("Direct media query (e.g. 'Dune 2021' or 'tv: Severance 2022').")] string query,
        [Description("Authorized requester identifier (e.g. 'slack:U12345' or 'mcp:admin').")] string requestedBy = "mcp:admin",
        CancellationToken cancellationToken = default)
    {
        try
        {
            var result = await mediaSyncDispatcher.DispatchDirectQueryAsync(query, requestedBy, cancellationToken: cancellationToken);
            return JsonSerializer.Serialize(result, ToolJsonOptions);
        }
        catch (Exception ex)
        {
            return JsonSerializer.Serialize(new { dispatched = false, error = ex.Message }, ToolJsonOptions);
        }
    }
}
