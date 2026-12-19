namespace Jarvis.Sharp.Mcp;

using System.ComponentModel;
using System.Text.Json;
using Jarvis.Sharp.Security;
using Jarvis.Sharp.State;
using ModelContextProtocol.Server;

[McpServerResourceType]
public sealed class JarvisMcpResources(IncidentStateStore incidentStore)
{
    private static readonly JsonSerializerOptions ResourceJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
    };

    [McpServerResource(
        UriTemplate = "homelab://namespaces",
        Name = "homelab_namespaces",
        Title = "Allowed Homelab Kubernetes Namespaces",
        MimeType = "application/json")]
    [Description("Lists the allowed Kubernetes functional namespaces governed by Jarvis.Sharp InputSanitizer.")]
    public string GetAllowedNamespaces()
    {
        return JsonSerializer.Serialize(new
        {
            namespaces = InputSanitizer.DefaultAllowedNamespaces.OrderBy(n => n).ToArray()
        }, ResourceJsonOptions);
    }

    [McpServerResource(
        UriTemplate = "homelab://alerts/active",
        Name = "active_homelab_incidents",
        Title = "Active Homelab Alert Incidents Pending HITL Approval",
        MimeType = "application/json")]
    [Description("Returns active Grafana incidents currently tracked in IncidentStateStore awaiting admin review or execution.")]
    public string GetActiveIncidents()
    {
        var active = incidentStore.ListActive();
        return JsonSerializer.Serialize(new
        {
            count = active.Count,
            incidents = active
        }, ResourceJsonOptions);
    }
}

[McpServerPromptType]
public sealed class JarvisMcpPrompts
{
    [McpServerPrompt(Name = "triage_grafana_alert")]
    [Description("Generates a structured SRE diagnostic prompt for investigating a firing Grafana Unified Alert using read-only MCP tools.")]
    public static string BuildTriageGrafanaAlertPrompt(
        [Description("Alert title or rule name.")] string alertTitle,
        [Description("Target Kubernetes namespace.")] string @namespace,
        [Description("Target pod or workload name.")] string workload,
        [Description("Summary/description from Grafana alert annotations.")] string summary)
    {
        return $"""
            Investigate the firing homelab Grafana alert '{alertTitle}' in namespace '{@namespace}' (workload: '{workload}').
            Alert summary: {summary}

            1. Call read-only MCP diagnostic tools (`get_pod_diagnostics`, `list_namespace_events`, `get_workload_status`, `query_loki_logs`) to gather concrete evidence.
            2. Do NOT execute any mutating actions autonomously.
            3. Synthesize a concise root-cause summary and propose specific remediation actions for admin approval in #homelab-alerts.
            """;
    }
}
