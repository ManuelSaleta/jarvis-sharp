namespace Jarvis.Sharp.Alerts;

using System.Text.Json;
using System.Text.RegularExpressions;
using Jarvis.Sharp.Security;

public sealed class GrafanaWebhookPayload
{
    public string? Receiver { get; set; }
    public string? Status { get; set; }
    public int OrgId { get; set; } = 1;
    public List<GrafanaAlertItem> Alerts { get; set; } = [];
    public Dictionary<string, string>? GroupLabels { get; set; }
    public Dictionary<string, string>? CommonLabels { get; set; }
    public Dictionary<string, string>? CommonAnnotations { get; set; }
    public string? ExternalUrl { get; set; }
    public string? Title { get; set; }
    public string? State { get; set; }
    public string? Message { get; set; }
    public string? GroupKey { get; set; }
}

public sealed class GrafanaAlertItem
{
    public string? Status { get; set; }
    public Dictionary<string, string> Labels { get; set; } = [with(StringComparer.OrdinalIgnoreCase)];
    public Dictionary<string, string> Annotations { get; set; } = [with(StringComparer.OrdinalIgnoreCase)];
    public DateTimeOffset? StartsAt { get; set; }
    public DateTimeOffset? EndsAt { get; set; }
    public string? GeneratorUrl { get; set; }
    public string Fingerprint { get; set; } = string.Empty;
    public string? SilenceUrl { get; set; }
    public string? DashboardUrl { get; set; }
    public string? PanelUrl { get; set; }
    public Dictionary<string, JsonElement>? Values { get; set; }
}

public sealed record ExtractedAlertContext(
    string Fingerprint,
    string AlertTitle,
    string Severity,
    string Category,
    string Namespace,
    string Deployment,
    string Pod,
    string? Container,
    string Summary,
    string Description,
    string? DashboardUrl,
    string? PanelUrl,
    bool IsNamespaceAllowed = true
);

public static partial class GrafanaAlertContextExtractor
{
    [GeneratedRegex(@"-[a-z0-9]{5,10}-[a-z0-9]{5}$", RegexOptions.Compiled)]
    private static partial Regex PodReplicaSuffixRegex();

    [GeneratedRegex(@"-\d+$", RegexOptions.Compiled)]
    private static partial Regex StatefulSetOrdinalSuffixRegex();

    public static ExtractedAlertContext Extract(GrafanaAlertItem alert, GrafanaWebhookPayload? envelope = null)
    {
        ArgumentNullException.ThrowIfNull(alert);

        string? GetLabel(params string[] keys)
        {
            foreach (var key in keys)
            {
                if (alert.Labels.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
                {
                    return val.Trim();
                }
                if (envelope?.CommonLabels != null &&
                    envelope.CommonLabels.TryGetValue(key, out var cVal) &&
                    !string.IsNullOrWhiteSpace(cVal))
                {
                    return cVal.Trim();
                }
            }
            return null;
        }

        string? GetAnnotation(params string[] keys)
        {
            foreach (var key in keys)
            {
                if (alert.Annotations.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
                {
                    return val.Trim();
                }
                if (envelope?.CommonAnnotations != null &&
                    envelope.CommonAnnotations.TryGetValue(key, out var cVal) &&
                    !string.IsNullOrWhiteSpace(cVal))
                {
                    return cVal.Trim();
                }
            }
            return null;
        }

        var alertTitle = GetLabel("alertname", "rulename") ?? envelope?.Title ?? "Homelab Grafana Alert";
        var severity = (GetLabel("severity") ?? "warning").ToLowerInvariant();
        var category = (GetLabel("category") ?? "general").ToLowerInvariant();

        var rawNs = GetLabel("namespace", "exported_namespace");
        var isNamespaceAllowed = string.IsNullOrWhiteSpace(rawNs) || InputSanitizer.DefaultAllowedNamespaces.Contains(rawNs);
        var ns = !string.IsNullOrWhiteSpace(rawNs) ? rawNs : "monitoring";

        var container = GetLabel("container", "app");
        var pod = GetLabel("pod", "pod_name") ?? string.Empty;
        var deployment = GetLabel("deployment", "workload", "app") ?? string.Empty;

        if (string.IsNullOrWhiteSpace(deployment) && !string.IsNullOrWhiteSpace(pod))
        {
            var stripped = PodReplicaSuffixRegex().Replace(pod, string.Empty);
            if (stripped == pod)
            {
                stripped = StatefulSetOrdinalSuffixRegex().Replace(pod, string.Empty);
            }
            deployment = stripped;
        }

        if (string.IsNullOrWhiteSpace(deployment) && !string.IsNullOrWhiteSpace(container))
        {
            deployment = container.EndsWith("-engine", StringComparison.OrdinalIgnoreCase)
                ? container[..^7]
                : container;
        }

        var summary = GetAnnotation("summary") ?? alertTitle;
        var description = GetAnnotation("description", "message") ?? envelope?.Message ?? summary;

        var fingerprint = !string.IsNullOrWhiteSpace(alert.Fingerprint)
            ? alert.Fingerprint.Trim()
            : $"{alertTitle}:{ns}:{deployment}:{pod}".ToLowerInvariant();

        return new ExtractedAlertContext(
            Fingerprint: fingerprint,
            AlertTitle: alertTitle,
            Severity: severity,
            Category: category,
            Namespace: ns,
            Deployment: deployment,
            Pod: pod,
            Container: container,
            Summary: summary,
            Description: description,
            DashboardUrl: string.IsNullOrWhiteSpace(alert.DashboardUrl) ? null : alert.DashboardUrl.Trim(),
            PanelUrl: string.IsNullOrWhiteSpace(alert.PanelUrl) ? null : alert.PanelUrl.Trim(),
            IsNamespaceAllowed: isNamespaceAllowed);
    }
}
