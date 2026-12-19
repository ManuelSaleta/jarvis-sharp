namespace Jarvis.Sharp.State;

using System.Text.Json.Serialization;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum IncidentStatus
{
    Analyzing,
    PendingApproval,
    Executing,
    Executed,
    Failed,
    Rejected,
    Resolved,
    Expired
}

public sealed record ProposedRemediationAction(
    string ToolName,
    string Label,
    IReadOnlyDictionary<string, string> Arguments,
    string Rationale,
    string RiskLevel = "medium"
);

public sealed record TriageProposal(
    string Summary,
    string RootCause,
    string Severity,
    string Confidence,
    IReadOnlyList<string> DiagnosticTrace,
    IReadOnlyList<ProposedRemediationAction> ProposedActions,
    bool ObserveOnly = false
);

public sealed record IncidentRecord(
    string IncidentId,
    string Fingerprint,
    string AlertTitle,
    string Severity,
    string Namespace,
    string Deployment,
    string Pod,
    string? Container,
    string? DashboardUrl,
    string? PanelUrl,
    string AlertSummary,
    string AlertDescription,
    IncidentStatus Status,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    string RootCauseAnalysis,
    IReadOnlyList<string> DiagnosticTrace,
    IReadOnlyList<ProposedRemediationAction> ProposedActions,
    string? SlackChannelId = null,
    string? SlackMessageTs = null,
    string? DecidedByUser = null,
    DateTimeOffset? DecidedAt = null,
    string? ExecutionSummary = null
);
