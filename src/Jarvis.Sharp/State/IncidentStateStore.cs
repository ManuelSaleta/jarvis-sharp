namespace Jarvis.Sharp.State;

using System.Text.Json;
using Microsoft.Extensions.Logging;

public sealed class IncidentStateStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        PropertyNameCaseInsensitive = true
    };

    private readonly TimeSpan _ttl;
    private readonly string? _stateFilePath;
    private readonly ILogger<IncidentStateStore>? _logger;
    private readonly Dictionary<string, IncidentRecord> _incidents = [with(StringComparer.Ordinal)];
    private readonly object _stateLock = new();

    public IncidentStateStore(
        TimeSpan? ttl = null,
        string? stateFilePath = null,
        ILogger<IncidentStateStore>? logger = null)
    {
        _ttl = ttl ?? TimeSpan.FromHours(24);
        _stateFilePath = stateFilePath;
        _logger = logger;
        LoadFromDisk();
    }

    public IncidentRecord SaveProposal(
        string fingerprint,
        string alertTitle,
        string severity,
        string ns,
        string deployment,
        string pod,
        string? container,
        string? dashboardUrl,
        string? panelUrl,
        string alertSummary,
        string alertDescription,
        TriageProposal proposal,
        DateTimeOffset? now = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fingerprint);
        ArgumentNullException.ThrowIfNull(proposal);

        var timestamp = now ?? DateTimeOffset.UtcNow;
        var incidentId = $"inc-{Guid.NewGuid():N}"[..16];

        var initialStatus = proposal.ObserveOnly || proposal.ProposedActions.Count == 0
            ? IncidentStatus.Executed
            : IncidentStatus.PendingApproval;

        var record = new IncidentRecord(
            IncidentId: incidentId,
            Fingerprint: fingerprint.Trim(),
            AlertTitle: alertTitle,
            Severity: severity,
            Namespace: ns,
            Deployment: deployment,
            Pod: pod,
            Container: container,
            DashboardUrl: dashboardUrl,
            PanelUrl: panelUrl,
            AlertSummary: alertSummary,
            AlertDescription: alertDescription,
            Status: initialStatus,
            CreatedAt: timestamp,
            UpdatedAt: timestamp,
            RootCauseAnalysis: $"{proposal.Summary}\n\n*Root Cause:* {proposal.RootCause}".Trim(),
            DiagnosticTrace: proposal.DiagnosticTrace,
            ProposedActions: proposal.ProposedActions,
            ExecutionSummary: initialStatus == IncidentStatus.Executed ? "Observe-only diagnosis (no cluster mutation proposed)." : null);

        lock (_stateLock)
        {
            EvictExpiredLocked(timestamp);
            _incidents[record.IncidentId] = record;
            PersistToDiskLocked();
        }

        return record;
    }

    public IncidentRecord? GetById(string? incidentId, DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(incidentId))
        {
            return null;
        }

        var timestamp = now ?? DateTimeOffset.UtcNow;
        lock (_stateLock)
        {
            EvictExpiredLocked(timestamp);
            return _incidents.TryGetValue(incidentId.Trim(), out var record) ? record : null;
        }
    }

    public IncidentRecord? GetActiveByFingerprint(string? fingerprint, DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(fingerprint))
        {
            return null;
        }

        var timestamp = now ?? DateTimeOffset.UtcNow;
        var cleanFp = fingerprint.Trim();
        lock (_stateLock)
        {
            EvictExpiredLocked(timestamp);
            return _incidents.Values
                .Where(r => string.Equals(r.Fingerprint, cleanFp, StringComparison.Ordinal) &&
                            r.Status is IncidentStatus.Analyzing or IncidentStatus.PendingApproval or IncidentStatus.Executing)
                .OrderByDescending(r => r.CreatedAt)
                .FirstOrDefault();
        }
    }

    public IncidentRecord? GetBySlackThread(string? channelId, string? threadTs, DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(channelId) || string.IsNullOrWhiteSpace(threadTs))
        {
            return null;
        }

        var timestamp = now ?? DateTimeOffset.UtcNow;
        var cleanChannel = channelId.Trim();
        var cleanTs = threadTs.Trim();
        lock (_stateLock)
        {
            EvictExpiredLocked(timestamp);
            return _incidents.Values
                .FirstOrDefault(r =>
                    string.Equals(r.SlackChannelId, cleanChannel, StringComparison.Ordinal) &&
                    string.Equals(r.SlackMessageTs, cleanTs, StringComparison.Ordinal));
        }
    }

    public IReadOnlyList<IncidentRecord> ListActive(DateTimeOffset? now = null)
    {
        var timestamp = now ?? DateTimeOffset.UtcNow;
        lock (_stateLock)
        {
            EvictExpiredLocked(timestamp);
            return _incidents.Values
                .Where(r => r.Status is IncidentStatus.Analyzing or IncidentStatus.PendingApproval or IncidentStatus.Executing)
                .OrderByDescending(r => r.CreatedAt)
                .ToList()
                .AsReadOnly();
        }
    }

    public IncidentRecord? AttachSlackMessage(string incidentId, string channelId, string messageTs, DateTimeOffset? now = null)
    {
        var timestamp = now ?? DateTimeOffset.UtcNow;
        lock (_stateLock)
        {
            if (!_incidents.TryGetValue(incidentId, out var existing))
            {
                return null;
            }

            var updated = existing with
            {
                SlackChannelId = channelId,
                SlackMessageTs = messageTs,
                UpdatedAt = timestamp
            };
            _incidents[incidentId] = updated;
            PersistToDiskLocked();
            return updated;
        }
    }

    public bool TryClaimForExecution(
        string incidentId,
        int actionIndex,
        string adminUserId,
        out IncidentRecord? updatedRecord,
        out ProposedRemediationAction? claimedAction,
        DateTimeOffset? now = null)
    {
        updatedRecord = null;
        claimedAction = null;

        if (string.IsNullOrWhiteSpace(incidentId) || string.IsNullOrWhiteSpace(adminUserId))
        {
            return false;
        }

        var timestamp = now ?? DateTimeOffset.UtcNow;
        lock (_stateLock)
        {
            EvictExpiredLocked(timestamp);
            if (!_incidents.TryGetValue(incidentId.Trim(), out var existing))
            {
                return false;
            }

            if (existing.Status != IncidentStatus.PendingApproval)
            {
                updatedRecord = existing;
                return false;
            }

            if (actionIndex < 0 || actionIndex >= existing.ProposedActions.Count)
            {
                updatedRecord = existing;
                return false;
            }

            claimedAction = existing.ProposedActions[actionIndex];
            updatedRecord = existing with
            {
                Status = IncidentStatus.Executing,
                DecidedByUser = adminUserId.Trim(),
                DecidedAt = timestamp,
                UpdatedAt = timestamp
            };
            _incidents[existing.IncidentId] = updatedRecord;
            PersistToDiskLocked();
            return true;
        }
    }

    public IncidentRecord? MarkExecutionOutcome(
        string incidentId,
        bool succeeded,
        string executionSummary,
        DateTimeOffset? now = null)
    {
        var timestamp = now ?? DateTimeOffset.UtcNow;
        lock (_stateLock)
        {
            if (!_incidents.TryGetValue(incidentId, out var existing))
            {
                return null;
            }

            var updated = existing with
            {
                Status = succeeded ? IncidentStatus.Executed : IncidentStatus.Failed,
                ExecutionSummary = executionSummary,
                UpdatedAt = timestamp
            };
            _incidents[incidentId] = updated;
            PersistToDiskLocked();
            return updated;
        }
    }

    public bool TryReject(
        string incidentId,
        string adminUserId,
        out IncidentRecord? updatedRecord,
        DateTimeOffset? now = null)
    {
        updatedRecord = null;
        if (string.IsNullOrWhiteSpace(incidentId) || string.IsNullOrWhiteSpace(adminUserId))
        {
            return false;
        }

        var timestamp = now ?? DateTimeOffset.UtcNow;
        lock (_stateLock)
        {
            EvictExpiredLocked(timestamp);
            if (!_incidents.TryGetValue(incidentId.Trim(), out var existing))
            {
                return false;
            }

            if (existing.Status != IncidentStatus.PendingApproval)
            {
                updatedRecord = existing;
                return false;
            }

            updatedRecord = existing with
            {
                Status = IncidentStatus.Rejected,
                DecidedByUser = adminUserId.Trim(),
                DecidedAt = timestamp,
                UpdatedAt = timestamp,
                ExecutionSummary = $"Rejected/dismissed by <@{adminUserId.Trim()}>."
            };
            _incidents[existing.IncidentId] = updatedRecord;
            PersistToDiskLocked();
            return true;
        }
    }

    public IReadOnlyList<IncidentRecord> ResolveByFingerprint(string fingerprint, DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(fingerprint))
        {
            return [];
        }

        var timestamp = now ?? DateTimeOffset.UtcNow;
        var cleanFp = fingerprint.Trim();
        var resolved = new List<IncidentRecord>();

        lock (_stateLock)
        {
            EvictExpiredLocked(timestamp);
            foreach (var kvp in _incidents.ToList())
            {
                var rec = kvp.Value;
                if (string.Equals(rec.Fingerprint, cleanFp, StringComparison.Ordinal) &&
                    rec.Status is IncidentStatus.Analyzing or IncidentStatus.PendingApproval)
                {
                    var updated = rec with
                    {
                        Status = IncidentStatus.Resolved,
                        UpdatedAt = timestamp,
                        ExecutionSummary = "Alert resolved in Grafana before manual remediation."
                    };
                    _incidents[kvp.Key] = updated;
                    resolved.Add(updated);
                }
            }

            if (resolved.Count > 0)
            {
                PersistToDiskLocked();
            }
        }

        return resolved.AsReadOnly();
    }

    public IncidentRecord? UpdateProposal(string incidentId, TriageProposal revisedProposal, DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(revisedProposal);
        var timestamp = now ?? DateTimeOffset.UtcNow;

        lock (_stateLock)
        {
            if (!_incidents.TryGetValue(incidentId, out var existing))
            {
                return null;
            }

            var nextStatus = revisedProposal.ObserveOnly || revisedProposal.ProposedActions.Count == 0
                ? IncidentStatus.Executed
                : IncidentStatus.PendingApproval;

            var updated = existing with
            {
                RootCauseAnalysis = $"{revisedProposal.Summary}\n\n*Root Cause:* {revisedProposal.RootCause}".Trim(),
                DiagnosticTrace = revisedProposal.DiagnosticTrace,
                ProposedActions = revisedProposal.ProposedActions,
                Status = nextStatus,
                UpdatedAt = timestamp
            };
            _incidents[incidentId] = updated;
            PersistToDiskLocked();
            return updated;
        }
    }

    public int EvictExpired(DateTimeOffset? now = null)
    {
        var timestamp = now ?? DateTimeOffset.UtcNow;
        lock (_stateLock)
        {
            var evicted = EvictExpiredLocked(timestamp);
            if (evicted > 0)
            {
                PersistToDiskLocked();
            }
            return evicted;
        }
    }

    private int EvictExpiredLocked(DateTimeOffset current)
    {
        var expiredKeys = _incidents
            .Where(kvp => kvp.Value.Status != IncidentStatus.Executing && current - kvp.Value.CreatedAt > _ttl)
            .Select(kvp => kvp.Key)
            .ToList();

        foreach (var key in expiredKeys)
        {
            _incidents.Remove(key);
        }

        return expiredKeys.Count;
    }

    private void PersistToDiskLocked()
    {
        if (string.IsNullOrWhiteSpace(_stateFilePath))
        {
            return;
        }

        try
        {
            var dir = Path.GetDirectoryName(_stateFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var tempPath = $"{_stateFilePath}.tmp";
            var json = JsonSerializer.Serialize(_incidents.Values, JsonOptions);
            File.WriteAllText(tempPath, json);
            File.Move(tempPath, _stateFilePath, overwrite: true);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Failed to persist incident state to '{StateFilePath}'.", _stateFilePath);
        }
    }

    private void LoadFromDisk()
    {
        if (string.IsNullOrWhiteSpace(_stateFilePath) || !File.Exists(_stateFilePath))
        {
            return;
        }

        lock (_stateLock)
        {
            try
            {
                var json = File.ReadAllText(_stateFilePath);
                var loaded = JsonSerializer.Deserialize<List<IncidentRecord>>(json, JsonOptions);
                if (loaded != null)
                {
                    var recoveredAny = false;
                    foreach (var rec in loaded)
                    {
                        if (rec.Status == IncidentStatus.Executing)
                        {
                            _incidents[rec.IncidentId] = rec with
                            {
                                Status = IncidentStatus.Failed,
                                UpdatedAt = DateTimeOffset.UtcNow,
                                ExecutionSummary = "Executor did not survive process restart; manual verification required."
                            };
                            recoveredAny = true;
                        }
                        else
                        {
                            _incidents[rec.IncidentId] = rec;
                        }
                    }

                    if (recoveredAny)
                    {
                        PersistToDiskLocked();
                    }
                }
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Failed to load incident state from '{StateFilePath}'; starting with empty store.", _stateFilePath);
            }
        }
    }
}
