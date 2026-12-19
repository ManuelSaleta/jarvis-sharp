namespace Jarvis.Sharp.Services;

using System.Text;
using System.Text.Json;
using Jarvis.Sharp.Security;
using k8s;
using k8s.Models;

public record PodDiagnosticsResult(
    string Namespace,
    string Pod,
    bool Success,
    string StatusPhase,
    string Logs,
    int TotalRestarts = 0,
    string? ContainerStatesSummary = null
);

public record KubernetesEventEntry(
    string Type,
    string Reason,
    string InvolvedObject,
    string Message,
    int Count,
    DateTimeOffset? LastTimestamp
);

public record WorkloadStatusResult(
    string Namespace,
    string Kind,
    string Name,
    bool Found,
    int DesiredReplicas,
    int ReadyReplicas,
    int AvailableReplicas,
    string ConditionsSummary,
    string? Error = null
);

public record RestartDeploymentResult(
    string Namespace,
    string Deployment,
    bool Restarted,
    string Message
);

public interface IKubernetesDiagnostics
{
    Task<PodDiagnosticsResult> GetPodDiagnosticsAsync(
        string ns,
        string pod,
        int tailLines = 80,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<KubernetesEventEntry>> ListNamespaceEventsAsync(
        string ns,
        string? involvedObjectName = null,
        int limit = 30,
        CancellationToken cancellationToken = default);

    Task<WorkloadStatusResult> GetWorkloadStatusAsync(
        string ns,
        string workloadName,
        string kind = "Deployment",
        CancellationToken cancellationToken = default);

    Task<RestartDeploymentResult> RestartDeploymentAsync(
        string ns,
        string deployment,
        CancellationToken cancellationToken = default);
}

public class KubernetesDiagnostics(IKubernetes k8sClient) : IKubernetesDiagnostics
{
    public async Task<PodDiagnosticsResult> GetPodDiagnosticsAsync(
        string ns,
        string pod,
        int tailLines = 80,
        CancellationToken cancellationToken = default)
    {
        var cleanNs = InputSanitizer.ValidateNamespace(ns);
        var cleanPod = InputSanitizer.ValidateK8sIdentifier(pod, "pod");
        var safeTail = Math.Clamp(tailLines, 1, 500);

        try
        {
            var podObj = await k8sClient.CoreV1.ReadNamespacedPodAsync(cleanPod, cleanNs, cancellationToken: cancellationToken);
            var phase = podObj.Status?.Phase ?? "Unknown";

            var totalRestarts = 0;
            var stateBuilder = new StringBuilder();
            var allStatuses = (podObj.Status?.InitContainerStatuses ?? [])
                .Concat(podObj.Status?.ContainerStatuses ?? []);
            foreach (var cs in allStatuses)
            {
                    totalRestarts += cs.RestartCount;
                    var stateDesc = cs.State?.Waiting != null
                        ? $"Waiting({cs.State.Waiting.Reason})"
                        : cs.State?.Terminated != null
                            ? $"Terminated({cs.State.Terminated.Reason}, exit={cs.State.Terminated.ExitCode})"
                            : cs.State?.Running != null
                                ? "Running"
                                : "Unknown";

                    if (cs.LastState?.Terminated != null)
                    {
                        stateDesc += $" [last={cs.LastState.Terminated.Reason}, exit={cs.LastState.Terminated.ExitCode}]";
                    }

                    if (stateBuilder.Length > 0) stateBuilder.Append("; ");
                    stateBuilder.Append($"{cs.Name}: {stateDesc} (restarts={cs.RestartCount}, ready={cs.Ready})");
            }

            string logs;
            try
            {
                using var logStream = await k8sClient.CoreV1.ReadNamespacedPodLogAsync(
                    cleanPod,
                    cleanNs,
                    tailLines: safeTail,
                    cancellationToken: cancellationToken);

                using var reader = new StreamReader(logStream);
                logs = await reader.ReadToEndAsync(cancellationToken);
            }
            catch (Exception logEx)
            {
                logs = $"[Unable to retrieve pod logs: {logEx.Message}]";
            }

            return new PodDiagnosticsResult(
                cleanNs,
                cleanPod,
                true,
                phase,
                logs.Trim(),
                totalRestarts,
                stateBuilder.Length > 0 ? stateBuilder.ToString() : null);
        }
        catch (Exception ex)
        {
            return new PodDiagnosticsResult(cleanNs, cleanPod, false, "Error", ex.Message);
        }
    }

    public async Task<IReadOnlyList<KubernetesEventEntry>> ListNamespaceEventsAsync(
        string ns,
        string? involvedObjectName = null,
        int limit = 30,
        CancellationToken cancellationToken = default)
    {
        var cleanNs = InputSanitizer.ValidateNamespace(ns);
        string? cleanObj = !string.IsNullOrWhiteSpace(involvedObjectName)
            ? InputSanitizer.ValidateK8sIdentifier(involvedObjectName, "involvedObject")
            : null;
        var safeLimit = Math.Clamp(limit, 1, 200);

        try
        {
            var eventList = await k8sClient.CoreV1.ListNamespacedEventAsync(
                cleanNs,
                cancellationToken: cancellationToken);

            var items = eventList.Items ?? Array.Empty<Corev1Event>();
            var filtered = items
                .Where(e => cleanObj == null ||
                            (e.InvolvedObject?.Name?.Contains(cleanObj, StringComparison.OrdinalIgnoreCase) ?? false))
                .Select(e =>
                {
                    DateTimeOffset? ts = e.Series?.LastObservedTime.HasValue == true
                        ? new DateTimeOffset(DateTime.SpecifyKind(e.Series.LastObservedTime.Value, DateTimeKind.Utc))
                        : e.LastTimestamp.HasValue
                            ? new DateTimeOffset(DateTime.SpecifyKind(e.LastTimestamp.Value, DateTimeKind.Utc))
                            : e.EventTime.HasValue
                                ? new DateTimeOffset(DateTime.SpecifyKind(e.EventTime.Value, DateTimeKind.Utc))
                                : null;
                    var objRef = $"{e.InvolvedObject?.Kind}/{e.InvolvedObject?.Name}";
                    return new KubernetesEventEntry(
                        e.Type ?? "Normal",
                        e.Reason ?? "Unknown",
                        objRef,
                        (e.Message ?? string.Empty).Trim(),
                        e.Count ?? 1,
                        ts);
                })
                .OrderByDescending(e => e.LastTimestamp ?? DateTimeOffset.MinValue)
                .Take(safeLimit)
                .ToList()
                .AsReadOnly();

            return filtered;
        }
        catch (Exception ex)
        {
            return new[]
            {
                new KubernetesEventEntry("Warning", "DiagnosticsError", $"Namespace/{cleanNs}", ex.Message, 1, DateTimeOffset.UtcNow)
            };
        }
    }

    public async Task<WorkloadStatusResult> GetWorkloadStatusAsync(
        string ns,
        string workloadName,
        string kind = "Deployment",
        CancellationToken cancellationToken = default)
    {
        var cleanNs = InputSanitizer.ValidateNamespace(ns);
        var cleanName = InputSanitizer.ValidateK8sIdentifier(workloadName, "workloadName");
        var normalizedKind = string.IsNullOrWhiteSpace(kind) ? "Deployment" : kind.Trim();

        try
        {
            if (normalizedKind.Equals("StatefulSet", StringComparison.OrdinalIgnoreCase))
            {
                var sts = await k8sClient.AppsV1.ReadNamespacedStatefulSetAsync(cleanName, cleanNs, cancellationToken: cancellationToken);
                var desired = sts.Spec?.Replicas ?? 0;
                var ready = sts.Status?.ReadyReplicas ?? 0;
                var avail = sts.Status?.AvailableReplicas ?? ready;
                return new WorkloadStatusResult(cleanNs, "StatefulSet", cleanName, true, desired, ready, avail, $"Ready {ready}/{desired}");
            }

            if (normalizedKind.Equals("DaemonSet", StringComparison.OrdinalIgnoreCase))
            {
                var ds = await k8sClient.AppsV1.ReadNamespacedDaemonSetAsync(cleanName, cleanNs, cancellationToken: cancellationToken);
                var desired = ds.Status?.DesiredNumberScheduled ?? 0;
                var ready = ds.Status?.NumberReady ?? 0;
                var avail = ds.Status?.NumberAvailable ?? 0;
                return new WorkloadStatusResult(cleanNs, "DaemonSet", cleanName, true, desired, ready, avail, $"Ready {ready}/{desired}");
            }

            var deploy = await k8sClient.AppsV1.ReadNamespacedDeploymentAsync(cleanName, cleanNs, cancellationToken: cancellationToken);
            var desiredReplicas = deploy.Spec?.Replicas ?? 0;
            var readyReplicas = deploy.Status?.ReadyReplicas ?? 0;
            var availableReplicas = deploy.Status?.AvailableReplicas ?? 0;
            var conditions = deploy.Status?.Conditions != null
                ? string.Join("; ", deploy.Status.Conditions.Select(c => $"{c.Type}={c.Status}({c.Reason})"))
                : $"Ready {readyReplicas}/{desiredReplicas}";

            return new WorkloadStatusResult(
                cleanNs,
                "Deployment",
                cleanName,
                true,
                desiredReplicas,
                readyReplicas,
                availableReplicas,
                conditions);
        }
        catch (Exception ex)
        {
            return new WorkloadStatusResult(cleanNs, normalizedKind, cleanName, false, 0, 0, 0, "Lookup failed", ex.Message);
        }
    }

    public async Task<RestartDeploymentResult> RestartDeploymentAsync(
        string ns,
        string deployment,
        CancellationToken cancellationToken = default)
    {
        var cleanNs = InputSanitizer.ValidateNamespace(ns);
        var cleanDeploy = InputSanitizer.ValidateK8sIdentifier(deployment, "deployment");

        try
        {
            var patchJson = JsonSerializer.Serialize(new
            {
                spec = new
                {
                    template = new
                    {
                        metadata = new
                        {
                            annotations = new Dictionary<string, string>
                            {
                                ["kubectl.kubernetes.io/restartedAt"] = DateTimeOffset.UtcNow.ToString("o")
                            }
                        }
                    }
                }
            });

            var patch = new V1Patch(patchJson, V1Patch.PatchType.MergePatch);
            await k8sClient.AppsV1.PatchNamespacedDeploymentAsync(patch, cleanDeploy, cleanNs, cancellationToken: cancellationToken);

            return new RestartDeploymentResult(cleanNs, cleanDeploy, true, $"Successfully patched rollout restart on deployment/{cleanDeploy}");
        }
        catch (Exception ex)
        {
            return new RestartDeploymentResult(cleanNs, cleanDeploy, false, $"Failed to rollout restart deployment: {ex.Message}");
        }
    }
}
