namespace Jarvis.Sharp.Harness;

using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Jarvis.Sharp.Alerts;
using Jarvis.Sharp.Mcp;
using Jarvis.Sharp.State;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

public interface IAlertTriageHarness
{
    Task<TriageProposal> AnalyzeAlertAsync(
        ExtractedAlertContext alertContext,
        GrafanaAlertItem? rawAlert = null,
        CancellationToken cancellationToken = default);

    Task<TriageProposal> RefineProposalAsync(
        IncidentRecord incident,
        string adminInstruction,
        string? threadHistoryContext = null,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Embedded MCP-client agentic triage harness. Connects to Jarvis.Sharp's MCP server via loopback MCP transport,
/// restricts autonomous tool execution strictly to read-only diagnostic tools, and emits structured HITL proposals.
/// </summary>
public sealed class AlertTriageHarness : IAlertTriageHarness
{
    public const int DefaultMaxToolTurns = 5;

    private const string DefaultGeminiModel = "gemini-3.5-flash-lite";
    private static readonly string[] FallbackGeminiModels =
    [
        "gemini-3.5-flash-lite",
        "gemini-3-flash-preview",
        "gemini-3.1-flash-lite"
    ];

    private static readonly HashSet<string> AllowedProposedMutatingTools =
    [
        with(StringComparer.Ordinal),
        "restart_deployment",
        "trigger_media_sync"
    ];

    private const string TriageSystemInstruction = """
        You are Jarvis, an autonomous Kubernetes & Homelab SRE triage harness operating over the Model Context Protocol (MCP).
        Your job:
        1. Investigate incoming Grafana alerts by calling ONLY the provided read-only diagnostic tools (`get_pod_diagnostics`, `list_namespace_events`, `get_workload_status`, `query_loki_logs`, `query_plex_library`, `read_slack_thread`).
        2. NEVER claim to have executed a mutating action; cluster mutations require explicit human admin approval in #homelab-alerts.
        3. Once you have sufficient diagnostic evidence, output ONLY a valid JSON object matching this exact schema:
        {
          "summary": "Concise 1-2 sentence Slack mrkdwn summary of what is happening",
          "root_cause": "Technical root cause backed by observed logs, events, or container states",
          "severity": "critical|high|warning|info",
          "confidence": "high|medium|low",
          "observe_only": false,
          "proposed_actions": [
            {
              "tool_name": "restart_deployment",
              "label": "Restart deployment/<name>",
              "arguments": { "namespace": "<ns>", "deployment": "<name>" },
              "rationale": "Why this specific action resolves the root cause",
              "risk_level": "low|medium|high"
            }
          ]
        }
        If no automated mutation is appropriate (e.g. failed login attempts, external upstream outage, or alert already self-healed), set "observe_only": true and "proposed_actions": [].
        """;

    private readonly IMcpClientFactory _mcpClientFactory;
    private readonly HttpClient _httpClient;
    private readonly ILogger<AlertTriageHarness> _logger;
    private readonly string? _geminiApiKey;
    private readonly string _geminiModel;
    private readonly int _maxToolTurns;

    public AlertTriageHarness(
        IMcpClientFactory mcpClientFactory,
        HttpClient httpClient,
        ILogger<AlertTriageHarness> logger,
        string? geminiApiKey = null,
        string? geminiModel = null,
        int maxToolTurns = DefaultMaxToolTurns)
    {
        _mcpClientFactory = mcpClientFactory;
        _httpClient = httpClient;
        _logger = logger;
        _geminiApiKey = (geminiApiKey ?? Environment.GetEnvironmentVariable("GEMINI_API_KEY"))?.Trim();
        var configuredModel = (geminiModel ?? Environment.GetEnvironmentVariable("GEMINI_MODEL") ?? DefaultGeminiModel).Trim();
        _geminiModel = string.IsNullOrWhiteSpace(configuredModel) ? DefaultGeminiModel : configuredModel;
        _maxToolTurns = Math.Clamp(maxToolTurns, 1, 10);
    }

    public async Task<TriageProposal> AnalyzeAlertAsync(
        ExtractedAlertContext alertContext,
        GrafanaAlertItem? rawAlert = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alertContext);

        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(TimeSpan.FromSeconds(45));

        await using var mcpSession = await _mcpClientFactory.CreateSessionAsync(budgetCts.Token);
        var allTools = await mcpSession.Client.ListToolsAsync(cancellationToken: budgetCts.Token);

        // Hard safety invariant: filter strictly to ReadOnlyHint == true and DestructiveHint != true
        var readOnlyTools = allTools
            .Where(t => t.ProtocolTool.Annotations?.ReadOnlyHint == true &&
                        t.ProtocolTool.Annotations?.DestructiveHint != true)
            .ToDictionary(t => t.Name, t => t, StringComparer.Ordinal);

        var trace = new List<string>();

        if (string.IsNullOrWhiteSpace(_geminiApiKey))
        {
            return await RunDeterministicMcpFallbackAsync(mcpSession.Client, readOnlyTools, alertContext, trace, budgetCts.Token);
        }

        var initialPrompt = BuildAlertInvestigationPrompt(alertContext, rawAlert);
        var geminiProposal = await RunGeminiMcpLoopAsync(
            mcpSession.Client,
            readOnlyTools,
            initialPrompt,
            alertContext,
            trace,
            budgetCts.Token);

        return geminiProposal ?? await RunDeterministicMcpFallbackAsync(mcpSession.Client, readOnlyTools, alertContext, trace, budgetCts.Token);
    }

    public async Task<TriageProposal> RefineProposalAsync(
        IncidentRecord incident,
        string adminInstruction,
        string? threadHistoryContext = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(incident);

        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(TimeSpan.FromSeconds(45));

        await using var mcpSession = await _mcpClientFactory.CreateSessionAsync(budgetCts.Token);
        var allTools = await mcpSession.Client.ListToolsAsync(cancellationToken: budgetCts.Token);

        var readOnlyTools = allTools
            .Where(t => t.ProtocolTool.Annotations?.ReadOnlyHint == true &&
                        t.ProtocolTool.Annotations?.DestructiveHint != true)
            .ToDictionary(t => t.Name, t => t, StringComparer.Ordinal);

        var trace = new List<string>(incident.DiagnosticTrace);
        var syntheticContext = new ExtractedAlertContext(
            incident.Fingerprint,
            incident.AlertTitle,
            incident.Severity,
            "refinement",
            incident.Namespace,
            incident.Deployment,
            incident.Pod,
            incident.Container,
            incident.AlertSummary,
            incident.AlertDescription,
            incident.DashboardUrl,
            incident.PanelUrl);

        var promptBuilder = new StringBuilder();
        promptBuilder.AppendLine($"Existing Incident ID: {incident.IncidentId}");
        promptBuilder.AppendLine($"Alert: {incident.AlertTitle} (severity={incident.Severity}, namespace={incident.Namespace}, deployment={incident.Deployment}, pod={incident.Pod})");
        promptBuilder.AppendLine($"Previous Analysis:\n{incident.RootCauseAnalysis}");
        if (!string.IsNullOrWhiteSpace(threadHistoryContext))
        {
            promptBuilder.AppendLine($"\nSlack Thread History:\n{threadHistoryContext}");
        }
        promptBuilder.AppendLine($"\nHomelab Admin Follow-Up Instruction:\n{adminInstruction}");
        promptBuilder.AppendLine("\nRun any additional read-only MCP diagnostic tools needed and return an updated JSON TriageProposal.");

        if (!string.IsNullOrWhiteSpace(_geminiApiKey))
        {
            var revised = await RunGeminiMcpLoopAsync(
                mcpSession.Client,
                readOnlyTools,
                promptBuilder.ToString(),
                syntheticContext,
                trace,
                budgetCts.Token);
            if (revised != null)
            {
                return revised;
            }
        }

        return await RunDeterministicMcpFallbackAsync(mcpSession.Client, readOnlyTools, syntheticContext, trace, budgetCts.Token);
    }

    private async Task<TriageProposal?> RunGeminiMcpLoopAsync(
        McpClient mcpClient,
        IReadOnlyDictionary<string, McpClientTool> readOnlyTools,
        string userPrompt,
        ExtractedAlertContext alertContext,
        List<string> trace,
        CancellationToken cancellationToken)
    {
        var functionDeclarations = readOnlyTools.Values
            .Select(BuildGeminiFunctionDeclaration)
            .ToArray();

        var contents = new List<object>
        {
            new
            {
                role = "user",
                parts = new object[] { new { text = userPrompt } }
            }
        };

        for (var turn = 0; turn < _maxToolTurns; turn++)
        {
            var requestPayload = new
            {
                systemInstruction = new
                {
                    parts = new[] { new { text = TriageSystemInstruction } }
                },
                tools = functionDeclarations.Length > 0
                    ? new[] { new { functionDeclarations } }
                    : null,
                contents
            };

            var responseDoc = await CallGeminiWithFallbackAsync(requestPayload, cancellationToken);
            if (responseDoc == null)
            {
                return null;
            }

            using (responseDoc)
            {
                if (!TryExtractFirstCandidateParts(responseDoc.RootElement, out var partsElement))
                {
                    return null;
                }

                var functionCalls = new List<(string Name, Dictionary<string, object?> Args, JsonElement RawPart)>();
                var textBuilder = new StringBuilder();
                var modelPartsPreserved = new List<JsonElement>();

                foreach (var part in partsElement.EnumerateArray())
                {
                    modelPartsPreserved.Add(part.Clone());
                    if (part.TryGetProperty("functionCall", out var fnCall) &&
                        fnCall.TryGetProperty("name", out var nameElem))
                    {
                        var fnName = nameElem.GetString() ?? string.Empty;
                        var argsDict = new Dictionary<string, object?>(StringComparer.Ordinal);
                        if (fnCall.TryGetProperty("args", out var argsElem) && argsElem.ValueKind == JsonValueKind.Object)
                        {
                            foreach (var prop in argsElem.EnumerateObject())
                            {
                                argsDict[prop.Name] = ConvertJsonElementToPrimitive(prop.Value);
                            }
                        }
                        functionCalls.Add((fnName, argsDict, part.Clone()));
                    }
                    else if (part.TryGetProperty("text", out var textElem))
                    {
                        var chunk = textElem.GetString();
                        if (!string.IsNullOrWhiteSpace(chunk))
                        {
                            if (textBuilder.Length > 0) textBuilder.AppendLine();
                            textBuilder.Append(chunk);
                        }
                    }
                }

                if (functionCalls.Count == 0)
                {
                    var finalText = textBuilder.ToString().Trim();
                    if (string.IsNullOrWhiteSpace(finalText))
                    {
                        return null;
                    }

                    return ParseTriageProposalFromModelText(finalText, alertContext, trace);
                }

                // Append model's functionCall turn
                contents.Add(new
                {
                    role = "model",
                    parts = modelPartsPreserved
                });

                // Execute each requested tool ONLY if it is in the readOnlyTools allowlist
                var functionResponseParts = new List<object>();
                foreach (var (toolName, args, _) in functionCalls)
                {
                    string toolOutput;
                    if (!readOnlyTools.ContainsKey(toolName))
                    {
                        toolOutput = JsonSerializer.Serialize(new
                        {
                            error = $"Tool '{toolName}' is not permitted during autonomous read-only triage. Propose mutating tools in final proposed_actions instead."
                        });
                        trace.Add($"blocked:{toolName} (non-read-only tool blocked by harness)");
                        _logger.LogWarning("Blocked non-read-only tool call '{ToolName}' during autonomous alert triage.", toolName);
                    }
                    else
                    {
                        toolOutput = await InvokeMcpToolSafeAsync(mcpClient, toolName, args, trace, cancellationToken);
                    }

                    functionResponseParts.Add(new
                    {
                        functionResponse = new
                        {
                            name = toolName,
                            response = new
                            {
                                content = toolOutput
                            }
                        }
                    });
                }

                contents.Add(new
                {
                    role = "user",
                    parts = functionResponseParts
                });
            }
        }

        // Max tool turns reached: ask Gemini once more without tools to synthesize final JSON proposal
        contents.Add(new
        {
            role = "user",
            parts = new object[]
            {
                new { text = "Tool budget reached. Based on the collected diagnostic outputs above, emit the final JSON TriageProposal now." }
            }
        });

        using var finalDoc = await CallGeminiWithFallbackAsync(new
        {
            systemInstruction = new { parts = new[] { new { text = TriageSystemInstruction } } },
            contents
        }, cancellationToken);

        if (finalDoc != null && TryExtractFirstCandidateParts(finalDoc.RootElement, out var finalParts))
        {
            var sb = new StringBuilder();
            foreach (var p in finalParts.EnumerateArray())
            {
                if (p.TryGetProperty("text", out var te) && !string.IsNullOrWhiteSpace(te.GetString()))
                {
                    sb.AppendLine(te.GetString());
                }
            }
            if (sb.Length > 0)
            {
                return ParseTriageProposalFromModelText(sb.ToString().Trim(), alertContext, trace);
            }
        }

        return null;
    }

    private async Task<TriageProposal> RunDeterministicMcpFallbackAsync(
        McpClient mcpClient,
        IReadOnlyDictionary<string, McpClientTool> readOnlyTools,
        ExtractedAlertContext alertContext,
        List<string> trace,
        CancellationToken cancellationToken)
    {
        string? podDiagSummary = null;
        if (!alertContext.IsNamespaceAllowed)
        {
            trace.Add($"skipped:namespace '{alertContext.Namespace}' is not in the allowed homelab namespace list.");
            return new TriageProposal(
                Summary: $"Grafana reported *{alertContext.AlertTitle}* (`{alertContext.Severity}`) in unsupported namespace `{alertContext.Namespace}`: {alertContext.Summary}",
                RootCause: $"Namespace `{alertContext.Namespace}` is not in the allowed homelab namespace list; targeted diagnostics and automated remediation were suppressed. Alert description: {alertContext.Description}",
                Severity: alertContext.Severity,
                Confidence: "low",
                DiagnosticTrace: trace.AsReadOnly(),
                ProposedActions: [],
                ObserveOnly: true);
        }

        if (!string.IsNullOrWhiteSpace(alertContext.Pod) && readOnlyTools.ContainsKey("get_pod_diagnostics"))
        {
            podDiagSummary = await InvokeMcpToolSafeAsync(
                mcpClient,
                "get_pod_diagnostics",
                new Dictionary<string, object?>
                {
                    ["namespace"] = alertContext.Namespace,
                    ["pod"] = alertContext.Pod,
                    ["tailLines"] = 60
                },
                trace,
                cancellationToken);
        }

        if (readOnlyTools.ContainsKey("list_namespace_events"))
        {
            await InvokeMcpToolSafeAsync(
                mcpClient,
                "list_namespace_events",
                new Dictionary<string, object?>
                {
                    ["namespace"] = alertContext.Namespace,
                    ["involvedObjectName"] = !string.IsNullOrWhiteSpace(alertContext.Pod) ? alertContext.Pod : alertContext.Deployment,
                    ["limit"] = 15
                },
                trace,
                cancellationToken);
        }

        if (!string.IsNullOrWhiteSpace(alertContext.Deployment) && readOnlyTools.ContainsKey("get_workload_status"))
        {
            await InvokeMcpToolSafeAsync(
                mcpClient,
                "get_workload_status",
                new Dictionary<string, object?>
                {
                    ["namespace"] = alertContext.Namespace,
                    ["workloadName"] = alertContext.Deployment,
                    ["kind"] = "Deployment"
                },
                trace,
                cancellationToken);
        }

        var isSecurityAlert = string.Equals(alertContext.Category, "security", StringComparison.OrdinalIgnoreCase) ||
                              alertContext.AlertTitle.Contains("Authentication", StringComparison.OrdinalIgnoreCase);

        var actions = new List<ProposedRemediationAction>();
        if (!isSecurityAlert && !string.IsNullOrWhiteSpace(alertContext.Deployment))
        {
            actions.Add(new ProposedRemediationAction(
                ToolName: "restart_deployment",
                Label: $"Restart deployment/{alertContext.Deployment}",
                Arguments: new Dictionary<string, string>
                {
                    ["namespace"] = alertContext.Namespace,
                    ["deployment"] = alertContext.Deployment
                },
                Rationale: $"Perform a controlled rollout restart of `{alertContext.Namespace}/{alertContext.Deployment}` if the workload remains unhealthy.",
                RiskLevel: "medium"));
        }

        var rootCause = !string.IsNullOrWhiteSpace(podDiagSummary)
            ? $"Collected live MCP diagnostics for `{alertContext.Namespace}/{(string.IsNullOrWhiteSpace(alertContext.Pod) ? alertContext.Deployment : alertContext.Pod)}`. Alert description: {alertContext.Description}"
            : alertContext.Description;

        return new TriageProposal(
            Summary: $"Grafana reported *{alertContext.AlertTitle}* (`{alertContext.Severity}`) in namespace `{alertContext.Namespace}`: {alertContext.Summary}",
            RootCause: rootCause,
            Severity: alertContext.Severity,
            Confidence: "medium",
            DiagnosticTrace: trace.AsReadOnly(),
            ProposedActions: actions.AsReadOnly(),
            ObserveOnly: actions.Count == 0);
    }

    private static async Task<string> InvokeMcpToolSafeAsync(
        McpClient mcpClient,
        string toolName,
        Dictionary<string, object?> args,
        List<string> trace,
        CancellationToken cancellationToken)
    {
        var argsPreview = string.Join(", ", args.Where(kv => kv.Value != null).Select(kv => $"{kv.Key}={kv.Value}"));
        try
        {
            var callResult = await mcpClient.CallToolAsync(toolName, args, cancellationToken: cancellationToken);
            var text = ExtractCallToolText(callResult);
            var preview = text.Length > 180 ? text[..180] + "..." : text;
            trace.Add($"{toolName}({argsPreview}) -> {preview}");
            return text;
        }
        catch (Exception ex)
        {
            var err = JsonSerializer.Serialize(new { tool = toolName, error = ex.Message });
            trace.Add($"{toolName}({argsPreview}) -> ERROR: {ex.Message}");
            return err;
        }
    }

    public static string ExtractCallToolText(CallToolResult result)
    {
        if (result.Content == null || result.Content.Count == 0)
        {
            return "{}";
        }

        var sb = new StringBuilder();
        foreach (var block in result.Content)
        {
            if (block is TextContentBlock textBlock && !string.IsNullOrWhiteSpace(textBlock.Text))
            {
                if (sb.Length > 0) sb.AppendLine();
                sb.Append(textBlock.Text);
            }
        }

        return sb.Length > 0 ? sb.ToString() : "{}";
    }

    private async Task<JsonDocument?> CallGeminiWithFallbackAsync(object payload, CancellationToken cancellationToken)
    {
        var models = new List<string> { _geminiModel };
        foreach (var fb in FallbackGeminiModels)
        {
            if (!models.Contains(fb, StringComparer.OrdinalIgnoreCase))
            {
                models.Add(fb);
            }
        }

        foreach (var model in models)
        {
            var endpoint = $"https://generativelanguage.googleapis.com/v1beta/models/{Uri.EscapeDataString(model)}:generateContent";
            try
            {
                using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                attemptCts.CancelAfter(TimeSpan.FromSeconds(20));

                using var request = new HttpRequestMessage(HttpMethod.Post, endpoint);
                request.Headers.Add("x-goog-api-key", _geminiApiKey);
                request.Content = JsonContent.Create(payload);

                using var response = await _httpClient.SendAsync(request, attemptCts.Token);
                var body = await response.Content.ReadAsStringAsync(attemptCts.Token);

                if (!response.IsSuccessStatusCode)
                {
                    _logger.LogWarning("Gemini triage model '{Model}' returned HTTP {Status}: {Body}", model, (int)response.StatusCode, body);
                    if (response.StatusCode is System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden)
                    {
                        return null;
                    }
                    continue;
                }

                return JsonDocument.Parse(body);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return null;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Gemini triage call failed on model '{Model}'; trying next fallback.", model);
            }
        }

        return null;
    }

    private static bool TryExtractFirstCandidateParts(JsonElement root, out JsonElement parts)
    {
        parts = default;
        if (root.TryGetProperty("candidates", out var candidates) &&
            candidates.ValueKind == JsonValueKind.Array &&
            candidates.GetArrayLength() > 0 &&
            candidates[0].TryGetProperty("content", out var content) &&
            content.TryGetProperty("parts", out var p) &&
            p.ValueKind == JsonValueKind.Array)
        {
            parts = p;
            return true;
        }
        return false;
    }

    private static object BuildGeminiFunctionDeclaration(McpClientTool tool)
    {
        var schema = SanitizeSchemaForGemini(tool.JsonSchema);
        return new
        {
            name = tool.Name,
            description = string.IsNullOrWhiteSpace(tool.Description) ? tool.Name : tool.Description,
            parameters = schema
        };
    }

    private static Dictionary<string, object?> SanitizeSchemaForGemini(JsonElement schema)
    {
        var result = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (schema.ValueKind != JsonValueKind.Object)
        {
            result["type"] = "OBJECT";
            return result;
        }

        foreach (var prop in schema.EnumerateObject())
        {
            if (prop.Name is "$schema" or "additionalProperties" or "default")
            {
                continue;
            }

            if (prop.Name == "type")
            {
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    result["type"] = prop.Value.GetString()!.ToUpperInvariant();
                }
                else if (prop.Value.ValueKind == JsonValueKind.Array)
                {
                    var nonNull = prop.Value.EnumerateArray()
                        .Select(e => e.GetString())
                        .FirstOrDefault(s => !string.IsNullOrEmpty(s) && !string.Equals(s, "null", StringComparison.OrdinalIgnoreCase))
                        ?? "string";
                    result["type"] = nonNull.ToUpperInvariant();
                }
            }
            else if (prop.Name == "properties" && prop.Value.ValueKind == JsonValueKind.Object)
            {
                var propsDict = new Dictionary<string, object?>(StringComparer.Ordinal);
                foreach (var child in prop.Value.EnumerateObject())
                {
                    propsDict[child.Name] = SanitizeSchemaForGemini(child.Value);
                }
                result["properties"] = propsDict;
            }
            else if (prop.Name == "required" && prop.Value.ValueKind == JsonValueKind.Array)
            {
                result["required"] = prop.Value.EnumerateArray()
                    .Where(e => e.ValueKind == JsonValueKind.String)
                    .Select(e => e.GetString()!)
                    .ToArray();
            }
            else if (prop.Name == "description" && prop.Value.ValueKind == JsonValueKind.String)
            {
                result["description"] = prop.Value.GetString();
            }
            else if (prop.Name == "items" && prop.Value.ValueKind == JsonValueKind.Object)
            {
                result["items"] = SanitizeSchemaForGemini(prop.Value);
            }
        }

        if (!result.ContainsKey("type"))
        {
            result["type"] = "OBJECT";
        }

        return result;
    }

    private static object? ConvertJsonElementToPrimitive(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString(),
        JsonValueKind.Number => element.TryGetInt32(out var i) ? i : element.TryGetInt64(out var l) ? l : element.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null => null,
        _ => element.GetRawText()
    };

    public static TriageProposal ParseTriageProposalFromModelText(
        string rawModelText,
        ExtractedAlertContext alertContext,
        IReadOnlyList<string> diagnosticTrace)
    {
        var cleaned = StripMarkdownCodeFences(rawModelText);
        try
        {
            using var doc = JsonDocument.Parse(cleaned);
            var root = doc.RootElement;

            var summary = root.TryGetProperty("summary", out var s) && s.ValueKind == JsonValueKind.String
                ? s.GetString() ?? alertContext.Summary
                : alertContext.Summary;
            var rootCause = root.TryGetProperty("root_cause", out var rc) && rc.ValueKind == JsonValueKind.String
                ? rc.GetString() ?? summary
                : summary;
            var severity = root.TryGetProperty("severity", out var sev) && sev.ValueKind == JsonValueKind.String
                ? sev.GetString() ?? alertContext.Severity
                : alertContext.Severity;
            var confidence = root.TryGetProperty("confidence", out var conf) && conf.ValueKind == JsonValueKind.String
                ? conf.GetString() ?? "medium"
                : "medium";
            var observeOnly = root.TryGetProperty("observe_only", out var obs) && obs.ValueKind == JsonValueKind.True;

            var actions = new List<ProposedRemediationAction>();
            if (root.TryGetProperty("proposed_actions", out var pa) && pa.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in pa.EnumerateArray())
                {
                    var toolName = item.TryGetProperty("tool_name", out var tn) ? tn.GetString()?.Trim() : null;
                    if (string.IsNullOrWhiteSpace(toolName) || !AllowedProposedMutatingTools.Contains(toolName))
                    {
                        continue;
                    }

                    var label = item.TryGetProperty("label", out var lbl) && !string.IsNullOrWhiteSpace(lbl.GetString())
                        ? lbl.GetString()!.Trim()
                        : $"Execute {toolName}";
                    var rationale = item.TryGetProperty("rationale", out var rat) && !string.IsNullOrWhiteSpace(rat.GetString())
                        ? rat.GetString()!.Trim()
                        : "Recommended by Jarvis MCP triage.";
                    var risk = item.TryGetProperty("risk_level", out var rl) && !string.IsNullOrWhiteSpace(rl.GetString())
                        ? rl.GetString()!.Trim()
                        : "medium";

                    var argsDict = new Dictionary<string, string>(StringComparer.Ordinal);
                    if (item.TryGetProperty("arguments", out var argsElem) && argsElem.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var argProp in argsElem.EnumerateObject())
                        {
                            var strVal = argProp.Value.ValueKind == JsonValueKind.String
                                ? argProp.Value.GetString()
                                : argProp.Value.GetRawText();
                            if (!string.IsNullOrWhiteSpace(strVal))
                            {
                                argsDict[argProp.Name] = strVal;
                            }
                        }
                    }

                    actions.Add(new ProposedRemediationAction(toolName, label, argsDict, rationale, risk));
                }
            }

            return new TriageProposal(
                Summary: summary,
                RootCause: rootCause,
                Severity: severity,
                Confidence: confidence,
                DiagnosticTrace: diagnosticTrace,
                ProposedActions: actions.AsReadOnly(),
                ObserveOnly: observeOnly || actions.Count == 0);
        }
        catch
        {
            // Safe fallback when model returns prose or malformed JSON: never synthesize a mutating restart proposal
            return new TriageProposal(
                Summary: rawModelText.Trim(),
                RootCause: alertContext.Description,
                Severity: alertContext.Severity,
                Confidence: "low",
                DiagnosticTrace: diagnosticTrace,
                ProposedActions: [],
                ObserveOnly: true);
        }
    }

    private static string StripMarkdownCodeFences(string text)
    {
        var trimmed = text.Trim();
        if (trimmed.StartsWith("```", StringComparison.Ordinal))
        {
            var firstNewline = trimmed.IndexOf('\n');
            if (firstNewline > 0)
            {
                trimmed = trimmed[(firstNewline + 1)..];
            }
            var lastFence = trimmed.LastIndexOf("```", StringComparison.Ordinal);
            if (lastFence >= 0)
            {
                trimmed = trimmed[..lastFence];
            }
        }
        return trimmed.Trim();
    }

    private static string BuildAlertInvestigationPrompt(ExtractedAlertContext ctx, GrafanaAlertItem? rawAlert)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Firing Grafana Unified Alert received by Jarvis.Sharp:");
        sb.AppendLine($"- Alert Title: {ctx.AlertTitle}");
        sb.AppendLine($"- Fingerprint: {ctx.Fingerprint}");
        sb.AppendLine($"- Severity: {ctx.Severity}");
        sb.AppendLine($"- Category: {ctx.Category}");
        sb.AppendLine($"- Namespace: {ctx.Namespace}");
        if (!string.IsNullOrWhiteSpace(ctx.Deployment)) sb.AppendLine($"- Workload/Deployment: {ctx.Deployment}");
        if (!string.IsNullOrWhiteSpace(ctx.Pod)) sb.AppendLine($"- Pod: {ctx.Pod}");
        if (!string.IsNullOrWhiteSpace(ctx.Container)) sb.AppendLine($"- Container: {ctx.Container}");
        sb.AppendLine($"- Summary: {ctx.Summary}");
        sb.AppendLine($"- Description: {ctx.Description}");

        if (rawAlert?.Labels is { Count: > 0 })
        {
            sb.AppendLine("- Raw Labels: " + string.Join(", ", rawAlert.Labels.Select(kv => $"{kv.Key}={kv.Value}")));
        }
        if (rawAlert?.Values is { Count: > 0 })
        {
            sb.AppendLine("- Metric Values: " + string.Join(", ", rawAlert.Values.Select(kv => $"{kv.Key}={kv.Value.GetRawText()}")));
        }

        sb.AppendLine();
        sb.AppendLine("Investigate this alert using read-only MCP diagnostic tools (pod diagnostics, namespace events, workload status, or Loki LogQL query) and emit the JSON TriageProposal.");
        return sb.ToString();
    }
}
