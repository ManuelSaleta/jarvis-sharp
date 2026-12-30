namespace Jarvis.Sharp.Tests;

using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Jarvis.Sharp.Alerts;
using Jarvis.Sharp.Extensions;
using Jarvis.Sharp.Harness;
using Jarvis.Sharp.Mcp;
using Jarvis.Sharp.Security;
using Jarvis.Sharp.Services;
using Jarvis.Sharp.Slack;
using Jarvis.Sharp.State;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.Abstractions;
using ModelContextProtocol.Client;
using Simple.Sdk.Abstractions;
using Simple.Sdk.Models;
using Simple.Sdk.Slack;
using SlackNet.Blocks;
using SlackNet.Events;
using SlackNet.Interaction;
using Xunit;

public class McpAndHitlWorkflowTests
{
    [Fact]
    public async Task McpServer_LoopbackClient_ShouldSeparateReadOnlyAndDestructiveTools_AndServeResourcesAndPrompts()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJarvisSharp(includeHostedWorkers: false);
        services.Replace(ServiceDescriptor.Singleton<IKubernetesDiagnostics>(new RecordingK8sDiagnostics()));

        await using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IMcpClientFactory>();
        await using var session = await factory.CreateSessionAsync();

        var tools = await session.Client.ListToolsAsync();
        var toolMap = tools.ToDictionary(t => t.Name, t => t);

        // 6 read-only diagnostic tools
        string[] expectedReadOnly =
        [
            "query_loki_logs",
            "get_pod_diagnostics",
            "list_namespace_events",
            "get_workload_status",
            "read_slack_thread",
            "query_plex_library"
        ];

        foreach (var ro in expectedReadOnly)
        {
            toolMap.Should().ContainKey(ro, $"read-only MCP tool '{ro}' should be registered");
            toolMap[ro].ProtocolTool.Annotations?.ReadOnlyHint.Should().BeTrue();
            toolMap[ro].ProtocolTool.Annotations?.DestructiveHint.Should().NotBe(true);
        }

        // 2 mutating operational tools
        string[] expectedMutating = ["restart_deployment", "trigger_media_sync"];
        foreach (var mut in expectedMutating)
        {
            toolMap.Should().ContainKey(mut, $"mutating MCP tool '{mut}' should be registered");
            toolMap[mut].ProtocolTool.Annotations?.ReadOnlyHint.Should().BeFalse();
            toolMap[mut].ProtocolTool.Annotations?.DestructiveHint.Should().BeTrue();
        }

        // Invoke a read-only tool over MCP JSON-RPC
        var callResult = await session.Client.CallToolAsync(
            "get_pod_diagnostics",
            new Dictionary<string, object?>
            {
                ["namespace"] = "networking",
                ["pod"] = "cloudflared-abc12",
                ["tailLines"] = 40
            });

        var outputJson = AlertTriageHarness.ExtractCallToolText(callResult);
        outputJson.Should().Contain("\"status_phase\":\"Running\"");
        outputJson.Should().Contain("cloudflared-abc12");

        // Verify MCP resources and prompts
        var resources = await session.Client.ListResourcesAsync();
        resources.Should().Contain(r => r.Uri == "homelab://namespaces");
        resources.Should().Contain(r => r.Uri == "homelab://alerts/active");

        var nsResource = await session.Client.ReadResourceAsync("homelab://namespaces");
        nsResource.Contents.Should().NotBeEmpty();

        var prompts = await session.Client.ListPromptsAsync();
        prompts.Should().Contain(p => p.Name == "triage_grafana_alert");
    }

    [Fact]
    public async Task KestrelHost_ShouldProtectMcpAndGrafanaEndpointsWithBearerAuth_AndServeHealthProbes()
    {
        var origSecret = Environment.GetEnvironmentVariable("WEBHOOK_SECRET_TOKEN");
        var origGrafanaToken = Environment.GetEnvironmentVariable("GRAFANA_WEBHOOK_TOKEN");
        var origMcpToken = Environment.GetEnvironmentVariable("MCP_AUTH_TOKEN");
        try
        {
            const string secret = "kestrel-test-secret-token-32bytes";
            Environment.SetEnvironmentVariable("WEBHOOK_SECRET_TOKEN", secret);
            Environment.SetEnvironmentVariable("GRAFANA_WEBHOOK_TOKEN", null);
            Environment.SetEnvironmentVariable("MCP_AUTH_TOKEN", null);

            var builder = JarvisSharpHost.CreateBuilder(includeHostedWorkers: false);
            builder.WebHost.UseTestServer();

            await using var app = builder.Build();
            app.MapJarvisSharpEndpoints();
            await app.StartAsync();

            using var client = app.GetTestClient();

            // Health & Readiness probes
            var health = await client.GetAsync("/healthz");
            health.StatusCode.Should().Be(HttpStatusCode.OK);
            (await health.Content.ReadAsStringAsync()).Should().Be("ok\n");

            var ready = await client.GetAsync("/readyz");
            ready.StatusCode.Should().Be(HttpStatusCode.OK);

            // Unauthenticated /mcp rejected
            var unauthMcp = await client.PostAsync("/mcp", new StringContent("{}", Encoding.UTF8, "application/json"));
            unauthMcp.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

            // Authenticated Streamable HTTP MCP client over TestServer HttpClient
            var authedHttpClient = app.GetTestClient();
            authedHttpClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);
            var httpTransport = new HttpClientTransport(new HttpClientTransportOptions
            {
                Endpoint = new Uri(authedHttpClient.BaseAddress!, "/mcp"),
                TransportMode = HttpTransportMode.StreamableHttp
            }, authedHttpClient, ownsHttpClient: true);

            await using var mcpClient = await McpClient.CreateAsync(httpTransport);
            var remoteTools = await mcpClient.ListToolsAsync();
            remoteTools.Should().Contain(t => t.Name == "get_pod_diagnostics");
            remoteTools.Should().Contain(t => t.Name == "restart_deployment");

            // Unauthenticated Grafana webhook rejected
            var unauthWebhook = await client.PostAsync(
                "/api/v1/alerts/grafana",
                new StringContent("""{"status":"firing","alerts":[]}""", Encoding.UTF8, "application/json"));
            unauthWebhook.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

            // Authenticated Grafana webhook accepted (202)
            using var authedWebhookReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/alerts/grafana")
            {
                Content = new StringContent(
                    """{"status":"firing","alerts":[{"status":"firing","fingerprint":"fp-1","labels":{"alertname":"Cloudflare Tunnel Errors","namespace":"networking","container":"cloudflared"}}]}""",
                    Encoding.UTF8,
                    "application/json")
            };
            authedWebhookReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
            var acceptedWebhook = await client.SendAsync(authedWebhookReq);
            acceptedWebhook.StatusCode.Should().Be(HttpStatusCode.Accepted);
        }
        finally
        {
            Environment.SetEnvironmentVariable("WEBHOOK_SECRET_TOKEN", origSecret);
            Environment.SetEnvironmentVariable("GRAFANA_WEBHOOK_TOKEN", origGrafanaToken);
            Environment.SetEnvironmentVariable("MCP_AUTH_TOKEN", origMcpToken);
        }
    }

    [Fact]
    public async Task AlertTriageHarness_ShouldExecuteReadOnlyMcpTools_BlockMutatingTools_AndEmitStructuredProposal()
    {
        var k8sStub = new RecordingK8sDiagnostics();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJarvisSharp(includeHostedWorkers: false);
        services.Replace(ServiceDescriptor.Singleton<IKubernetesDiagnostics>(k8sStub));

        await using var provider = services.BuildServiceProvider();
        var mcpFactory = provider.GetRequiredService<IMcpClientFactory>();

        var callStep = 0;
        var geminiHandler = new StubSequenceHttpHandler(_ =>
        {
            callStep++;
            if (callStep == 1)
            {
                // Turn 1: Model requests read-only get_pod_diagnostics AND attempts forbidden mutating restart_deployment
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""
                    {
                      "candidates": [{
                        "content": {
                          "role": "model",
                          "parts": [
                            {
                              "functionCall": {
                                "name": "get_pod_diagnostics",
                                "args": { "namespace": "networking", "pod": "cloudflared-7b9d4-x9z12", "tailLines": 50 }
                              }
                            },
                            {
                              "functionCall": {
                                "name": "restart_deployment",
                                "args": { "namespace": "networking", "deployment": "cloudflared" }
                              }
                            }
                          ]
                        }
                      }]
                    }
                    """, Encoding.UTF8, "application/json")
                };
            }

            // Turn 2: Model synthesizes final JSON TriageProposal
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""
                {
                  "candidates": [{
                    "content": {
                      "role": "model",
                      "parts": [{
                        "text": "```json\n{\"summary\":\"Cloudflared edge tunnel lost QUIC control stream.\",\"root_cause\":\"Sustained QUIC stream timeout in cloudflared pod logs with 3 restarts.\",\"severity\":\"critical\",\"confidence\":\"high\",\"observe_only\":false,\"proposed_actions\":[{\"tool_name\":\"restart_deployment\",\"label\":\"Restart deployment/cloudflared\",\"arguments\":{\"namespace\":\"networking\",\"deployment\":\"cloudflared\"},\"rationale\":\"Re-establish clean Cloudflare edge connections.\",\"risk_level\":\"low\"}]}\n```"
                      }]
                    }
                  }]
                }
                """, Encoding.UTF8, "application/json")
            };
        });

        var harness = new AlertTriageHarness(
            mcpFactory,
            new HttpClient(geminiHandler),
            NullLogger<AlertTriageHarness>.Instance,
            geminiApiKey: "fake-gemini-api-key",
            geminiModel: "gemini-3.5-flash-lite");

        var alertItem = new GrafanaAlertItem
        {
            Status = "firing",
            Fingerprint = "fp-cloudflared-01",
            DashboardUrl = "https://grafana.homelab.test/d/logs",
            Labels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["alertname"] = "Cloudflare Tunnel Errors",
                ["severity"] = "critical",
                ["category"] = "ingress",
                ["namespace"] = "networking",
                ["pod"] = "cloudflared-7b9d4-x9z12",
                ["container"] = "cloudflared"
            },
            Annotations = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["summary"] = "Cloudflare Tunnel experiencing sustained ERR logs",
                ["description"] = "cloudflared logged 12 ERR events in 2m"
            }
        };

        var ctx = GrafanaAlertContextExtractor.Extract(alertItem);
        ctx.Namespace.Should().Be("networking");
        ctx.Deployment.Should().Be("cloudflared");
        ctx.Pod.Should().Be("cloudflared-7b9d4-x9z12");

        var proposal = await harness.AnalyzeAlertAsync(ctx, alertItem);

        // Verify read-only diagnostics ran via MCP, while mutating restart_deployment was NEVER executed!
        k8sStub.PodDiagnosticsCalls.Should().Be(1);
        k8sStub.RestartCalls.Should().Be(0);
        proposal.DiagnosticTrace.Should().Contain(t => t.StartsWith("get_pod_diagnostics(", StringComparison.Ordinal));
        proposal.DiagnosticTrace.Should().Contain(t => t.Contains("blocked:restart_deployment", StringComparison.Ordinal));

        proposal.ObserveOnly.Should().BeFalse();
        var proposedAction = proposal.ProposedActions.Should().ContainSingle().Subject;
        proposedAction.ToolName.Should().Be("restart_deployment");
        proposedAction.Arguments["namespace"].Should().Be("networking");
        proposedAction.Arguments["deployment"].Should().Be("cloudflared");
    }

    [Fact]
    public async Task EndToEndHitlFlow_ShouldPostProposalToHomelabAlerts_WaitForAdminInput_ExecuteViaMcpOnApproval_AndAutoResolve()
    {
        var tempIncidentFile = Path.Combine(Path.GetTempPath(), $"jarvis-incidents-{Guid.NewGuid():N}.json");
        try
        {
            var k8sStub = new RecordingK8sDiagnostics();
            var fakeSlack = new RecordingSimpleSlackProvider();
            var incidentStore = new IncidentStateStore(stateFilePath: tempIncidentFile);
            var channelRouter = new SlackChannelRouter(k => k == "SLACK_ALERTS_CHANNEL" ? "C_HOMELAB_ALERTS" : null);

            var services = new ServiceCollection();
            services.AddLogging();
            services.AddJarvisSharp(includeHostedWorkers: false);
            services.Replace(ServiceDescriptor.Singleton<IKubernetesDiagnostics>(k8sStub));
            services.Replace(ServiceDescriptor.Singleton<IClientProvider<SlackClient>>(fakeSlack));
            services.Replace(ServiceDescriptor.Singleton(incidentStore));
            services.Replace(ServiceDescriptor.Singleton(channelRouter));

            await using var provider = services.BuildServiceProvider();
            var mcpFactory = provider.GetRequiredService<IMcpClientFactory>();

            // Deterministic offline triage (no GEMINI_API_KEY needed — still executes read-only MCP diagnostics)
            var harness = new AlertTriageHarness(
                mcpFactory,
                new HttpClient(),
                NullLogger<AlertTriageHarness>.Instance,
                geminiApiKey: "");

            var queue = new GrafanaAlertIngestionQueue(cooldownWindow: TimeSpan.FromMinutes(5));
            var coordinator = new GrafanaAlertCoordinator(
                queue,
                harness,
                incidentStore,
                fakeSlack,
                channelRouter,
                NullLogger<GrafanaAlertCoordinator>.Instance);

            var firingPayload = new GrafanaWebhookPayload
            {
                Status = "firing",
                Alerts =
                [
                    new GrafanaAlertItem
                    {
                        Status = "firing",
                        Fingerprint = "fp-alloy-drop-1",
                        Labels = new Dictionary<string, string>
                        {
                            ["alertname"] = "Alloy Dropping Log Batches",
                            ["severity"] = "warning",
                            ["category"] = "monitoring",
                            ["namespace"] = "monitoring",
                            ["pod"] = "my-alloy-abcde-12345",
                            ["deployment"] = "my-alloy"
                        },
                        Annotations = new Dictionary<string, string>
                        {
                            ["summary"] = "Grafana Alloy is dropping log batches to Loki",
                            ["description"] = "Alloy logged 6 dropping data errors in 5m"
                        }
                    }
                ]
            };

            // 1. Ingest firing Grafana alert -> posts proposal to #homelab-alerts & waits in PendingApproval
            await coordinator.ProcessPayloadAsync(firingPayload);

            var posted = fakeSlack.PostedMessages.Should().ContainSingle().Subject;
            posted.Channel.Should().Be("C_HOMELAB_ALERTS");
            posted.Blocks.Should().NotBeNull();
            k8sStub.RestartCalls.Should().Be(0); // Must wait for admin input!

            var activeIncident = incidentStore.ListActive().Should().ContainSingle().Subject;
            activeIncident.Status.Should().Be(IncidentStatus.PendingApproval);
            activeIncident.SlackMessageTs.Should().Be("1700000001.000100");

            // Duplicate firing alert with same fingerprint is skipped
            await coordinator.ProcessPayloadAsync(firingPayload);
            fakeSlack.PostedMessages.Should().ContainSingle();

            // 2. Unauthorized user click is denied fail-closed; incident stays PendingApproval
            var authGuard = new AuthorizationGuard("U_ADMIN");
            var rateLimiter = new RateLimiter();
            var remediationHandler = new RemediationActionHandler(
                NullLogger<RemediationActionHandler>.Instance,
                authGuard,
                rateLimiter,
                k8sStub,
                new HttpClient(),
                provider.GetRequiredService<SlackNet.ISlackApiClient>(),
                incidentStore,
                mcpFactory,
                fakeSlack);

            var actionValue = JsonSerializer.Serialize(new { incidentId = activeIncident.IncidentId, actionIndex = 0 });
            await remediationHandler.Handle(
                new ButtonAction { ActionId = "hitl_approve_action", Value = actionValue },
                CreateBlockActionRequest("U_INTRUDER", "C_HOMELAB_ALERTS"));

            k8sStub.RestartCalls.Should().Be(0);
            incidentStore.GetById(activeIncident.IncidentId)!.Status.Should().Be(IncidentStatus.PendingApproval);

            // 3. Whitelisted admin replies @jarvis in thread first to refine proposal
            var appMentionHandler = new AppMentionEventHandler(
                NullLogger<AppMentionEventHandler>.Instance,
                authGuard,
                rateLimiter,
                provider.GetRequiredService<IAgentBridge>(),
                provider.GetRequiredService<SlackNet.ISlackApiClient>(),
                incidentStore,
                harness,
                fakeSlack);

            await appMentionHandler.Handle(new AppMention
            {
                User = "U_ADMIN",
                Channel = "C_HOMELAB_ALERTS",
                ThreadTs = "1700000001.000100",
                Ts = "1700000002.000200",
                Text = "<@U_JARVIS> re-check workload status before I approve"
            });

            fakeSlack.ReadCalls.Should().Be(1);
            fakeSlack.UpdatedMessages.Count.Should().BeGreaterThanOrEqualTo(1);

            // 4. Whitelisted admin clicks [Approve] -> executes restart_deployment over MCP & updates card via Simple.Sdk
            await remediationHandler.Handle(
                new ButtonAction { ActionId = "hitl_approve_action", Value = actionValue },
                CreateBlockActionRequest("U_ADMIN", "C_HOMELAB_ALERTS"));

            k8sStub.RestartCalls.Should().Be(1);
            k8sStub.LastRestartTarget.Should().Be(("monitoring", "my-alloy"));

            var executedRecord = incidentStore.GetById(activeIncident.IncidentId)!;
            executedRecord.Status.Should().Be(IncidentStatus.Executed);
            executedRecord.DecidedByUser.Should().Be("U_ADMIN");

            // 5. Duplicate click on already-executed button is rejected idempotently (no second restart!)
            await remediationHandler.Handle(
                new ButtonAction { ActionId = "hitl_approve_action", Value = actionValue },
                CreateBlockActionRequest("U_ADMIN", "C_HOMELAB_ALERTS"));
            k8sStub.RestartCalls.Should().Be(1);

            // 6. Test Grafana "resolved" webhook auto-closing a separate pending incident
            var secondFiring = new GrafanaWebhookPayload
            {
                Status = "firing",
                Alerts =
                [
                    new GrafanaAlertItem
                    {
                        Status = "firing",
                        Fingerprint = "fp-pihole-1",
                        Labels = new Dictionary<string, string>
                        {
                            ["alertname"] = "Pi-hole FTL DNS Errors",
                            ["severity"] = "warning",
                            ["namespace"] = "networking",
                            ["deployment"] = "pihole"
                        },
                        Annotations = new Dictionary<string, string> { ["summary"] = "Pi-hole DNS spike" }
                    }
                ]
            };
            await coordinator.ProcessPayloadAsync(secondFiring);
            var pendingPihole = incidentStore.GetActiveByFingerprint("fp-pihole-1");
            pendingPihole.Should().NotBeNull();

            var resolvedPayload = new GrafanaWebhookPayload
            {
                Status = "resolved",
                Alerts =
                [
                    new GrafanaAlertItem
                    {
                        Status = "resolved",
                        Fingerprint = "fp-pihole-1",
                        Labels = new Dictionary<string, string>
                        {
                            ["alertname"] = "Pi-hole FTL DNS Errors",
                            ["namespace"] = "networking",
                            ["deployment"] = "pihole"
                        }
                    }
                ]
            };
            await coordinator.ProcessPayloadAsync(resolvedPayload);
            incidentStore.GetById(pendingPihole!.IncidentId)!.Status.Should().Be(IncidentStatus.Resolved);
        }
        finally
        {
            if (File.Exists(tempIncidentFile))
            {
                File.Delete(tempIncidentFile);
            }
        }
    }

    private sealed class RecordingK8sDiagnostics : IKubernetesDiagnostics
    {
        public int PodDiagnosticsCalls { get; private set; }
        public int RestartCalls { get; private set; }
        public (string Namespace, string Deployment)? LastRestartTarget { get; private set; }

        public Task<PodDiagnosticsResult> GetPodDiagnosticsAsync(string ns, string pod, int tailLines = 80, CancellationToken cancellationToken = default)
        {
            PodDiagnosticsCalls++;
            return Task.FromResult(new PodDiagnosticsResult(ns, pod, true, "Running", "ERR quic stream timeout", TotalRestarts: 3, ContainerStatesSummary: "Running (restarts=3)"));
        }

        public Task<IReadOnlyList<KubernetesEventEntry>> ListNamespaceEventsAsync(string ns, string? involvedObjectName = null, int limit = 30, CancellationToken cancellationToken = default)
        {
            IReadOnlyList<KubernetesEventEntry> events =
            [
                new("Warning", "BackOff", $"Pod/{involvedObjectName ?? "pod"}", "Back-off restarting failed container", 3, DateTimeOffset.UtcNow)
            ];
            return Task.FromResult(events);
        }

        public Task<WorkloadStatusResult> GetWorkloadStatusAsync(string ns, string workloadName, string kind = "Deployment", CancellationToken cancellationToken = default)
            => Task.FromResult(new WorkloadStatusResult(ns, kind, workloadName, true, 1, 1, 1, "Available=True"));

        public Task<RestartDeploymentResult> RestartDeploymentAsync(string ns, string deployment, CancellationToken cancellationToken = default)
        {
            RestartCalls++;
            LastRestartTarget = (ns, deployment);
            return Task.FromResult(new RestartDeploymentResult(ns, deployment, true, $"Successfully patched rollout restart on deployment/{deployment}"));
        }
    }

    private sealed class RecordingSimpleSlackProvider : IClientProvider<SlackClient>
    {
        private int _counter;
        public List<Message> PostedMessages { get; } = [];
        public List<(string MessageId, Message Message)> UpdatedMessages { get; } = [];
        public int ReadCalls { get; private set; }

        public Task<ClientResponse?> PostAsync(Message message, CancellationToken cancellationToken = default)
        {
            _counter++;
            PostedMessages.Add(message);
            return Task.FromResult<ClientResponse?>(new ClientResponse
            {
                IsSuccess = true,
                StatusCode = 200,
                Channel = message.Channel ?? "C_HOMELAB_ALERTS",
                MessageId = $"170000000{_counter}.000100"
            });
        }

        public Task<ClientResponse?> UpdateAsync(string messageId, Message message, CancellationToken cancellationToken = default)
        {
            UpdatedMessages.Add((messageId, message));
            return Task.FromResult<ClientResponse?>(new ClientResponse
            {
                IsSuccess = true,
                StatusCode = 200,
                Channel = message.Channel ?? "C_HOMELAB_ALERTS",
                MessageId = messageId
            });
        }

        public Task<ClientResponse?> ReadAsync(ReadRequest? request = null, CancellationToken cancellationToken = default)
        {
            ReadCalls++;
            return Task.FromResult<ClientResponse?>(new ClientResponse
            {
                IsSuccess = true,
                StatusCode = 200,
                Channel = request?.Channel ?? "C_HOMELAB_ALERTS",
                Messages =
                [
                    new ClientMessage { Id = "1700000001.000100", User = "U_BOT", Text = "Initial incident card" },
                    new ClientMessage { Id = "1700000002.000200", User = "U_ADMIN", Text = "re-check workload status before I approve" }
                ]
            });
        }
    }

    private static BlockActionRequest CreateBlockActionRequest(string userId, string channelId)
    {
#pragma warning disable CS0618
        return new BlockActionRequest
        {
            User = new SlackNet.User { Id = userId },
            Channel = new SlackNet.Channel { Id = channelId }
        };
#pragma warning restore CS0618
    }

    private sealed class StubSequenceHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _handler;
        public StubSequenceHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) => _handler = handler;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(_handler(request));
    }
}
