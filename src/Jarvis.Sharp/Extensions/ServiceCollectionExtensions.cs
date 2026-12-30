namespace Jarvis.Sharp.Extensions;

using Jarvis.Sharp.Alerts;
using Jarvis.Sharp.Harness;
using Jarvis.Sharp.Mcp;
using Jarvis.Sharp.Security;
using Jarvis.Sharp.Services;
using Jarvis.Sharp.Slack;
using Jarvis.Sharp.State;
using k8s;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Plex.Core.Http.Extensions;
using Simple.Sdk.Extensions;
using SlackNet.Blocks;
using SlackNet.Events;
using SlackNet.Extensions.DependencyInjection;

/// <summary>
/// Dependency injection and configuration extensions for embedding or hosting <c>Jarvis.Sharp</c>.
/// </summary>
public static class ServiceCollectionExtensions
{
    public static IConfigurationBuilder AddJarvisSharpConfiguration(this IConfigurationBuilder configurationBuilder)
    {
        ArgumentNullException.ThrowIfNull(configurationBuilder);

        var configPath = Environment.GetEnvironmentVariable("CONFIG_PATH")?.Trim();
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            configurationBuilder.AddJsonFile(configPath, optional: true, reloadOnChange: false);
        }

        configurationBuilder.AddEnvironmentVariables();
        return configurationBuilder;
    }

    public static IServiceCollection AddJarvisSharp(
        this IServiceCollection services,
        IConfiguration? configuration = null,
        bool useStdioMcpTransport = false,
        bool includeHostedWorkers = true)
    {
        ArgumentNullException.ThrowIfNull(services);

        // Security, Routing & Atomic State Stores
        services.AddOptions<SlackContextOptions>();
        if (configuration != null)
        {
            services.Configure<SlackContextOptions>(configuration.GetSection(SlackContextOptions.SectionName));
        }
        services.AddSingleton(new AuthorizationGuard());
        services.AddSingleton(new RateLimiter(maxRequests: 10, windowSeconds: 60.0));
        services.AddSingleton<SlackChannelRouter>();

        services.AddSingleton(sp => new CandidateStateStore(
            stateFilePath: Environment.GetEnvironmentVariable("CANDIDATE_STATE_PATH"),
            logger: sp.GetService<ILogger<CandidateStateStore>>()));

        services.AddSingleton(sp =>
        {
            var configuredPath = Environment.GetEnvironmentVariable("INCIDENT_STATE_PATH")?.Trim();
            var resolvedPath = !string.IsNullOrWhiteSpace(configuredPath)
                ? configuredPath
                : Directory.Exists("/state") ? "/state/incidents.json" : null;
            return new IncidentStateStore(
                stateFilePath: resolvedPath,
                logger: sp.GetService<ILogger<IncidentStateStore>>());
        });

        // Shared ChaoticDreams Published SDKs: Simple.Sdk + Plex.Core.Http
        services.AddHttpClient();
        services.AddSlackClient(opts =>
        {
            opts.BotToken = Environment.GetEnvironmentVariable("SLACK_BOT_TOKEN")?.Trim();
            opts.WebhookUrl = Environment.GetEnvironmentVariable("SLACK_WEBHOOK_URL")?.Trim();
            opts.DefaultChannel = Environment.GetEnvironmentVariable("SLACK_ALERTS_CHANNEL")?.Trim();
        });

        services.AddPlexClient(options =>
        {
            options.ServerUrl = Environment.GetEnvironmentVariable("PLEX_URL")?.Trim() ?? string.Empty;
            options.Token = Environment.GetEnvironmentVariable("PLEX_TOKEN")?.Trim() ?? string.Empty;
            options.Product = "Jarvis.Sharp";
        });

        services.AddTransient<IPlexService, PlexService>();
        services.AddHttpClient<IMediaSyncDispatcher, MediaSyncDispatcher>();
        services.AddHttpClient<IGrafanaLokiService, GrafanaLokiService>();

        // Kubernetes Client with graceful local fallback
        services.AddSingleton<IKubernetes>(_ =>
        {
            try
            {
                var config = KubernetesClientConfiguration.IsInCluster()
                    ? KubernetesClientConfiguration.InClusterConfig()
                    : KubernetesClientConfiguration.BuildConfigFromConfigFile();
                return new Kubernetes(config);
            }
            catch
            {
                return new Kubernetes(new KubernetesClientConfiguration { Host = "http://localhost:8080" });
            }
        });
        services.AddSingleton<IKubernetesDiagnostics, KubernetesDiagnostics>();
        services.AddHttpClient<IAgentBridge, AgentBridge>();

        // Standards-Compliant MCP Server (Tools, Resources, Prompts & Loopback Client Factory)
        var mcpBuilder = services.AddMcpServer(options =>
        {
            options.ServerInfo = new()
            {
                Name = "jarvis-sharp",
                Version = typeof(ServiceCollectionExtensions).Assembly.GetName().Version?.ToString() ?? "1.0.0"
            };
            options.ServerInstructions =
                "Jarvis.Sharp Homelab MCP Server exposing read-only Grafana/Loki/Kubernetes/Plex/Slack diagnostics and HITL-gated remediation tools.";
        })
        .WithTools<JarvisDiagnosticMcpTools>()
        .WithTools<JarvisOperationalMcpTools>()
        .WithResources<JarvisMcpResources>()
        .WithPrompts<JarvisMcpPrompts>();

        if (useStdioMcpTransport)
        {
            mcpBuilder.WithStdioServerTransport();
        }
        else
        {
            mcpBuilder.WithHttpTransport();
        }

        services.AddSingleton<IMcpClientFactory, LoopbackMcpClientFactory>();

        // Grafana Alert Ingestion Queue & Embedded MCP-Client Triage Harness
        services.AddSingleton<GrafanaAlertIngestionQueue>();
        services.AddHttpClient<IAlertTriageHarness, AlertTriageHarness>();
        services.AddSingleton<GrafanaAlertCoordinator>();

        // SlackNet Socket Mode Ingress Handlers
        var botToken = Environment.GetEnvironmentVariable("SLACK_BOT_TOKEN")?.Trim();
        var appToken = Environment.GetEnvironmentVariable("SLACK_APP_TOKEN")?.Trim();

        services.AddSlackNet(c =>
        {
            if (!string.IsNullOrWhiteSpace(botToken))
            {
                c.UseApiToken(botToken);
            }
            if (!string.IsNullOrWhiteSpace(appToken))
            {
                c.UseAppLevelToken(appToken);
            }

            // Slash Commands
            c.RegisterSlashCommandHandler<DownloadCommandHandler>("/download");
            c.RegisterSlashCommandHandler<ProgressCommandHandler>("/progress");
            c.RegisterSlashCommandHandler<ProgressCommandHandler>("/status");
            c.RegisterSlashCommandHandler<AgyCommandHandler>("/agy");

            // HITL & Legacy Interactive Block Actions
            c.RegisterBlockActionHandler<ButtonAction, RemediationActionHandler>("hitl_approve_action");
            c.RegisterBlockActionHandler<ButtonAction, RemediationActionHandler>("hitl_approve_action_1");
            c.RegisterBlockActionHandler<ButtonAction, RemediationActionHandler>("hitl_approve_action_2");
            c.RegisterBlockActionHandler<ButtonAction, RemediationActionHandler>("hitl_view_trace");
            c.RegisterBlockActionHandler<ButtonAction, RemediationActionHandler>("hitl_reject_proposal");
            c.RegisterBlockActionHandler<ButtonAction, RemediationActionHandler>("remediate_restart_deployment");
            c.RegisterBlockActionHandler<ButtonAction, RemediationActionHandler>("remediate_view_logs");
            c.RegisterBlockActionHandler<ButtonAction, RemediationActionHandler>("remediate_dismiss");
            c.RegisterBlockActionHandler<ButtonAction, CandidateActionHandler>();

            // Event Subscriptions
            c.RegisterEventHandler<MessageEvent, AlertMessageEventHandler>();
            c.RegisterEventHandler<AppMention, AppMentionEventHandler>();
        });

        if (includeHostedWorkers && !useStdioMcpTransport)
        {
            services.AddHostedService<Worker>();
            services.AddHostedService<GrafanaAlertBackgroundWorker>();
        }

        return services;
    }
}
