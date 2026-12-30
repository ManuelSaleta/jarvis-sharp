namespace Jarvis.Sharp;

using Jarvis.Sharp.Alerts;
using Jarvis.Sharp.Extensions;
using Jarvis.Sharp.Mcp;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Preconfigured builder and runner for hosting <c>Jarvis.Sharp</c> as a Kestrel Streamable-HTTP MCP server,
/// Grafana Unified Alerting triage harness, and Slack Socket Mode HITL daemon (or local <c>--stdio</c> MCP server).
/// </summary>
public static class JarvisSharpHost
{
    public static WebApplicationBuilder CreateBuilder(string[]? args = null, bool includeHostedWorkers = true)
    {
        var builder = WebApplication.CreateBuilder(args ?? []);
        builder.Configuration.AddJarvisSharpConfiguration();

        builder.Logging.AddSimpleConsole(options =>
        {
            options.SingleLine = true;
            options.TimestampFormat = "yyyy-MM-dd HH:mm:ss ";
        });

        var port = Worker.ResolveHealthPort();
        var urlsConfigured = !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("ASPNETCORE_URLS")) ||
                             !string.IsNullOrWhiteSpace(builder.Configuration["Urls"]) ||
                             (args?.Any(a => a.StartsWith("--urls", StringComparison.OrdinalIgnoreCase)) ?? false);

        if (!urlsConfigured && port > 0)
        {
            builder.WebHost.UseUrls($"http://0.0.0.0:{port}");
        }

        builder.Services.AddJarvisSharp(
            builder.Configuration,
            useStdioMcpTransport: false,
            includeHostedWorkers: includeHostedWorkers);

        return builder;
    }

    public static WebApplication MapJarvisSharpEndpoints(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);

        // Protect Streamable HTTP MCP transport with constant-time Bearer token verification
        app.UseWhen(
            ctx => ctx.Request.Path.StartsWithSegments("/mcp", StringComparison.OrdinalIgnoreCase),
            branch =>
            {
                branch.Use(async (context, next) =>
                {
                    if (!McpBearerAuth.IsAuthorized(context))
                    {
                        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        await context.Response.WriteAsJsonAsync(new
                        {
                            error = "Unauthorized MCP request. Provide Authorization: Bearer <MCP_AUTH_TOKEN or WEBHOOK_SECRET_TOKEN>."
                        });
                        return;
                    }

                    await next(context);
                });
            });

        app.MapMcp("/mcp");
        app.MapGrafanaAlertWebhook("/api/v1/alerts/grafana");

        app.MapGet("/healthz", () => Results.Text("ok\n", "text/plain; charset=utf-8"));
        app.MapGet("/readyz", (IEnumerable<IHostedService> hostedServices) =>
        {
            var worker = hostedServices.OfType<Worker>().FirstOrDefault();
            var ready = worker == null || worker.IsReady;
            return ready
                ? Results.Text("ready\n", "text/plain; charset=utf-8")
                : Results.Text("not ready\n", "text/plain; charset=utf-8", statusCode: StatusCodes.Status503ServiceUnavailable);
        });

        return app;
    }

    public static async Task<int> RunAsync(string[]? args = null, CancellationToken cancellationToken = default)
    {
        var effectiveArgs = args ?? [];
        var isStdioMode = effectiveArgs.Any(a => string.Equals(a, "--stdio", StringComparison.OrdinalIgnoreCase));
        var allowUnconfigured = effectiveArgs.Any(a => string.Equals(a, "--allow-unconfigured", StringComparison.OrdinalIgnoreCase));
        var hostArgs = effectiveArgs
            .Where(a => !string.Equals(a, "--stdio", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(a, "--allow-unconfigured", StringComparison.OrdinalIgnoreCase))
            .ToArray();

        if (isStdioMode)
        {
            var stdioBuilder = Host.CreateApplicationBuilder(hostArgs);
            stdioBuilder.Configuration.AddJarvisSharpConfiguration();
            stdioBuilder.Logging.ClearProviders();
            stdioBuilder.Logging.AddConsole(opts => opts.LogToStandardErrorThreshold = LogLevel.Trace);
            stdioBuilder.Services.AddJarvisSharp(stdioBuilder.Configuration, useStdioMcpTransport: true, includeHostedWorkers: false);

            using var stdioHost = stdioBuilder.Build();
            await stdioHost.RunAsync(cancellationToken);
            return 0;
        }

        var builder = CreateBuilder(hostArgs);
        await using var app = builder.Build();
        app.MapJarvisSharpEndpoints();

        if (!allowUnconfigured)
        {
            var missingEnvVars = Program.ValidateRequiredEnvironment();
            if (missingEnvVars.Count > 0)
            {
                var startupLogger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Jarvis.Sharp.Startup");
                startupLogger.LogCritical(
                    "❌ [Jarvis.Sharp] Missing required environment variable(s): {MissingVariables}. Failing fast.",
                    string.Join(", ", missingEnvVars));
                Environment.ExitCode = 1;
                return 1;
            }
        }

        await app.RunAsync(cancellationToken);
        return 0;
    }
}
