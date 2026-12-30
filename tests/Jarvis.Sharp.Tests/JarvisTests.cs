namespace Jarvis.Sharp.Tests;

using System.Text;
using FluentAssertions;
using Jarvis.Sharp.Security;
using Jarvis.Sharp.Services;
using Jarvis.Sharp.State;
using Microsoft.Extensions.DependencyInjection;
using SlackNet.Extensions.DependencyInjection;
using Xunit;

public class SecurityAndSanitizerTests
{
    [Fact]
    public void AuthorizationGuard_ShouldFailClosed_WhenWhitelistEmpty()
    {
        var guard = new AuthorizationGuard(string.Empty);
        guard.IsAuthorized("U12345").Should().BeFalse();
        var act = () => guard.RequireAuthorized("U12345");
        act.Should().Throw<UnauthorizedAccessException>();
    }

    [Fact]
    public void AuthorizationGuard_ShouldAllowWhitelistedUser()
    {
        var guard = new AuthorizationGuard("U_MANNY, U_ADMIN");
        guard.IsAuthorized("U_MANNY").Should().BeTrue();
        guard.IsAuthorized("U_ADMIN").Should().BeTrue();
        guard.IsAuthorized("U_INTRUDER").Should().BeFalse();
        guard.RequireAuthorized("U_MANNY").Should().Be("U_MANNY");
    }

    [Fact]
    public void HmacSigner_ShouldComputeAndVerifySignature()
    {
        var secret = "super-secret-key-12345";
        var payload = Encoding.UTF8.GetBytes("{\"batch_id\":\"batch-1\",\"items\":[]}");

        var signature = HmacSigner.ComputeSignature(secret, payload);
        signature.Should().StartWith("sha256=");
        HmacSigner.VerifySignature(secret, payload, signature).Should().BeTrue();
        HmacSigner.VerifySignature("wrong-secret", payload, signature).Should().BeFalse();
        HmacSigner.VerifySignature(secret, payload, "sha256=invalid").Should().BeFalse();
    }

    [Fact]
    public void RateLimiter_ShouldBlockExcessiveRequests()
    {
        var limiter = new RateLimiter(maxRequests: 3, windowSeconds: 60.0);
        var now = DateTimeOffset.UtcNow;

        limiter.Check("U_TEST", now);
        limiter.Check("U_TEST", now.AddSeconds(1));
        limiter.Check("U_TEST", now.AddSeconds(2));

        var act = () => limiter.Check("U_TEST", now.AddSeconds(3));
        act.Should().Throw<RateLimitExceededException>();

        // After window expires, should allow again
        limiter.Check("U_TEST", now.AddSeconds(65));
    }

    [Fact]
    public void InputSanitizer_ShouldValidateK8sIdentifiersAndNamespaces()
    {
        InputSanitizer.ValidateK8sIdentifier("valid-pod-1").Should().Be("valid-pod-1");
        Action invalidPod = () => InputSanitizer.ValidateK8sIdentifier("invalid_pod!");
        invalidPod.Should().Throw<ArgumentException>();

        Action injectionPod = () => InputSanitizer.ValidateK8sIdentifier("pod; rm -rf /");
        injectionPod.Should().Throw<ArgumentException>();

        InputSanitizer.ValidateNamespace("monitoring").Should().Be("monitoring");
        InputSanitizer.ValidateNamespace("media").Should().Be("media");
        Action unauthorizedNs = () => InputSanitizer.ValidateNamespace("unauthorized-ns");
        unauthorizedNs.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void InputSanitizer_ShouldValidateHomelabNodeIps()
    {
        InputSanitizer.ValidateNodeIp("192.168.1.200").Should().Be("192.168.1.200");
        InputSanitizer.ValidateNodeIp("192.168.1.210").Should().Be("192.168.1.210");

        Action nonLanIp = () => InputSanitizer.ValidateNodeIp("10.0.0.1");
        nonLanIp.Should().Throw<ArgumentException>();

        Action invalidOctet = () => InputSanitizer.ValidateNodeIp("192.168.1.999");
        invalidOctet.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void InputSanitizer_ShouldValidateLogQlQueries()
    {
        var valid = "{namespace=\"monitoring\"} |= \"error\"";
        InputSanitizer.ValidateLogQlQuery(valid).Should().Be(valid);

        Action emptyQuery = () => InputSanitizer.ValidateLogQlQuery("");
        emptyQuery.Should().Throw<ArgumentException>();

        Action missingSelector = () => InputSanitizer.ValidateLogQlQuery("no stream selector here");
        missingSelector.Should().Throw<ArgumentException>();

        Action newlineInjection = () => InputSanitizer.ValidateLogQlQuery("{app=\"test\"}\nrm -rf /");
        newlineInjection.Should().Throw<ArgumentException>();

        Action overLength = () => InputSanitizer.ValidateLogQlQuery("{app=\"test\"}", maxLength: 5);
        overLength.Should().Throw<ArgumentException>();
    }
}

public class StateAndCommandTests
{
    [Fact]
    public void CommandParser_ShouldExtractIndices()
    {
        var indices = CommandParser.ParseDownloadCommand("/download 1 3 6 10");
        indices.Should().Equal(1, 3, 6, 10);

        var commaIndices = CommandParser.ParseDownloadCommand("/download 2, 4, 8");
        commaIndices.Should().Equal(2, 4, 8);

        CommandParser.ParseDownloadCommand("no numbers here").Should().BeEmpty();
        CommandParser.ParseDownloadCommand(null).Should().BeEmpty();
    }

    [Fact]
    public void CandidateStateStore_ShouldStoreAndResolveBatchWithinTtl()
    {
        var store = new CandidateStateStore(ttl: TimeSpan.FromMinutes(10));
        var items = new List<CandidateItem>
        {
            new(1, "Severance", 2025, "TV"),
            new(2, "Gladiator II", 2024, "Movie"),
            new(3, "Evil Dead Burn", 2026, "Movie")
        };

        var now = DateTimeOffset.UtcNow;
        store.SaveBatch("batch-alpha", items, now);

        var batch = store.GetBatch("batch-alpha", now);
        batch.Should().NotBeNull();
        batch!.Items.Should().HaveCount(3);

        var resolved = store.ResolveIndices("batch-alpha", [1, 3], now);
        resolved.Should().HaveCount(2);
        resolved[0].Title.Should().Be("Severance");
        resolved[1].Title.Should().Be("Evil Dead Burn");

        // After TTL expired
        var expiredBatch = store.GetBatch("batch-alpha", now.AddMinutes(15));
        expiredBatch.Should().BeNull();
    }

    [Fact]
    public void SlackNet_DIConfigurationCheck()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddHttpClient();
        services.AddSlackNet(c =>
        {
            c.UseApiToken("xoxb-fake");
            c.UseAppLevelToken("xapp-fake");

            c.RegisterSlashCommandHandler<Jarvis.Sharp.Slack.DownloadCommandHandler>("/download");
            c.RegisterSlashCommandHandler<Jarvis.Sharp.Slack.AgyCommandHandler>("/agy");

            c.RegisterBlockActionHandler<SlackNet.Blocks.ButtonAction, Jarvis.Sharp.Slack.RemediationActionHandler>("remediate_restart_deployment");
            c.RegisterBlockActionHandler<SlackNet.Blocks.ButtonAction, Jarvis.Sharp.Slack.RemediationActionHandler>("remediate_view_logs");
            c.RegisterBlockActionHandler<SlackNet.Blocks.ButtonAction, Jarvis.Sharp.Slack.RemediationActionHandler>("remediate_dismiss");
            c.RegisterBlockActionHandler<SlackNet.Blocks.ButtonAction, Jarvis.Sharp.Slack.CandidateActionHandler>();

            c.RegisterEventHandler<SlackNet.Events.MessageEvent, Jarvis.Sharp.Slack.AlertMessageEventHandler>();
            c.RegisterEventHandler<SlackNet.Events.AppMention, Jarvis.Sharp.Slack.AppMentionEventHandler>();
        });

        services.AddSingleton(new AuthorizationGuard("U_TEST"));
        services.AddSingleton(new RateLimiter());
        services.AddSingleton<IKubernetesDiagnostics>(new StubKubernetesDiagnostics());
        services.AddHttpClient<IAgentBridge, AgentBridge>();
        services.AddTransient<Jarvis.Sharp.Slack.AgyCommandHandler>();

        var provider = services.BuildServiceProvider();
        var socketClient = provider.GetService<SlackNet.ISlackSocketModeClient>();
        socketClient.Should().NotBeNull();
        provider.GetRequiredService<IAgentBridge>().Should().NotBeNull();
        provider.GetRequiredService<Jarvis.Sharp.Slack.AgyCommandHandler>().Should().NotBeNull();
    }

    [Fact]
    public void AlertMessageEventHandler_ExtractAlertTargets_ShouldParseAccurately()
    {
        var alert1 = "[FIRING:1] K3s Pod CrashLooping (namespace=media deployment=vpn-media-sync pod=vpn-media-sync-6d7c8f9b-abc12)";
        var (ns1, deploy1, pod1) = Jarvis.Sharp.Slack.AlertMessageEventHandler.ExtractAlertTargets(alert1);
        ns1.Should().Be("media");
        deploy1.Should().Be("vpn-media-sync");
        pod1.Should().Be("vpn-media-sync-6d7c8f9b-abc12");

        var alert2 = "[FIRING:1] Container OOMKilled pod: jellyfin-server-5d6e7f8a-xyz09";
        var (ns2, deploy2, pod2) = Jarvis.Sharp.Slack.AlertMessageEventHandler.ExtractAlertTargets(alert2);
        ns2.Should().BeEmpty();
        deploy2.Should().Be("jellyfin-server");
        pod2.Should().Be("jellyfin-server-5d6e7f8a-xyz09");

        var alert3 = "Generic alert without metadata";
        var (ns3, deploy3, pod3) = Jarvis.Sharp.Slack.AlertMessageEventHandler.ExtractAlertTargets(alert3);
        ns3.Should().BeEmpty();
        deploy3.Should().BeEmpty();
        pod3.Should().BeEmpty();
    }

    [Fact]
    public async Task DownloadCommandHandler_ShouldRejectUnauthorizedUser()
    {
        var guard = new AuthorizationGuard("U_AUTHORIZED");
        var limiter = new RateLimiter();
        var store = new CandidateStateStore();
        var dispatcher = new MockDispatcher();
        var handler = new Jarvis.Sharp.Slack.DownloadCommandHandler(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Jarvis.Sharp.Slack.DownloadCommandHandler>.Instance,
            guard,
            limiter,
            store,
            dispatcher);

        var command = new SlackNet.Interaction.SlashCommand
        {
            UserId = "U_ATTACKER",
            Text = "1 2"
        };

        var response = await handler.Handle(command);
        response.ResponseType.Should().Be(SlackNet.Interaction.ResponseType.Ephemeral);
        response.Message.Text.Should().Contain("⛔");
    }

    [Fact]
    public async Task DownloadCommandHandler_ShouldPromptOnEmptyInput()
    {
        var guard = new AuthorizationGuard("U_AUTHORIZED");
        var limiter = new RateLimiter();
        var store = new CandidateStateStore();
        var dispatcher = new MockDispatcher();
        var handler = new Jarvis.Sharp.Slack.DownloadCommandHandler(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Jarvis.Sharp.Slack.DownloadCommandHandler>.Instance,
            guard,
            limiter,
            store,
            dispatcher);

        var command = new SlackNet.Interaction.SlashCommand
        {
            UserId = "U_AUTHORIZED",
            Text = "   "
        };

        var response = await handler.Handle(command);
        response.ResponseType.Should().Be(SlackNet.Interaction.ResponseType.Ephemeral);
        response.Message.Text.Should().Contain("Please specify candidate item numbers");
    }

    [Fact]
    public async Task AgyCommandHandler_ShouldRejectUnauthorizedUser()
    {
        var guard = new AuthorizationGuard("U_AUTHORIZED");
        var limiter = new RateLimiter();
        var k8sMock = new KubernetesDiagnostics(new k8s.Kubernetes(new k8s.KubernetesClientConfiguration { Host = "http://localhost:8080" }));
        var bridge = new AgentBridge(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AgentBridge>.Instance,
            k8sMock);
        var handler = new Jarvis.Sharp.Slack.AgyCommandHandler(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Jarvis.Sharp.Slack.AgyCommandHandler>.Instance,
            guard,
            limiter,
            bridge);

        var command = new SlackNet.Interaction.SlashCommand
        {
            UserId = "U_ATTACKER",
            Text = "what is the cluster status?"
        };

        var response = await handler.Handle(command);
        response.ResponseType.Should().Be(SlackNet.Interaction.ResponseType.Ephemeral);
        response.Message.Text.Should().Contain("⛔");
    }

    [Fact]
    public async Task PlexService_ShouldMatchNormalizedTitleAndYearViaPlexClient()
    {
        var handler = new MockPlexHttpHandler("""
            {"MediaContainer":{"Metadata":[{"title":"The Matrix: Reloaded","year":2003}]}}
            """);
        using var httpClient = new HttpClient(handler);
        using var plexClient = new Plex.Core.Http.PlexClient(
            httpClient,
            new Plex.Core.Http.PlexClientOptions
            {
                ServerUrl = "http://plex.local:32400",
                Token = "test-token"
            },
            disposeClient: false);

        var service = new PlexService(plexClient);
        var result = await service.QueryPlexLibraryAsync(
            "the matrix reloaded",
            2003,
            plexUrl: "http://plex.local:32400",
            plexToken: "test-token",
            existingInventoryPath: Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json"));

        result.Exists.Should().BeTrue();
        result.Title.Should().Be("The Matrix: Reloaded");
        result.Year.Should().Be(2003);
        result.Source.Should().Be("Plex REST API");
        handler.LastRequestUri?.AbsoluteUri.Should().Be("http://plex.local:32400/search?query=the%20matrix%20reloaded");
        handler.LastToken.Should().Be("test-token");
    }

    [Fact]
    public async Task PlexService_ShouldFallbackToLocalInventoryOnPlexError()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"plex-inv-{Guid.NewGuid()}.json");
        await File.WriteAllTextAsync(tempFile, """[{"title":"Dune","year":2021}]""");

        try
        {
            var handler = new MockPlexHttpHandler("error", System.Net.HttpStatusCode.InternalServerError);
            using var httpClient = new HttpClient(handler);
            using var plexClient = new Plex.Core.Http.PlexClient(
                httpClient,
                new Plex.Core.Http.PlexClientOptions
                {
                    ServerUrl = "http://plex.local:32400",
                    Token = "test-token"
                },
                disposeClient: false);

            var service = new PlexService(plexClient);
            var hit = await service.QueryPlexLibraryAsync(
                "Dune",
                2021,
                plexUrl: "http://plex.local:32400",
                plexToken: "test-token",
                existingInventoryPath: tempFile);

            hit.Exists.Should().BeTrue();
            hit.Title.Should().Be("Dune");
            hit.Year.Should().Be(2021);
            hit.Source.Should().Be("Local Inventory File");

            var miss = await service.QueryPlexLibraryAsync(
                "Dune",
                1984,
                plexUrl: "http://plex.local:32400",
                plexToken: "test-token",
                existingInventoryPath: tempFile);

            miss.Exists.Should().BeFalse();
            miss.Source.Should().Be("None");
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    private sealed class MockPlexHttpHandler(string payload, System.Net.HttpStatusCode statusCode = System.Net.HttpStatusCode.OK) : HttpMessageHandler
    {
        public Uri? LastRequestUri { get; private set; }
        public string? LastToken { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequestUri = request.RequestUri;
            LastToken = request.Headers.TryGetValues("X-Plex-Token", out var vals) ? vals.FirstOrDefault() : null;
            var response = new HttpResponseMessage(statusCode)
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            };
            return Task.FromResult(response);
        }
    }

    [Fact]
    public async Task MediaSyncDispatcher_ShouldSendHmacSignature_AndOmitRawWebhookSecret()
    {
        var store = new CandidateStateStore();
        store.SaveBatch("batch-hmac", [new CandidateItem(1, "Dune: Part Two", 2024, "Movie")]);

        var httpHandler = new CaptureRequestHttpHandler();
        using var httpClient = new HttpClient(httpHandler);
        var dispatcher = new MediaSyncDispatcher(httpClient, store, new AlwaysMissingPlexService());

        var secret = "test-webhook-secret-32-bytes-long";
        var result = await dispatcher.DispatchApprovedCandidatesAsync(
            "batch-hmac",
            [1],
            "U_ADMIN",
            webhookUrl: "http://media-sync.local/api/v1/sync/trigger",
            webhookSecret: secret);

        result.Dispatched.Should().BeTrue();
        httpHandler.LastRequest.Should().NotBeNull();
        httpHandler.LastRequest!.Headers.Contains("X-Webhook-Secret").Should().BeFalse();
        httpHandler.LastRequest.Headers.TryGetValues("X-Signature-SHA256", out var sigValues).Should().BeTrue();
        var signature = sigValues!.Should().ContainSingle().Subject;
        HmacSigner.VerifySignature(secret, httpHandler.LastBody!, signature).Should().BeTrue();
    }

    [Fact]
    public void CandidateStateStore_ShouldLogWarning_WhenPersistFails()
    {
        var blockingFile = Path.Combine(Path.GetTempPath(), $"jarvis-block-{Guid.NewGuid()}");
        File.WriteAllText(blockingFile, "not-a-directory");
        var invalidStatePath = Path.Combine(blockingFile, "state.json");

        try
        {
            var logger = new RecordingLogger<CandidateStateStore>();
            var store = new CandidateStateStore(stateFilePath: invalidStatePath, logger: logger);
            store.SaveBatch("batch-err", [new CandidateItem(1, "Test", 2025, "Movie")]);

            logger.Entries.Should().Contain(e =>
                e.Level == Microsoft.Extensions.Logging.LogLevel.Warning &&
                e.Message.Contains("Failed to persist candidate state", StringComparison.Ordinal));
        }
        finally
        {
            if (File.Exists(blockingFile)) File.Delete(blockingFile);
        }
    }

    [Fact]
    public void Program_ValidateRequiredEnvironment_ShouldReportMissingVariables()
    {
        var allMissing = Program.ValidateRequiredEnvironment(_ => null);
        allMissing.Should().HaveCount(5);
        allMissing.Should().Contain([
            "SLACK_APP_TOKEN",
            "SLACK_BOT_TOKEN",
            "USER_WHITELIST",
            "WEBHOOK_SECRET_TOKEN",
            "MEDIA_SYNC_WEBHOOK_URL"
        ]);

        var env = new Dictionary<string, string>
        {
            ["SLACK_APP_TOKEN"] = "xapp-test",
            ["SLACK_BOT_TOKEN"] = "xoxb-test",
            ["USER_WHITELIST"] = "U123",
            ["WEBHOOK_SECRET_TOKEN"] = "secret",
            ["MEDIA_SYNC_WEBHOOK_URL"] = "http://localhost:5050/trigger"
        };
        var noneMissing = Program.ValidateRequiredEnvironment(k => env.GetValueOrDefault(k));
        noneMissing.Should().BeEmpty();
    }

    [Fact]
    public async Task HealthProbeServer_ShouldServeHealthzAndReadyz()
    {
        using var tcp = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        tcp.Start();
        var port = ((System.Net.IPEndPoint)tcp.LocalEndpoint).Port;
        tcp.Stop();

        var ready = false;
        await using var server = new HealthProbeServer(
            port,
            () => ready,
            Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance,
            host: "localhost");

        using var cts = new CancellationTokenSource();
        server.Start(cts.Token);

        using var client = new HttpClient { BaseAddress = new Uri($"http://localhost:{port}") };

        var healthResp = await client.GetAsync("/healthz");
        healthResp.StatusCode.Should().Be(System.Net.HttpStatusCode.OK);

        var notReadyResp = await client.GetAsync("/readyz");
        notReadyResp.StatusCode.Should().Be(System.Net.HttpStatusCode.ServiceUnavailable);

        ready = true;
        var readyResp = await client.GetAsync("/readyz");
        readyResp.StatusCode.Should().Be(System.Net.HttpStatusCode.OK);

        var notFoundResp = await client.GetAsync("/unknown");
        notFoundResp.StatusCode.Should().Be(System.Net.HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Worker_ShouldRetrySocketModeConnectWithExponentialBackoff()
    {
        var origApp = Environment.GetEnvironmentVariable("SLACK_APP_TOKEN");
        var origBot = Environment.GetEnvironmentVariable("SLACK_BOT_TOKEN");
        try
        {
            Environment.SetEnvironmentVariable("SLACK_APP_TOKEN", "xapp-test-token");
            Environment.SetEnvironmentVariable("SLACK_BOT_TOKEN", "xoxb-test-token");

            var fakeSocket = new FakeSocketModeClient(failuresBeforeSuccess: 2);
            var worker = new Worker(
                Microsoft.Extensions.Logging.Abstractions.NullLogger<Worker>.Instance,
                new AuthorizationGuard("U_TEST"),
                new CandidateStateStore(),
                fakeSocket,
                initialRetryDelay: TimeSpan.FromMilliseconds(10),
                maxRetryDelay: TimeSpan.FromMilliseconds(40),
                healthPort: 0);

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await worker.StartAsync(cts.Token);

            var deadline = DateTime.UtcNow.AddSeconds(3);
            while (!worker.IsReady && DateTime.UtcNow < deadline)
            {
                await Task.Delay(15);
            }

            worker.IsReady.Should().BeTrue();
            fakeSocket.ConnectAttempts.Should().Be(3);

            await worker.StopAsync(CancellationToken.None);
        }
        finally
        {
            Environment.SetEnvironmentVariable("SLACK_APP_TOKEN", origApp);
            Environment.SetEnvironmentVariable("SLACK_BOT_TOKEN", origBot);
        }
    }

    private sealed class CaptureRequestHttpHandler : HttpMessageHandler
    {
        public HttpRequestMessage? LastRequest { get; private set; }
        public byte[]? LastBody { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequest = request;
            LastBody = request.Content != null ? await request.Content.ReadAsByteArrayAsync(cancellationToken) : null;
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent("{\"status\":\"ok\"}", Encoding.UTF8, "application/json")
            };
        }
    }

    private sealed class AlwaysMissingPlexService : IPlexService
    {
        public Task<PlexQueryResult> QueryPlexLibraryAsync(
            string title,
            int? year = null,
            string? plexUrl = null,
            string? plexToken = null,
            string? existingInventoryPath = null,
            CancellationToken cancellationToken = default)
        {
            return Task.FromResult(new PlexQueryResult(false, title, year, "None"));
        }

        public Task<PlexServerStatusResult> GetServerStatusAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new PlexServerStatusResult(false, null, null, null, [], "Stub"));
    }

    private sealed class RecordingLogger<T> : Microsoft.Extensions.Logging.ILogger<T>
    {
        public List<(Microsoft.Extensions.Logging.LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(
            Microsoft.Extensions.Logging.LogLevel logLevel,
            Microsoft.Extensions.Logging.EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Entries.Add((logLevel, formatter(state, exception)));
        }
    }

    private sealed class FakeSocketModeClient(int failuresBeforeSuccess) : SlackNet.ISlackSocketModeClient
    {
        public int ConnectAttempts { get; private set; }
        public bool Connected { get; private set; }

        public Task Connect(SlackNet.SocketMode.SocketModeConnectionOptions? connectionOptions = null, CancellationToken cancellationToken = default)
        {
            ConnectAttempts++;
            if (ConnectAttempts <= failuresBeforeSuccess)
            {
                throw new HttpRequestException("Transient DNS failure");
            }
            Connected = true;
            return Task.CompletedTask;
        }

        public void Disconnect()
        {
            Connected = false;
        }

        public Task DisconnectAsync()
        {
            Connected = false;
            return Task.CompletedTask;
        }

        public Task DisconnectAsync(CancellationToken cancellationToken = default)
        {
            Connected = false;
            return Task.CompletedTask;
        }

        public void Dispose() { }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private class MockDispatcher : IMediaSyncDispatcher
    {
        public Task<DispatchResult> DispatchApprovedCandidatesAsync(
            string? batchId,
            IEnumerable<int> indices,
            string requestedBy,
            string? webhookUrl = null,
            string? webhookSecret = null,
            CancellationToken cancellationToken = default)
        {
            return Task.FromResult(new DispatchResult(
                true,
                batchId ?? "mock-batch",
                [],
                [],
                "✅ Dispatched mock items"));
        }

        public Task<DispatchResult> DispatchDirectQueryAsync(
            string query,
            string requestedBy,
            string? webhookUrl = null,
            string? webhookSecret = null,
            CancellationToken cancellationToken = default)
        {
            return Task.FromResult(new DispatchResult(
                true,
                "direct-mock",
                [],
                [],
                $"✅ Dispatched {query}"));
        }

        public Task<string> GetSyncStatusAsync(
            string? webhookUrl = null,
            string? webhookSecret = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult("mock status");

        public Task<string> TriggerLibraryOrganizeAsync(
            bool dryRun = true,
            string? webhookUrl = null,
            string? webhookSecret = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult("mock organize");
    }

    [Fact]
    public async Task MediaSyncDispatcher_DispatchDirectQuery_ParsesTitleYearAndMediaType()
    {
        var handler = new CaptureRequestHttpHandler();
        var dispatcher = new MediaSyncDispatcher(
            new HttpClient(handler),
            new CandidateStateStore(),
            new AlwaysMissingPlexService());

        var result = await dispatcher.DispatchDirectQueryAsync(
            "tv: Severance 2022",
            "slack:U0CHW3DMRM2",
            webhookUrl: "http://media-sync.local:5050/api/v1/sync/trigger",
            webhookSecret: "test-secret");

        result.Dispatched.Should().BeTrue();
        handler.LastBody.Should().NotBeNull();
        var capturedBody = Encoding.UTF8.GetString(handler.LastBody!);
        capturedBody.Should().Contain("\"title\":\"Severance\"");
        capturedBody.Should().Contain("\"year\":2022");
        capturedBody.Should().Contain("\"media_type\":\"TV\"");
    }

    [Fact]
    public async Task DownloadCommandHandler_ShouldDispatchDirectTitle_WhenTitleContainsNumbers()
    {
        var guard = new AuthorizationGuard("U_AUTHORIZED");
        var limiter = new RateLimiter();
        var store = new CandidateStateStore();
        var dispatcher = new MockDispatcher();
        var handler = new Jarvis.Sharp.Slack.DownloadCommandHandler(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Jarvis.Sharp.Slack.DownloadCommandHandler>.Instance,
            guard,
            limiter,
            store,
            dispatcher);

        var command = new SlackNet.Interaction.SlashCommand
        {
            UserId = "U_AUTHORIZED",
            Text = "Batman Knightfall Part 2: Knightquest"
        };

        var response = await handler.Handle(command);
        response.ResponseType.Should().Be(SlackNet.Interaction.ResponseType.InChannel);
        response.Message.Text.Should().Contain("Batman Knightfall Part 2: Knightquest");
    }

    [Fact]
    public async Task AgentBridge_AskAsync_ShouldReturnGuidance_WhenPromptIsEmpty()
    {
        var bridge = new AgentBridge(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AgentBridge>.Instance,
            new StubKubernetesDiagnostics(),
            agyBinary: "/nonexistent/agy");

        var reply = await bridge.AskAsync("   ");
        reply.Should().Be("Please provide a non-empty prompt for Antigravity.");
    }

    [Fact]
    public async Task AgentBridge_AskAsync_ShouldUseGeminiApi_WhenApiKeyConfigured()
    {
        var handler = new StubGeminiHttpHandler(
            System.Net.HttpStatusCode.OK,
            """{"candidates":[{"content":{"parts":[{"text":"Hi from Gemini!"}]}}]}""");
        var bridge = new AgentBridge(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AgentBridge>.Instance,
            new StubKubernetesDiagnostics(),
            httpClient: new HttpClient(handler),
            geminiApiKey: "test-gemini-key",
            geminiModel: "gemini-3.8-flash");

        var reply = await bridge.AskAsync("say hi", new Dictionary<string, string> { ["slack_user"] = "U123" });

        reply.Should().Be("Hi from Gemini!");
        handler.LastRequest.Should().NotBeNull();
        handler.LastRequest!.RequestUri!.ToString().Should().Contain("models/gemini-3.8-flash:generateContent");
        handler.LastRequest.Headers.GetValues("x-goog-api-key").Single().Should().Be("test-gemini-key");
    }

    [Fact]
    public async Task AgentBridge_AskAsync_ShouldReturnErrorNotice_WhenGeminiApiFails()
    {
        var handler = new StubGeminiHttpHandler(System.Net.HttpStatusCode.Unauthorized, """{"error":"bad key"}""");
        var bridge = new AgentBridge(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AgentBridge>.Instance,
            new StubKubernetesDiagnostics(),
            httpClient: new HttpClient(handler),
            geminiApiKey: "bad-key");

        var reply = await bridge.AskAsync("say hi");
        reply.Should().Contain("HTTP 401");
    }

    [Fact]
    public async Task AgentBridge_AskAsync_ShouldFallbackToNextModel_WhenPrimaryModelReturns503()
    {
        var requestedUris = new List<string>();
        var seqHandler = new SequenceGeminiHttpHandler(req =>
        {
            requestedUris.Add(req.RequestUri!.ToString());
            if (requestedUris.Count == 1)
            {
                return new HttpResponseMessage(System.Net.HttpStatusCode.ServiceUnavailable)
                {
                    Content = new StringContent("""{"error":{"code":503}}""", Encoding.UTF8, "application/json")
                };
            }

            return new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent("""{"candidates":[{"content":{"parts":[{"text":"Fallback ok!"}]}}]}""", Encoding.UTF8, "application/json")
            };
        });

        var bridge = new AgentBridge(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AgentBridge>.Instance,
            new StubKubernetesDiagnostics(),
            httpClient: new HttpClient(seqHandler),
            geminiApiKey: "test-gemini-key",
            geminiModel: "gemini-3.8-flash");

        var reply = await bridge.AskAsync("say hi");

        reply.Should().Be("Fallback ok!");
        requestedUris.Should().HaveCount(2);
        requestedUris[0].Should().Contain("models/gemini-3.8-flash:generateContent");
        requestedUris[1].Should().Contain("models/gemini-3.5-flash-lite:generateContent");
    }

    [Fact]
    public async Task AgyCommandHandler_ShouldAckImmediatelyAndPostToResponseUrl_WhenResponseUrlPresent()
    {
        var tcs = new TaskCompletionSource<string>();
        var responseHandler = new CallbackHttpHandler(body => tcs.TrySetResult(body));
        var bridge = new StubAgentBridge("Hello from Jarvis!");
        var handler = new Jarvis.Sharp.Slack.AgyCommandHandler(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Jarvis.Sharp.Slack.AgyCommandHandler>.Instance,
            new AuthorizationGuard("U_AUTH"),
            new RateLimiter(),
            bridge,
            httpClient: new HttpClient(responseHandler));

        var command = new SlackNet.Interaction.SlashCommand
        {
            UserId = "U_AUTH",
            ChannelId = "C123",
            Text = "say hi",
            ResponseUrl = "https://hooks.slack.com/commands/test/123"
        };

        var ack = await handler.Handle(command);
        ack.ResponseType.Should().Be(SlackNet.Interaction.ResponseType.Ephemeral);
        ack.Message.Text.Should().Contain("Asking Antigravity");

        var postedBody = await tcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        postedBody.Should().Contain("Hello from Jarvis!");
        postedBody.Should().Contain("\"response_type\":\"in_channel\"");
    }

    private sealed class StubAgentBridge(string reply) : IAgentBridge
    {
        public Task<string> AskAsync(string prompt, IDictionary<string, string>? context = null, CancellationToken cancellationToken = default)
            => Task.FromResult(reply);
        public Task<string> TriageAlertAsync(string alertText, string @namespace, string deployment, string pod, CancellationToken cancellationToken = default)
            => Task.FromResult(reply);
    }

    private sealed class SequenceGeminiHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }

    private sealed class StubGeminiHttpHandler(System.Net.HttpStatusCode statusCode, string body) : HttpMessageHandler
    {
        public HttpRequestMessage? LastRequest { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastRequest = request;
            return Task.FromResult(new HttpResponseMessage(statusCode)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class CallbackHttpHandler(Action<string> onBody) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content != null ? await request.Content.ReadAsStringAsync(cancellationToken) : string.Empty;
            onBody(body);
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK);
        }
    }

    [Fact]
    public async Task AgentBridge_AskAsync_ShouldReturnFriendlyNotice_WhenBinaryIsMissing()
    {
        var bridge = new AgentBridge(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<AgentBridge>.Instance,
            new StubKubernetesDiagnostics(),
            agyBinary: "/nonexistent/agy-binary-path");

        var reply = await bridge.AskAsync("check cluster status");
        reply.Should().Contain("Antigravity CLI (`/nonexistent/agy-binary-path`) invocation notice:");
    }

    [Fact]
    public async Task AgentBridge_AskAsync_ShouldPassWorkspaceAddDir_WhenWorkspaceExists()
    {
        var tempWorkspace = Path.Combine(Path.GetTempPath(), $"jarvis-agy-ws-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempWorkspace);
        try
        {
            var bridge = new AgentBridge(
                Microsoft.Extensions.Logging.Abstractions.NullLogger<AgentBridge>.Instance,
                new StubKubernetesDiagnostics(),
                agyBinary: "/bin/echo",
                agyWorkspace: tempWorkspace);

            var reply = await bridge.AskAsync("status", new Dictionary<string, string> { ["channel_id"] = "C123" });
            reply.Should().Contain($"--add-dir {tempWorkspace}");
            reply.Should().Contain("--prompt");
            reply.Should().Contain("channel_id: C123");
        }
        finally
        {
            Directory.Delete(tempWorkspace, recursive: true);
        }
    }

    private sealed class StubKubernetesDiagnostics : IKubernetesDiagnostics
    {
        public Task<PodDiagnosticsResult> GetPodDiagnosticsAsync(string ns, string pod, int tailLines = 80, CancellationToken cancellationToken = default)
            => Task.FromResult(new PodDiagnosticsResult(ns, pod, true, "Running", "ok"));

        public Task<IReadOnlyList<KubernetesEventEntry>> ListNamespaceEventsAsync(string ns, string? involvedObjectName = null, int limit = 30, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<KubernetesEventEntry>>([]);

        public Task<WorkloadStatusResult> GetWorkloadStatusAsync(string ns, string workloadName, string kind = "Deployment", CancellationToken cancellationToken = default)
            => Task.FromResult(new WorkloadStatusResult(ns, kind, workloadName, true, 1, 1, 1, "Available=True"));

        public Task<RestartDeploymentResult> RestartDeploymentAsync(string ns, string deployment, CancellationToken cancellationToken = default)
            => Task.FromResult(new RestartDeploymentResult(ns, deployment, true, "restarted"));
    }

    [Fact]
    public void SlackChannelRouter_ShouldIsolateActivityChannel_AndFallbackToAlertsChannelWhenUnset()
    {
        var isolated = new Jarvis.Sharp.Slack.SlackChannelRouter(k => k switch
        {
            "SLACK_ALERTS_CHANNEL" => "C_ALERTS",
            "SLACK_ACTIVITY_CHANNEL" => "C_ACTIVITY",
            _ => null
        });
        isolated.AlertsChannelId.Should().Be("C_ALERTS");
        isolated.ActivityChannelId.Should().Be("C_ACTIVITY");
        isolated.HasDedicatedActivityChannel.Should().BeTrue();

        var fallback = new Jarvis.Sharp.Slack.SlackChannelRouter(k => k switch
        {
            "SLACK_ALERTS_CHANNEL" => "C_ALERTS",
            _ => null
        });
        fallback.AlertsChannelId.Should().Be("C_ALERTS");
        fallback.ActivityChannelId.Should().Be("C_ALERTS");
        fallback.HasDedicatedActivityChannel.Should().BeFalse();

        Jarvis.Sharp.Slack.SlackChannelRouter.IsRoutineActivityMessage(":arrow_down: *Download Started* (Movies)").Should().BeTrue();
        Jarvis.Sharp.Slack.SlackChannelRouter.IsRoutineActivityMessage(":sparkles: *Movie Quality Upgrade Found*").Should().BeTrue();
        Jarvis.Sharp.Slack.SlackChannelRouter.IsRoutineActivityMessage("[FIRING] K3s Pod CrashLooping namespace=media").Should().BeFalse();
    }

    [Fact]
    public async Task ProgressAndDownloadStatusCommands_ShouldQueryMediaSyncStatusAndFormatProgressBars()
    {
        const string statusJson = """
        {
          "status": "ok",
          "active_downloads": [
            {
              "hash": "abc123",
              "name": "Inception.2010.2160p.UHD.BluRay.x265.mkv",
              "progress_percent": 62.5,
              "download_speed_bps": 15728640,
              "eta_seconds": 185,
              "is_upgrade": true
            }
          ],
          "pending_transfers": [],
          "recent_synced": [
            { "title": "Dune: Part Two 2024", "is_upgrade": false }
          ]
        }
        """;

        var httpHandler = new StubGeminiHttpHandler(System.Net.HttpStatusCode.OK, statusJson);
        var origUrl = Environment.GetEnvironmentVariable("MEDIA_SYNC_WEBHOOK_URL");
        var origSecret = Environment.GetEnvironmentVariable("WEBHOOK_SECRET_TOKEN");
        try
        {
            Environment.SetEnvironmentVariable("MEDIA_SYNC_WEBHOOK_URL", "http://media-sync.local:5050/api/v1/sync/trigger");
            Environment.SetEnvironmentVariable("WEBHOOK_SECRET_TOKEN", "test-shared-secret-12345");

            var stateStore = new CandidateStateStore();
            var dispatcher = new MediaSyncDispatcher(new HttpClient(httpHandler), stateStore, new AlwaysMissingPlexService());
            var auth = new AuthorizationGuard("U_ADMIN");
            var limiter = new RateLimiter();

            var progressHandler = new Jarvis.Sharp.Slack.ProgressCommandHandler(
                Microsoft.Extensions.Logging.Abstractions.NullLogger<Jarvis.Sharp.Slack.ProgressCommandHandler>.Instance,
                auth,
                limiter,
                dispatcher);

            var resp = await progressHandler.Handle(new SlackNet.Interaction.SlashCommand
            {
                UserId = "U_ADMIN",
                ChannelId = "C_ACTIVITY",
                Command = "/progress"
            });

            resp.ResponseType.Should().Be(SlackNet.Interaction.ResponseType.InChannel);
            resp.Message.Text.Should().Contain("62.5%");
            resp.Message.Text.Should().Contain("15.0 MB/s");
            resp.Message.Text.Should().Contain("Quality Upgrade");
            resp.Message.Text.Should().Contain("Dune: Part Two 2024");
            httpHandler.LastRequest!.RequestUri!.ToString().Should().Be("http://media-sync.local:5050/api/v1/sync/status");

            var downloadHandler = new Jarvis.Sharp.Slack.DownloadCommandHandler(
                Microsoft.Extensions.Logging.Abstractions.NullLogger<Jarvis.Sharp.Slack.DownloadCommandHandler>.Instance,
                auth,
                limiter,
                stateStore,
                dispatcher);

            var dlStatusResp = await downloadHandler.Handle(new SlackNet.Interaction.SlashCommand
            {
                UserId = "U_ADMIN",
                ChannelId = "C_ACTIVITY",
                Command = "/download",
                Text = "status"
            });
            dlStatusResp.Message.Text.Should().Contain("62.5%");
        }
        finally
        {
            Environment.SetEnvironmentVariable("MEDIA_SYNC_WEBHOOK_URL", origUrl);
            Environment.SetEnvironmentVariable("WEBHOOK_SECRET_TOKEN", origSecret);
        }
    }
}
