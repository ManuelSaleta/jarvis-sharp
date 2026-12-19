namespace Jarvis.Sharp.Mcp;

using System.IO.Pipelines;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

public interface IMcpLoopbackSession : IAsyncDisposable
{
    McpClient Client { get; }
}

public interface IMcpClientFactory
{
    Task<IMcpLoopbackSession> CreateSessionAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Spawns an in-memory duplex pipe connecting an <see cref="McpClient"/> directly to the local <see cref="McpServer"/>
/// so embedded harnesses and HITL executors discover and invoke tools over standard MCP JSON-RPC with zero socket overhead.
/// </summary>
public sealed class LoopbackMcpClientFactory(
    IServiceProvider serviceProvider,
    IOptions<McpServerOptions> serverOptions,
    ILoggerFactory loggerFactory) : IMcpClientFactory
{
    public async Task<IMcpLoopbackSession> CreateSessionAsync(CancellationToken cancellationToken = default)
    {
        var clientToServer = new Pipe();
        var serverToClient = new Pipe();

        var serverTransport = new StreamServerTransport(
            clientToServer.Reader.AsStream(),
            serverToClient.Writer.AsStream(),
            "jarvis-sharp-loopback",
            loggerFactory);

        var clientTransport = new StreamClientTransport(
            clientToServer.Writer.AsStream(),
            serverToClient.Reader.AsStream(),
            loggerFactory);

        var serverCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var mcpServer = McpServer.Create(serverTransport, serverOptions.Value, loggerFactory, serviceProvider);
        var serverRunTask = mcpServer.RunAsync(serverCts.Token);

        try
        {
            var client = await McpClient.CreateAsync(
                clientTransport,
                loggerFactory: loggerFactory,
                cancellationToken: cancellationToken);

            return new LoopbackSession(client, mcpServer, serverTransport, clientToServer, serverToClient, serverCts, serverRunTask);
        }
        catch
        {
            await serverCts.CancelAsync();
            await mcpServer.DisposeAsync();
            await serverTransport.DisposeAsync();
            serverCts.Dispose();
            throw;
        }
    }

    private sealed class LoopbackSession(
        McpClient client,
        McpServer server,
        StreamServerTransport serverTransport,
        Pipe clientToServer,
        Pipe serverToClient,
        CancellationTokenSource serverCts,
        Task serverRunTask) : IMcpLoopbackSession
    {

        public McpClient Client { get; } = client;

        public async ValueTask DisposeAsync()
        {
            try
            {
                await Client.DisposeAsync();
            }
            catch
            {
                // Ignore client shutdown exceptions
            }

            try
            {
                await clientToServer.Writer.CompleteAsync();
                await serverToClient.Writer.CompleteAsync();
                await serverCts.CancelAsync();
            }
            catch
            {
                // Ignore pipe completion errors
            }

            try
            {
                await serverRunTask;
            }
            catch
            {
                // Expected OperationCanceledException on shutdown
            }

            await server.DisposeAsync();
            await serverTransport.DisposeAsync();
            serverCts.Dispose();
        }
    }
}
