namespace Jarvis.Sharp.Services;

using System.Text.Json;
using System.Text.RegularExpressions;
using Plex.Core.Http;
using Plex.Core.Http.Models;
using Sync.Sharp.Services;

public record PlexQueryResult(bool Exists, string Title, int? Year, string Source);

public record PlexServerStatusResult(
    bool Reachable,
    string? FriendlyName,
    string? Version,
    string? Platform,
    IReadOnlyList<string> Sections,
    string? Error = null
);

public interface IPlexService
{
    Task<PlexQueryResult> QueryPlexLibraryAsync(
        string title,
        int? year = null,
        string? plexUrl = null,
        string? plexToken = null,
        string? existingInventoryPath = null,
        CancellationToken cancellationToken = default);

    Task<PlexServerStatusResult> GetServerStatusAsync(CancellationToken cancellationToken = default);
}

public partial class PlexService(IPlexClient plexClient) : IPlexService
{
    [GeneratedRegex("[^a-zA-Z0-9 ]", RegexOptions.Compiled)]
    private static partial Regex AlphanumericRegex();

    public async Task<PlexQueryResult> QueryPlexLibraryAsync(
        string title,
        int? year = null,
        string? plexUrl = null,
        string? plexToken = null,
        string? existingInventoryPath = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(title);

        var normalizedTarget = NormalizeTitle(title);
        var syncNormalizedTarget = MediaTitleMatcher.Normalize(title);
        var resolvedUrl = (plexUrl ?? Environment.GetEnvironmentVariable("PLEX_URL") ?? string.Empty).Trim().TrimEnd('/');
        var resolvedToken = (plexToken ?? Environment.GetEnvironmentVariable("PLEX_TOKEN") ?? string.Empty).Trim();
        var resolvedInventory = existingInventoryPath ?? Environment.GetEnvironmentVariable("EXISTING_MOVIES_INDEX_PATH") ?? "/state/existing-movies.json";

        if (!string.IsNullOrEmpty(resolvedUrl) && !string.IsNullOrEmpty(resolvedToken))
        {
            PlexClient? overrideClient = null;
            try
            {
                var configuredUrl = plexClient.Options.ServerUri?.ToString().TrimEnd('/') ?? string.Empty;
                var useInjectedClient =
                    string.Equals(configuredUrl, resolvedUrl, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(plexClient.Options.Token, resolvedToken, StringComparison.Ordinal);

                IPlexClient client;
                if (useInjectedClient)
                {
                    client = plexClient;
                }
                else
                {
                    overrideClient = new PlexClient(new PlexClientOptions
                    {
                        ServerUrl = resolvedUrl,
                        Token = resolvedToken,
                        Product = "Jarvis.Sharp"
                    });
                    client = overrideClient;
                }

                var response = await client.GetAsync<PlexMediaContainer>(
                    $"/search?query={Uri.EscapeDataString(title)}",
                    cancellationToken);

                var metadataList = response?.MediaContainer?.Metadata;
                if (metadataList != null)
                {
                    foreach (var item in metadataList)
                    {
                        var itemTitle = item.Title ?? string.Empty;
                        var itemYear = item.Year;

                        var titleMatches =
                            NormalizeTitle(itemTitle) == normalizedTarget ||
                            (!string.IsNullOrEmpty(syncNormalizedTarget) &&
                             MediaTitleMatcher.Normalize(itemTitle) == syncNormalizedTarget);

                        if (titleMatches &&
                            (year == null || itemYear == null || year == itemYear))
                        {
                            return new PlexQueryResult(true, itemTitle, itemYear, "Plex REST API");
                        }
                    }
                }
            }
            catch
            {
                // Fall back to local inventory on connection failure
            }
            finally
            {
                overrideClient?.Dispose();
            }
        }

        // Local Inventory JSON Fallback
        if (File.Exists(resolvedInventory))
        {
            try
            {
                var json = await File.ReadAllTextAsync(resolvedInventory, cancellationToken);
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (var elem in doc.RootElement.EnumerateArray())
                    {
                        var entryTitle = elem.TryGetProperty("title", out var t) ? t.GetString() ?? string.Empty : string.Empty;
                        var entryYear = elem.TryGetProperty("year", out var y) && y.TryGetInt32(out var py) ? py : (int?)null;

                        if (NormalizeTitle(entryTitle) == normalizedTarget)
                        {
                            if (year == null || entryYear == null || year == entryYear)
                            {
                                return new PlexQueryResult(true, entryTitle, entryYear, "Local Inventory File");
                            }
                        }
                    }
                }
            }
            catch
            {
                // Fallback returns false
            }
        }

        return new PlexQueryResult(false, title, year, "None");
    }

    public async Task<PlexServerStatusResult> GetServerStatusAsync(CancellationToken cancellationToken = default)
    {
        if (plexClient.Options.ServerUri == null)
        {
            return new PlexServerStatusResult(false, null, null, null, [], "PLEX_URL is not configured.");
        }

        try
        {
            var identity = await plexClient.GetIdentityAsync(cancellationToken);
            var capabilities = await plexClient.GetServerCapabilitiesAsync(cancellationToken);
            var sectionsList = await plexClient.GetSectionsAsync(cancellationToken);

            var sections = sectionsList
                .Select(d => $"{d.Title} ({d.Type})")
                .ToList();

            return new PlexServerStatusResult(
                true,
                capabilities?.FriendlyName ?? "Plex Media Server",
                identity?.Version ?? capabilities?.Version,
                capabilities?.Platform,
                sections.AsReadOnly());
        }
        catch (Exception ex)
        {
            return new PlexServerStatusResult(false, null, null, null, [], ex.Message);
        }
    }

    private static string NormalizeTitle(string title)
    {
        return AlphanumericRegex().Replace(title.ToLowerInvariant(), string.Empty).Trim();
    }
}
