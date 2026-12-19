namespace Jarvis.Sharp.Services;

using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Jarvis.Sharp.Security;
using Jarvis.Sharp.State;
using Sync.Sharp.Models;
using Sync.Sharp.Services;

public record DispatchResult(
    bool Dispatched,
    string BatchId,
    IReadOnlyList<CandidateItem> Approved,
    IReadOnlyList<CandidateItem> SkippedExisting,
    string SummaryText,
    int? StatusCode = null
);

public interface IMediaSyncDispatcher
{
    Task<DispatchResult> DispatchApprovedCandidatesAsync(
        string? batchId,
        IEnumerable<int> indices,
        string requestedBy,
        string? webhookUrl = null,
        string? webhookSecret = null,
        CancellationToken cancellationToken = default);

    Task<DispatchResult> DispatchDirectQueryAsync(
        string query,
        string requestedBy,
        string? webhookUrl = null,
        string? webhookSecret = null,
        CancellationToken cancellationToken = default);

    Task<string> GetSyncStatusAsync(
        string? webhookUrl = null,
        string? webhookSecret = null,
        CancellationToken cancellationToken = default);

    Task<string> TriggerLibraryOrganizeAsync(
        bool dryRun = true,
        string? webhookUrl = null,
        string? webhookSecret = null,
        CancellationToken cancellationToken = default);
}

public class MediaSyncDispatcher(
    HttpClient httpClient,
    CandidateStateStore stateStore,
    IPlexService plexService) : IMediaSyncDispatcher
{
    private static readonly JsonSerializerOptions TriggerPayloadJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public async Task<DispatchResult> DispatchApprovedCandidatesAsync(
        string? batchId,
        IEnumerable<int> indices,
        string requestedBy,
        string? webhookUrl = null,
        string? webhookSecret = null,
        CancellationToken cancellationToken = default)
    {
        var batch = stateStore.GetBatch(batchId);
        if (batch == null)
        {
            return new DispatchResult(
                false,
                batchId ?? "none",
                [],
                [],
                "Candidate batch not found or expired (24h TTL).");
        }

        var selected = stateStore.ResolveIndices(batch.BatchId, indices);
        if (selected.Count == 0)
        {
            return new DispatchResult(
                false,
                batch.BatchId,
                [],
                [],
                "No valid candidates matched the provided indices.");
        }

        return await DispatchItemsAsync(
            batch.BatchId,
            selected,
            requestedBy,
            webhookUrl,
            webhookSecret,
            cancellationToken);
    }

    public async Task<DispatchResult> DispatchDirectQueryAsync(
        string query,
        string requestedBy,
        string? webhookUrl = null,
        string? webhookSecret = null,
        CancellationToken cancellationToken = default)
    {
        var item = ParseDirectQuery(query);
        var batchId = $"direct:{Guid.NewGuid():N}";
        return await DispatchItemsAsync(
            batchId,
            new[] { item },
            requestedBy,
            webhookUrl,
            webhookSecret,
            cancellationToken);
    }

    private static CandidateItem ParseDirectQuery(string rawQuery)
    {
        var text = rawQuery.Trim();
        var mediaType = "Movie";

        if (text.StartsWith("tv:", StringComparison.OrdinalIgnoreCase))
        {
            mediaType = "TV";
            text = text[3..].Trim();
        }
        else if (text.StartsWith("movie:", StringComparison.OrdinalIgnoreCase))
        {
            mediaType = "Movie";
            text = text[6..].Trim();
        }
        else if (text.StartsWith("movies:", StringComparison.OrdinalIgnoreCase))
        {
            mediaType = "Movie";
            text = text[7..].Trim();
        }

        int? year = null;
        var yearMatch = Regex.Match(text, @"\s+\(?(19\d\d|20\d\d)\)?$");
        if (yearMatch.Success && int.TryParse(yearMatch.Groups[1].Value, out var parsedYear))
        {
            year = parsedYear;
            text = text[..yearMatch.Index].Trim();
        }

        var normalizedCategory = MediaCategoryParser.FromStringOrDefault(mediaType);
        var canonicalMediaType = normalizedCategory == MediaCategory.Tv ? "TV" : "Movie";
        return new CandidateItem(1, text, year, canonicalMediaType);
    }

    private async Task<DispatchResult> DispatchItemsAsync(
        string batchId,
        IReadOnlyList<CandidateItem> selected,
        string requestedBy,
        string? webhookUrl,
        string? webhookSecret,
        CancellationToken cancellationToken)
    {
        var approved = new List<CandidateItem>();
        var skipped = new List<CandidateItem>();

        foreach (var item in selected)
        {
            var plexCheck = await plexService.QueryPlexLibraryAsync(item.Title, item.Year, cancellationToken: cancellationToken);
            if (plexCheck.Exists)
            {
                skipped.Add(item);
            }
            else
            {
                approved.Add(item);
            }
        }

        if (approved.Count == 0)
        {
            return new DispatchResult(
                false,
                batchId,
                approved.AsReadOnly(),
                skipped.AsReadOnly(),
                "All selected items already exist in the Plex library; nothing dispatched.");
        }

        var resolvedUrl = webhookUrl ?? Environment.GetEnvironmentVariable("MEDIA_SYNC_WEBHOOK_URL");
        var resolvedSecret = webhookSecret ?? Environment.GetEnvironmentVariable("WEBHOOK_SECRET_TOKEN");

        if (string.IsNullOrWhiteSpace(resolvedUrl) || string.IsNullOrWhiteSpace(resolvedSecret))
        {
            throw new InvalidOperationException("MEDIA_SYNC_WEBHOOK_URL and WEBHOOK_SECRET_TOKEN must be configured.");
        }

        // Reuse Sync.Sharp canonical JarvisTriggerPayload & JarvisCandidateItem wire contract
        var triggerItems = approved
            .Select(item => new JarvisCandidateItem(
                Title: item.Title,
                Year: item.Year,
                Category: MediaCategoryParser.FromStringOrDefault(item.MediaType).ToNormalizedString(),
                MediaType: item.MediaType))
            .ToList()
            .AsReadOnly();

        var payload = new JarvisTriggerPayload(
            BatchId: batchId,
            RequestedBy: requestedBy,
            Items: triggerItems);

        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(payload, TriggerPayloadJsonOptions);
        var signature = HmacSigner.ComputeSignature(resolvedSecret, jsonBytes);

        using var request = new HttpRequestMessage(HttpMethod.Post, resolvedUrl);
        request.Content = new ByteArrayContent(jsonBytes);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        request.Headers.Add("X-Signature-SHA256", signature);

        var response = await httpClient.SendAsync(request, cancellationToken);
        var summary = $"Dispatched {approved.Count} item(s) to media-sync: [{string.Join(", ", approved.Select(a => a.Year.HasValue ? $"{a.Title} ({a.Year})" : a.Title))}].";
        if (skipped.Count > 0)
        {
            summary += $" Skipped pre-existing: [{string.Join(", ", skipped.Select(s => s.Title))}].";
        }

        return new DispatchResult(
            response.IsSuccessStatusCode,
            batchId,
            approved.AsReadOnly(),
            skipped.AsReadOnly(),
            summary,
            (int)response.StatusCode);
    }

    public async Task<string> GetSyncStatusAsync(
        string? webhookUrl = null,
        string? webhookSecret = null,
        CancellationToken cancellationToken = default)
    {
        var (baseUri, secret) = ResolveEndpointAndSecret(webhookUrl, webhookSecret);
        var statusUri = new Uri(baseUri, "/api/v1/sync/status");
        var signature = HmacSigner.ComputeSignature(secret, []);

        using var req = new HttpRequestMessage(HttpMethod.Get, statusUri);
        req.Headers.Add("X-Signature-SHA256", signature);

        using var resp = await httpClient.SendAsync(req, cancellationToken);
        var raw = await resp.Content.ReadAsStringAsync(cancellationToken);
        if (!resp.IsSuccessStatusCode)
        {
            return $"⚠️ `media-sync` status query returned HTTP {(int)resp.StatusCode}.";
        }

        return FormatSyncStatusMarkdown(raw);
    }

    public async Task<string> TriggerLibraryOrganizeAsync(
        bool dryRun = true,
        string? webhookUrl = null,
        string? webhookSecret = null,
        CancellationToken cancellationToken = default)
    {
        var (baseUri, secret) = ResolveEndpointAndSecret(webhookUrl, webhookSecret);
        var organizeUri = new Uri(baseUri, $"/api/v1/library/organize?dryRun={(dryRun ? "true" : "false")}");
        var bodyBytes = Array.Empty<byte>();
        var signature = HmacSigner.ComputeSignature(secret, bodyBytes);

        using var req = new HttpRequestMessage(HttpMethod.Post, organizeUri)
        {
            Content = new ByteArrayContent(bodyBytes)
        };
        req.Headers.Add("X-Signature-SHA256", signature);

        using var resp = await httpClient.SendAsync(req, cancellationToken);
        var raw = await resp.Content.ReadAsStringAsync(cancellationToken);
        if (!resp.IsSuccessStatusCode)
        {
            return $"⚠️ `media-sync` library organizer returned HTTP {(int)resp.StatusCode}.";
        }

        using var doc = JsonDocument.Parse(raw);
        var root = doc.RootElement;
        var scanned = root.TryGetProperty("scanned_movies", out var sc) ? sc.GetInt32() : 0;
        var already = root.TryGetProperty("already_organized_count", out var ao) ? ao.GetInt32() : 0;
        var movesCount = root.TryGetProperty("moves", out var mv) && mv.ValueKind == JsonValueKind.Array ? mv.GetArrayLength() : 0;
        var modeLabel = dryRun ? "Dry-Run Preview" : "Executed";
        return $"🗂️ *Plex Library Organizer ({modeLabel})*\n• *Scanned:* {scanned} movie(s)\n• *Already in `Title (Year)/` folders:* {already}\n• *Moves {(dryRun ? "Planned" : "Completed")}:* {movesCount}";
    }

    private static (Uri BaseUri, string Secret) ResolveEndpointAndSecret(string? webhookUrl, string? webhookSecret)
    {
        var resolvedUrl = webhookUrl ?? Environment.GetEnvironmentVariable("MEDIA_SYNC_WEBHOOK_URL");
        var resolvedSecret = webhookSecret ?? Environment.GetEnvironmentVariable("WEBHOOK_SECRET_TOKEN");
        if (string.IsNullOrWhiteSpace(resolvedUrl) || string.IsNullOrWhiteSpace(resolvedSecret))
        {
            throw new InvalidOperationException("MEDIA_SYNC_WEBHOOK_URL and WEBHOOK_SECRET_TOKEN must be configured.");
        }

        var fullUri = new Uri(resolvedUrl, UriKind.Absolute);
        var baseUri = new Uri($"{fullUri.Scheme}://{fullUri.Authority}");
        return (baseUri, resolvedSecret);
    }

    public static string FormatSyncStatusMarkdown(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var lines = new List<string> { "📡 *Media-Sync Pipeline Status*" };

        var activeCount = 0;
        if (root.TryGetProperty("active_downloads", out var active) && active.ValueKind == JsonValueKind.Array)
        {
            activeCount = active.GetArrayLength();
            if (activeCount > 0)
            {
                lines.Add($"\n*⬇️ Active Downloads ({activeCount}):*");
                foreach (var item in active.EnumerateArray())
                {
                    var name = item.TryGetProperty("name", out var n) ? n.GetString() : "Unknown";
                    var pct = item.TryGetProperty("progress_percent", out var p) ? p.GetDouble() : 0.0;
                    var speed = item.TryGetProperty("download_speed_bps", out var sp) ? sp.GetInt64() : 0L;
                    var eta = item.TryGetProperty("eta_seconds", out var et) ? et.GetInt64() : -1L;
                    var isUpgrade = item.TryGetProperty("is_upgrade", out var up) && up.GetBoolean();
                    var badge = isUpgrade ? " ✨ _(Quality Upgrade)_" : string.Empty;
                    var bar = BuildProgressBar((int)Math.Round(pct));
                    var details = $"`{bar}` *{pct:F1}%*";
                    if (speed > 0)
                    {
                        details += $" • {FormatBytes(speed)}/s";
                    }
                    if (eta is > 0 and < 8640000)
                    {
                        var ts = TimeSpan.FromSeconds(eta);
                        details += ts.TotalHours >= 1
                            ? $" • ETA {(int)ts.TotalHours}h {ts.Minutes}m"
                            : $" • ETA {ts.Minutes}m {ts.Seconds}s";
                    }
                    lines.Add($"• `{name}`{badge}\n  {details}");
                }
            }
        }

        var transferCount = 0;
        if (root.TryGetProperty("pending_transfers", out var transfers) && transfers.ValueKind == JsonValueKind.Array)
        {
            transferCount = transfers.GetArrayLength();
            if (transferCount > 0)
            {
                lines.Add($"\n*📤 Pending NAS Transfers ({transferCount}):*");
                foreach (var item in transfers.EnumerateArray())
                {
                    var name = item.TryGetProperty("name", out var n) ? n.GetString() : "Unknown";
                    lines.Add($"• `{name}`");
                }
            }
        }

        if (activeCount == 0 && transferCount == 0)
        {
            lines.Add("• _No active BitTorrent downloads or pending transfers right now._");
        }

        if (root.TryGetProperty("recent_synced", out var synced) &&
            synced.ValueKind == JsonValueKind.Array &&
            synced.GetArrayLength() > 0)
        {
            lines.Add("\n*✅ Recently Synced to Plex/NAS:*");
            foreach (var item in synced.EnumerateArray())
            {
                var title = item.TryGetProperty("title", out var t) ? t.GetString() : "Unknown";
                var isUpgrade = item.TryGetProperty("is_upgrade", out var up) && up.GetBoolean();
                var suffix = isUpgrade ? " _(Upgraded)_" : string.Empty;
                lines.Add($"• `{title}`{suffix}");
            }
        }

        return string.Join('\n', lines);
    }

    private static string BuildProgressBar(int percent, int width = 10)
    {
        var clamped = Math.Clamp(percent, 0, 100);
        var filled = (int)Math.Round(clamped / 100.0 * width);
        return $"{new string('█', filled)}{new string('░', Math.Max(0, width - filled))}";
    }

    private static string FormatBytes(long bytes)
    {
        const double gb = 1024.0 * 1024.0 * 1024.0;
        const double mb = 1024.0 * 1024.0;
        return bytes >= gb ? $"{bytes / gb:F2} GB" : $"{bytes / mb:F1} MB";
    }
}
