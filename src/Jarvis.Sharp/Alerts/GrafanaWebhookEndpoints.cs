namespace Jarvis.Sharp.Alerts;

using System.Text.Json;
using Jarvis.Sharp.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

public static class GrafanaWebhookEndpoints
{
    public const int MaxRequestBodyBytes = 1024 * 1024; // 1 MiB

    private static readonly JsonSerializerOptions WebhookJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static IEndpointConventionBuilder MapGrafanaAlertWebhook(
        this IEndpointRouteBuilder endpoints,
        string pattern = "/api/v1/alerts/grafana")
    {
        return endpoints.MapPost(pattern, async (
            HttpContext httpContext,
            GrafanaAlertIngestionQueue queue,
            CancellationToken cancellationToken) =>
        {
            var dedicatedToken = Environment.GetEnvironmentVariable("GRAFANA_WEBHOOK_TOKEN")?.Trim();
            var sharedToken = Environment.GetEnvironmentVariable("WEBHOOK_SECRET_TOKEN")?.Trim();
            var expectedSecret = !string.IsNullOrWhiteSpace(dedicatedToken) ? dedicatedToken : sharedToken;

            if (string.IsNullOrWhiteSpace(expectedSecret))
            {
                return Results.Json(new { error = "Webhook authentication secret is not configured." }, statusCode: StatusCodes.Status503ServiceUnavailable);
            }

            if (httpContext.Request.ContentLength is > MaxRequestBodyBytes)
            {
                return Results.Json(
                    new { error = $"Grafana webhook payload exceeds maximum allowed size of {MaxRequestBodyBytes} bytes." },
                    statusCode: StatusCodes.Status413PayloadTooLarge);
            }

            using var ms = new MemoryStream();
            var buffer = new byte[8192];
            int totalRead = 0;
            int bytesRead;
            while ((bytesRead = await httpContext.Request.Body.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)) > 0)
            {
                totalRead += bytesRead;
                if (totalRead > MaxRequestBodyBytes)
                {
                    return Results.Json(
                        new { error = $"Grafana webhook payload exceeds maximum allowed size of {MaxRequestBodyBytes} bytes." },
                        statusCode: StatusCodes.Status413PayloadTooLarge);
                }

                ms.Write(buffer, 0, bytesRead);
            }

            var rawBytes = ms.ToArray();

            var authHeader = httpContext.Request.Headers.Authorization.ToString();
            var signatureHeader = httpContext.Request.Headers["X-Signature-SHA256"].ToString();

            var isBearerValid = HmacSigner.VerifyBearerToken(expectedSecret, authHeader);
            var isHmacValid = !isBearerValid && HmacSigner.VerifySignature(expectedSecret, rawBytes, signatureHeader);

            if (!isBearerValid && !isHmacValid)
            {
                return Results.Json(new { error = "Unauthorized Grafana webhook request." }, statusCode: StatusCodes.Status401Unauthorized);
            }

            GrafanaWebhookPayload? payload;
            try
            {
                payload = JsonSerializer.Deserialize<GrafanaWebhookPayload>(rawBytes, WebhookJsonOptions);
            }
            catch (JsonException)
            {
                return Results.BadRequest(new { error = "Malformed Grafana Unified Alerting JSON payload." });
            }

            if (payload == null)
            {
                return Results.BadRequest(new { error = "Empty Grafana webhook payload." });
            }

            if (payload.Alerts == null)
            {
                return Results.BadRequest(new { error = "Grafana webhook 'alerts' field must not be null." });
            }

            if (payload.Alerts.Any(a => a == null || a.Labels == null || a.Annotations == null))
            {
                return Results.BadRequest(new { error = "Grafana webhook contains a null alert item or null labels/annotations map." });
            }

            await queue.EnqueueAsync(payload, cancellationToken);

            return Results.Accepted(value: new
            {
                status = "accepted",
                alert_status = payload.Status,
                queued_alerts = payload.Alerts.Count
            });
        });
    }
}
