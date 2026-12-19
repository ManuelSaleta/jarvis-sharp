namespace Jarvis.Sharp.Security;

using System.Security.Cryptography;
using System.Text;
using Sync.Sharp.Services;

public static class HmacSigner
{
    public static string ComputeSignature(string secret, byte[] payload)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            throw new ArgumentException("Secret must not be empty.", nameof(secret));
        }
        ArgumentNullException.ThrowIfNull(payload);

        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var hash = hmac.ComputeHash(payload);
        return $"sha256={Convert.ToHexStringLower(hash)}";
    }

    public static bool VerifySignature(string secret, byte[] payload, string? signatureHeader)
    {
        if (payload == null)
        {
            return false;
        }

        return HmacSignatureValidator.VerifySignature(secret, payload, signatureHeader);
    }

    public static bool VerifyBearerToken(string? expectedSecret, string? authorizationHeader)
    {
        if (string.IsNullOrWhiteSpace(expectedSecret) || string.IsNullOrWhiteSpace(authorizationHeader))
        {
            return false;
        }

        var header = authorizationHeader.Trim();
        const string bearerPrefix = "Bearer ";
        if (!header.StartsWith(bearerPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var providedToken = header[bearerPrefix.Length..].Trim();
        if (string.IsNullOrEmpty(providedToken))
        {
            return false;
        }

        var expectedBytes = Encoding.UTF8.GetBytes(expectedSecret.Trim());
        var actualBytes = Encoding.UTF8.GetBytes(providedToken);

        return expectedBytes.Length == actualBytes.Length &&
               CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
    }
}
