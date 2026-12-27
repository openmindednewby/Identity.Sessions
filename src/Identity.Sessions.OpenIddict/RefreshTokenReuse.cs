namespace Identity.Sessions.OpenIddict;

public sealed record RefreshTokenReuse(string? Subject, string? AuthorizationId, string TokenId, DateTimeOffset DetectedAt);
