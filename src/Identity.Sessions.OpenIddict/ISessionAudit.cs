namespace Identity.Sessions.OpenIddict;

public interface ISessionAudit
{
  /// <summary>Records that a redeemed refresh token was used again and its authorization was revoked.</summary>
  Task RefreshTokenReusedAsync(RefreshTokenReuse reuse, CancellationToken cancellationToken);
}
