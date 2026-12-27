using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.Sessions.OpenIddict;

public sealed class RevokeFamilyOnRefreshTokenReuse : IOpenIddictServerHandler<ValidateTokenContext>
{
  private readonly IOpenIddictTokenManager _tokens;
  private readonly IOpenIddictAuthorizationManager _authorizations;
  private readonly ISessionAudit _audit;
  private readonly SessionMetrics _metrics;
  private readonly TimeSpan _reuseLeeway;
  private readonly TimeProvider _timeProvider;

  public RevokeFamilyOnRefreshTokenReuse(
    IOpenIddictTokenManager tokens,
    IOpenIddictAuthorizationManager authorizations,
    ISessionAudit audit,
    SessionMetrics metrics,
    IOptions<SessionLifetimeOptions> options,
    TimeProvider timeProvider)
  {
    ArgumentNullException.ThrowIfNull(options);
    _tokens = tokens;
    _authorizations = authorizations;
    _audit = audit;
    _metrics = metrics;
    _reuseLeeway = options.Value.Resolve().RefreshReuseLeeway;
    _timeProvider = timeProvider;
  }

  public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
    OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenContext>()
      .UseScopedHandler<RevokeFamilyOnRefreshTokenReuse>()
      .SetOrder(OpenIddictServerHandlers.Protection.ValidateTokenEntry.Descriptor.Order - 500)
      .SetType(OpenIddictServerHandlerType.Custom)
      .Build();

  public async ValueTask HandleAsync(ValidateTokenContext context)
  {
    ArgumentNullException.ThrowIfNull(context);
    if (context.Principal is not { } principal || !string.Equals(principal.GetTokenType(), OpenIddictConstants.TokenTypeHints.RefreshToken, StringComparison.Ordinal))
    {
      return;
    }

    var tokenId = context.TokenId ?? principal.GetTokenId();
    var now = _timeProvider.GetUtcNow();
    if (string.IsNullOrEmpty(tokenId) || !await IsReusedAsync(tokenId, now, context.CancellationToken))
    {
      return;
    }

    var authorizationId = context.AuthorizationId ?? principal.GetAuthorizationId();
    if (!string.IsNullOrEmpty(authorizationId))
    {
      await RevokeAuthorizationAsync(authorizationId, context.CancellationToken);
    }

    _metrics.RefreshTokenReused();
    var reuse = new RefreshTokenReuse(principal.GetClaim(OpenIddictConstants.Claims.Subject), authorizationId, tokenId, now);
    await _audit.RefreshTokenReusedAsync(reuse, context.CancellationToken);
  }

  private async ValueTask<bool> IsReusedAsync(string tokenId, DateTimeOffset now, CancellationToken cancellationToken)
  {
    var token = await _tokens.FindByIdAsync(tokenId, cancellationToken);
    if (token is null || !await _tokens.HasStatusAsync(token, OpenIddictConstants.Statuses.Redeemed, cancellationToken))
    {
      return false;
    }

    var redeemedAt = await _tokens.GetRedemptionDateAsync(token, cancellationToken);
    return redeemedAt is null || now > redeemedAt.Value + _reuseLeeway;
  }

  private async ValueTask RevokeAuthorizationAsync(string authorizationId, CancellationToken cancellationToken)
  {
    var authorization = await _authorizations.FindByIdAsync(authorizationId, cancellationToken);
    if (authorization is not null)
    {
      await _authorizations.TryRevokeAsync(authorization, cancellationToken);
    }

    await _tokens.RevokeByAuthorizationIdAsync(authorizationId, cancellationToken);
  }
}
