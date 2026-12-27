using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.Sessions.OpenIddict;

public sealed class RejectExpiredRefreshGrant : IOpenIddictServerHandler<ValidateTokenRequestContext>
{
  private readonly IOpenIddictAuthorizationManager _authorizations;
  private readonly RefreshGrantPolicy _policy;

  public RejectExpiredRefreshGrant(IOpenIddictAuthorizationManager authorizations, RefreshGrantPolicy policy)
  {
    _authorizations = authorizations;
    _policy = policy;
  }

  public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
    OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenRequestContext>()
      .UseScopedHandler<RejectExpiredRefreshGrant>()
      .SetOrder(OpenIddictServerHandlers.Exchange.ValidateAuthentication.Descriptor.Order + 500)
      .SetType(OpenIddictServerHandlerType.Custom)
      .Build();

  public async ValueTask HandleAsync(ValidateTokenRequestContext context)
  {
    ArgumentNullException.ThrowIfNull(context);
    if (!context.Request.IsRefreshTokenGrantType() || context.Principal is not { } principal)
    {
      return;
    }

    var lastRefreshAt = principal.GetCreationDate();
    var authorizationCreatedAt = await AuthorizationCreatedAtAsync(principal.GetAuthorizationId(), context.CancellationToken);
    if (lastRefreshAt is null || authorizationCreatedAt is null)
    {
      return;
    }

    var outcome = _policy.Evaluate(authorizationCreatedAt.Value, lastRefreshAt.Value);
    if (outcome != RefreshGrantOutcome.Allowed)
    {
      context.Reject(error: OpenIddictConstants.Errors.InvalidGrant, description: $"The session has ended ({outcome}).");
    }
  }

  private async ValueTask<DateTimeOffset?> AuthorizationCreatedAtAsync(string? authorizationId, CancellationToken cancellationToken)
  {
    if (string.IsNullOrEmpty(authorizationId))
    {
      return null;
    }

    var authorization = await _authorizations.FindByIdAsync(authorizationId, cancellationToken);
    return authorization is null ? null : await _authorizations.GetCreationDateAsync(authorization, cancellationToken);
  }
}
