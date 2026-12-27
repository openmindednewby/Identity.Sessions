using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.Sessions.OpenIddict;

public sealed class RejectExpiredRefreshGrant : IOpenIddictServerHandler<ValidateTokenRequestContext>
{
  public const string UnverifiableDescription = "The session can no longer be verified.";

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
    if (!context.Request.IsRefreshTokenGrantType())
    {
      return;
    }

    var principal = context.Principal;
    var authorizationCreatedAt = principal is not null && _policy.RequiresSessionStart
      ? await AuthorizationCreatedAtAsync(principal.GetAuthorizationId(), context.CancellationToken)
      : null;
    var outcome = _policy.Evaluate(authorizationCreatedAt, principal?.GetCreationDate());
    if (outcome != RefreshGrantOutcome.Allowed)
    {
      context.Reject(error: OpenIddictConstants.Errors.InvalidGrant, description: DescriptionFor(outcome));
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

  private static string DescriptionFor(RefreshGrantOutcome outcome) =>
    outcome == RefreshGrantOutcome.Unverifiable ? UnverifiableDescription : $"The session has ended ({outcome}).";
}
