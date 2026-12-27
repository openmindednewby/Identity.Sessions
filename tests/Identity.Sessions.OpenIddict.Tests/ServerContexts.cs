using System.Security.Claims;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server;

namespace Identity.Sessions.OpenIddict.Tests;

internal static class ServerContexts
{
  public const string AuthorizationId = "auth-1";
  public const string TokenId = "token-1";
  public const string Subject = "user-1";

  public static IOptions<SessionLifetimeOptions> Options(SessionProfile profile, TimeSpan? reuseLeeway = null) =>
    Microsoft.Extensions.Options.Options.Create(new SessionLifetimeOptions { Profile = profile, RefreshReuseLeeway = reuseLeeway });

  public static OpenIddictServerTransaction Transaction(OpenIddictRequest request) => new()
  {
    Request = request,
    Options = new OpenIddictServerOptions(),
    Logger = NullLogger.Instance,
    EndpointType = OpenIddictServerEndpointType.Token,
  };

  public static ClaimsPrincipal RefreshTokenPrincipal(DateTimeOffset issuedAt) => RefreshTokenPrincipal(issuedAt, AuthorizationId);

  public static ClaimsPrincipal RefreshTokenPrincipal(DateTimeOffset? issuedAt, string? authorizationId)
  {
    var identity = new ClaimsIdentity("test");
    identity.AddClaim(new Claim(OpenIddictConstants.Claims.Subject, Subject));
    return new ClaimsPrincipal(identity)
      .SetAuthorizationId(authorizationId)
      .SetTokenId(TokenId)
      .SetTokenType(OpenIddictConstants.TokenTypeHints.RefreshToken)
      .SetCreationDate(issuedAt);
  }
}
