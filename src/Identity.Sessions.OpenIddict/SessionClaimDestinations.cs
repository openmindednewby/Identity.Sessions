using OpenIddict.Abstractions;

namespace Identity.Sessions.OpenIddict;

public static class SessionClaimDestinations
{
  public static IReadOnlyList<string> AccessAndIdentity { get; } =
    [OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken];

  /// <summary>True for amr and auth_time, which go to both the access token and the ID token on every grant.</summary>
  public static bool Applies(string claimType) =>
    claimType is OpenIddictConstants.Claims.AuthenticationMethodReference or OpenIddictConstants.Claims.AuthenticationTime;
}
