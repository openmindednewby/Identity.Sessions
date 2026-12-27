using OpenIddict.Abstractions;

namespace Identity.Sessions.OpenIddict.Tests;

public sealed class SessionClaimDestinationsTests
{
  [Theory]
  [InlineData(OpenIddictConstants.Claims.AuthenticationMethodReference)]
  [InlineData(OpenIddictConstants.Claims.AuthenticationTime)]
  public void Applies_WithSessionClaim_ReturnsTrue(string claimType)
  {
    var applies = SessionClaimDestinations.Applies(claimType);

    Assert.True(applies);
  }

  [Fact]
  public void Applies_WithEmailClaim_ReturnsFalse()
  {
    var applies = SessionClaimDestinations.Applies(OpenIddictConstants.Claims.Email);

    Assert.False(applies);
  }

  [Fact]
  public void AccessAndIdentity_WithDefaults_ListsAccessAndIdentityToken()
  {
    var destinations = SessionClaimDestinations.AccessAndIdentity;

    Assert.Equal([OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken], destinations);
  }
}
