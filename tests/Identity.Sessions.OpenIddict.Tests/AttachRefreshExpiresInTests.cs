using OpenIddict.Abstractions;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.Sessions.OpenIddict.Tests;

public sealed class AttachRefreshExpiresInTests
{
  [Fact]
  public async Task HandleAsync_WithRefreshTokenInResponse_AddsIdleLimitInSeconds()
  {
    var context = ResponseContext(new OpenIddictResponse { RefreshToken = "refresh" });
    var handler = new AttachRefreshExpiresIn(ServerContexts.Options(SessionProfile.Regulated));

    await handler.HandleAsync(context);

    Assert.Equal(1800L, (long?)context.Response[SessionResponseParameters.RefreshExpiresIn]);
  }

  [Fact]
  public async Task HandleAsync_WithoutRefreshToken_AddsNothing()
  {
    var context = ResponseContext(new OpenIddictResponse { AccessToken = "access" });
    var handler = new AttachRefreshExpiresIn(ServerContexts.Options(SessionProfile.Regulated));

    await handler.HandleAsync(context);

    Assert.Null(context.Response[SessionResponseParameters.RefreshExpiresIn]);
  }

  private static ApplyTokenResponseContext ResponseContext(OpenIddictResponse response)
  {
    var transaction = ServerContexts.Transaction(new OpenIddictRequest { GrantType = OpenIddictConstants.GrantTypes.RefreshToken });
    transaction.Response = response;
    return new ApplyTokenResponseContext(transaction);
  }
}
