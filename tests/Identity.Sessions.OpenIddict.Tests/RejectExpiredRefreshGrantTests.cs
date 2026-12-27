using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using OpenIddict.Abstractions;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.Sessions.OpenIddict.Tests;

public sealed class RejectExpiredRefreshGrantTests
{
  private static readonly DateTimeOffset SignedInAt = new(2026, 12, 27, 9, 0, 0, TimeSpan.Zero);
  private static readonly object Authorization = new();

  [Fact]
  public async Task HandleAsync_WhenPastAbsoluteCap_RejectsWithInvalidGrant()
  {
    var lastRefreshAt = SignedInAt.AddHours(10).AddMinutes(-5);
    var context = RefreshContext(lastRefreshAt);
    var handler = HandlerAt(SignedInAt.AddHours(10));

    await handler.HandleAsync(context);

    Assert.True(context.IsRejected);
    Assert.Equal(OpenIddictConstants.Errors.InvalidGrant, context.Error);
  }

  [Fact]
  public async Task HandleAsync_WhenIdleExceeded_RejectsWithInvalidGrant()
  {
    var context = RefreshContext(SignedInAt);
    var handler = HandlerAt(SignedInAt.AddMinutes(31));

    await handler.HandleAsync(context);

    Assert.True(context.IsRejected);
    Assert.Equal(OpenIddictConstants.Errors.InvalidGrant, context.Error);
  }

  [Fact]
  public async Task HandleAsync_WhenWithinIdleAndCap_DoesNotReject()
  {
    var lastRefreshAt = SignedInAt.AddHours(9);
    var context = RefreshContext(lastRefreshAt);
    var handler = HandlerAt(lastRefreshAt.AddMinutes(29));

    await handler.HandleAsync(context);

    Assert.False(context.IsRejected);
  }

  [Fact]
  public async Task HandleAsync_WithAuthorizationCodeGrant_DoesNotReject()
  {
    var request = new OpenIddictRequest { GrantType = OpenIddictConstants.GrantTypes.AuthorizationCode };
    var context = new ValidateTokenRequestContext(ServerContexts.Transaction(request)) { Principal = ServerContexts.RefreshTokenPrincipal(SignedInAt) };
    var handler = HandlerAt(SignedInAt.AddDays(2));

    await handler.HandleAsync(context);

    Assert.False(context.IsRejected);
  }

  private static ValidateTokenRequestContext RefreshContext(DateTimeOffset refreshTokenIssuedAt)
  {
    var request = new OpenIddictRequest { GrantType = OpenIddictConstants.GrantTypes.RefreshToken };
    return new ValidateTokenRequestContext(ServerContexts.Transaction(request)) { Principal = ServerContexts.RefreshTokenPrincipal(refreshTokenIssuedAt) };
  }

  private static RejectExpiredRefreshGrant HandlerAt(DateTimeOffset now)
  {
    var authorizations = Substitute.For<IOpenIddictAuthorizationManager>();
    authorizations.FindByIdAsync(ServerContexts.AuthorizationId, Arg.Any<CancellationToken>()).Returns(new ValueTask<object?>(Authorization));
    authorizations.GetCreationDateAsync(Authorization, Arg.Any<CancellationToken>()).Returns(new ValueTask<DateTimeOffset?>(SignedInAt));
    var policy = new RefreshGrantPolicy(ServerContexts.Options(SessionProfile.Regulated), new FakeTimeProvider(now));
    return new RejectExpiredRefreshGrant(authorizations, policy);
  }
}
