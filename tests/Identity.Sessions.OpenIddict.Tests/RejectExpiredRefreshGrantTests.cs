using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using OpenIddict.Abstractions;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.Sessions.OpenIddict.Tests;

public sealed class RejectExpiredRefreshGrantTests
{
  private const string UnknownAuthorizationId = "auth-unknown";
  private const string UndatedAuthorizationId = "auth-undated";
  private static readonly DateTimeOffset SignedInAt = new(2026, 12, 27, 9, 0, 0, TimeSpan.Zero);
  private static readonly object Authorization = new();
  private static readonly object UndatedAuthorization = new();

  [Fact]
  public async Task HandleAsync_WhenPastAbsoluteCap_RejectsWithInvalidGrant()
  {
    var lastRefreshAt = SignedInAt.AddHours(10).AddMinutes(-5);
    var context = RefreshContext(lastRefreshAt, ServerContexts.AuthorizationId);
    var handler = HandlerAt(SessionProfile.Regulated, SignedInAt.AddHours(10));

    await handler.HandleAsync(context);

    Assert.True(context.IsRejected);
    Assert.Equal(OpenIddictConstants.Errors.InvalidGrant, context.Error);
  }

  [Fact]
  public async Task HandleAsync_WhenIdleExceeded_RejectsWithInvalidGrant()
  {
    var context = RefreshContext(SignedInAt, ServerContexts.AuthorizationId);
    var handler = HandlerAt(SessionProfile.Regulated, SignedInAt.AddMinutes(31));

    await handler.HandleAsync(context);

    Assert.True(context.IsRejected);
    Assert.Equal(OpenIddictConstants.Errors.InvalidGrant, context.Error);
  }

  [Fact]
  public async Task HandleAsync_WhenWithinIdleAndCap_DoesNotReject()
  {
    var lastRefreshAt = SignedInAt.AddHours(9);
    var context = RefreshContext(lastRefreshAt, ServerContexts.AuthorizationId);
    var handler = HandlerAt(SessionProfile.Regulated, lastRefreshAt.AddMinutes(29));

    await handler.HandleAsync(context);

    Assert.False(context.IsRejected);
  }

  [Fact]
  public async Task HandleAsync_WithAuthorizationCodeGrant_DoesNotReject()
  {
    var request = new OpenIddictRequest { GrantType = OpenIddictConstants.GrantTypes.AuthorizationCode };
    var context = new ValidateTokenRequestContext(ServerContexts.Transaction(request)) { Principal = ServerContexts.RefreshTokenPrincipal(SignedInAt) };
    var handler = HandlerAt(SessionProfile.Regulated, SignedInAt.AddDays(2));

    await handler.HandleAsync(context);

    Assert.False(context.IsRejected);
  }

  [Theory]
  [InlineData(null)]
  [InlineData(UnknownAuthorizationId)]
  [InlineData(UndatedAuthorizationId)]
  public async Task HandleAsync_WithCapAndUnverifiableAuthorization_RejectsAsUnverifiable(string? authorizationId)
  {
    var context = RefreshContext(SignedInAt, authorizationId);
    var handler = HandlerAt(SessionProfile.Regulated, SignedInAt.AddMinutes(1));

    await handler.HandleAsync(context);

    Assert.True(context.IsRejected);
    Assert.Equal(OpenIddictConstants.Errors.InvalidGrant, context.Error);
    Assert.Equal(RejectExpiredRefreshGrant.UnverifiableDescription, context.ErrorDescription);
  }

  [Fact]
  public async Task HandleAsync_WithoutRefreshTokenCreationDate_RejectsAsUnverifiable()
  {
    var context = RefreshContext(issuedAt: null, ServerContexts.AuthorizationId);
    var handler = HandlerAt(SessionProfile.Consumer, SignedInAt.AddMinutes(1));

    await handler.HandleAsync(context);

    Assert.True(context.IsRejected);
    Assert.Equal(OpenIddictConstants.Errors.InvalidGrant, context.Error);
    Assert.Equal(RejectExpiredRefreshGrant.UnverifiableDescription, context.ErrorDescription);
  }

  [Fact]
  public async Task HandleAsync_WithoutCapOrAuthorizationPastIdle_RejectsWithInvalidGrant()
  {
    var context = RefreshContext(SignedInAt, authorizationId: null);
    var handler = HandlerAt(SessionProfile.Consumer, SignedInAt.AddDays(91));

    await handler.HandleAsync(context);

    Assert.True(context.IsRejected);
    Assert.Equal(OpenIddictConstants.Errors.InvalidGrant, context.Error);
  }

  [Fact]
  public async Task HandleAsync_WithoutCapOrAuthorizationWithinIdle_DoesNotReject()
  {
    var context = RefreshContext(SignedInAt, authorizationId: null);
    var handler = HandlerAt(SessionProfile.Consumer, SignedInAt.AddDays(89));

    await handler.HandleAsync(context);

    Assert.False(context.IsRejected);
  }

  private static ValidateTokenRequestContext RefreshContext(DateTimeOffset? issuedAt, string? authorizationId)
  {
    var request = new OpenIddictRequest { GrantType = OpenIddictConstants.GrantTypes.RefreshToken };
    return new ValidateTokenRequestContext(ServerContexts.Transaction(request)) { Principal = ServerContexts.RefreshTokenPrincipal(issuedAt, authorizationId) };
  }

  private static RejectExpiredRefreshGrant HandlerAt(SessionProfile profile, DateTimeOffset now)
  {
    var authorizations = Substitute.For<IOpenIddictAuthorizationManager>();
    authorizations.FindByIdAsync(ServerContexts.AuthorizationId, Arg.Any<CancellationToken>()).Returns(new ValueTask<object?>(Authorization));
    authorizations.FindByIdAsync(UndatedAuthorizationId, Arg.Any<CancellationToken>()).Returns(new ValueTask<object?>(UndatedAuthorization));
    authorizations.FindByIdAsync(UnknownAuthorizationId, Arg.Any<CancellationToken>()).Returns(new ValueTask<object?>(result: null));
    authorizations.GetCreationDateAsync(Authorization, Arg.Any<CancellationToken>()).Returns(new ValueTask<DateTimeOffset?>(SignedInAt));
    authorizations.GetCreationDateAsync(UndatedAuthorization, Arg.Any<CancellationToken>()).Returns(new ValueTask<DateTimeOffset?>(result: null));
    var policy = new RefreshGrantPolicy(ServerContexts.Options(profile), new FakeTimeProvider(now));
    return new RejectExpiredRefreshGrant(authorizations, policy);
  }
}
