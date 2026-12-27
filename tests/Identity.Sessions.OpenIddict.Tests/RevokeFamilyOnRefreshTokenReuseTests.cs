using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using OpenIddict.Abstractions;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.Sessions.OpenIddict.Tests;

public sealed class RevokeFamilyOnRefreshTokenReuseTests
{
  private static readonly DateTimeOffset RedeemedAt = new(2026, 12, 27, 9, 0, 0, TimeSpan.Zero);
  private static readonly object Token = new();
  private static readonly object Authorization = new();
  private readonly IOpenIddictTokenManager _tokens = Substitute.For<IOpenIddictTokenManager>();
  private readonly IOpenIddictAuthorizationManager _authorizations = Substitute.For<IOpenIddictAuthorizationManager>();
  private readonly ISessionAudit _audit = Substitute.For<ISessionAudit>();
  private readonly IMeterFactory _meterFactory = new ServiceCollection().AddMetrics().BuildServiceProvider().GetRequiredService<IMeterFactory>();

  public RevokeFamilyOnRefreshTokenReuseTests()
  {
    _tokens.FindByIdAsync(ServerContexts.TokenId, Arg.Any<CancellationToken>()).Returns(new ValueTask<object?>(Token));
    _tokens.GetRedemptionDateAsync(Token, Arg.Any<CancellationToken>()).Returns(new ValueTask<DateTimeOffset?>(RedeemedAt));
    _authorizations.FindByIdAsync(ServerContexts.AuthorizationId, Arg.Any<CancellationToken>()).Returns(new ValueTask<object?>(Authorization));
  }

  [Fact]
  public async Task HandleAsync_WhenRedeemedTokenReused_RevokesAuthorizationAndItsTokens()
  {
    MarkRedeemed(redeemed: true);
    var handler = HandlerAt(RedeemedAt.AddSeconds(1), TimeSpan.Zero);

    await handler.HandleAsync(ReuseContext());

    await _authorizations.Received(1).TryRevokeAsync(Authorization, Arg.Any<CancellationToken>());
    await _tokens.Received(1).RevokeByAuthorizationIdAsync(ServerContexts.AuthorizationId, Arg.Any<CancellationToken>());
  }

  [Fact]
  public async Task HandleAsync_WhenRedeemedTokenReused_WritesAuditEvent()
  {
    MarkRedeemed(redeemed: true);
    var detectedAt = RedeemedAt.AddSeconds(1);
    var handler = HandlerAt(detectedAt, TimeSpan.Zero);

    await handler.HandleAsync(ReuseContext());

    var expected = new RefreshTokenReuse(ServerContexts.Subject, ServerContexts.AuthorizationId, ServerContexts.TokenId, detectedAt);
    await _audit.Received(1).RefreshTokenReusedAsync(expected, Arg.Any<CancellationToken>());
  }

  [Fact]
  public async Task HandleAsync_WhenRedeemedTokenReused_CountsReuseMetric()
  {
    MarkRedeemed(redeemed: true);
    using var collector = new MetricCollector<long>(_meterFactory, SessionMetrics.MeterName, SessionMetrics.RefreshTokenReuseCounter);
    var handler = HandlerAt(RedeemedAt.AddSeconds(1), TimeSpan.Zero);

    await handler.HandleAsync(ReuseContext());

    Assert.Equal(1, collector.GetMeasurementSnapshot().EvaluateAsCounter());
  }

  [Fact]
  public async Task HandleAsync_WhenTokenNotRedeemed_RevokesNothing()
  {
    MarkRedeemed(redeemed: false);
    var handler = HandlerAt(RedeemedAt.AddSeconds(1), TimeSpan.Zero);

    await handler.HandleAsync(ReuseContext());

    await _authorizations.DidNotReceive().TryRevokeAsync(Arg.Any<object>(), Arg.Any<CancellationToken>());
    await _audit.DidNotReceive().RefreshTokenReusedAsync(Arg.Any<RefreshTokenReuse>(), Arg.Any<CancellationToken>());
  }

  [Fact]
  public async Task HandleAsync_WhenReusedWithinLeeway_RevokesNothing()
  {
    MarkRedeemed(redeemed: true);
    var handler = HandlerAt(RedeemedAt.AddSeconds(10), TimeSpan.FromSeconds(30));

    await handler.HandleAsync(ReuseContext());

    await _authorizations.DidNotReceive().TryRevokeAsync(Arg.Any<object>(), Arg.Any<CancellationToken>());
  }

  private static ValidateTokenContext ReuseContext()
  {
    var request = new OpenIddictRequest { GrantType = OpenIddictConstants.GrantTypes.RefreshToken };
    return new ValidateTokenContext(ServerContexts.Transaction(request)) { Principal = ServerContexts.RefreshTokenPrincipal(RedeemedAt.AddMinutes(-5)) };
  }

  private void MarkRedeemed(bool redeemed) =>
    _tokens.HasStatusAsync(Token, OpenIddictConstants.Statuses.Redeemed, Arg.Any<CancellationToken>()).Returns(new ValueTask<bool>(redeemed));

  private RevokeFamilyOnRefreshTokenReuse HandlerAt(DateTimeOffset now, TimeSpan reuseLeeway) =>
    new(_tokens, _authorizations, _audit, new SessionMetrics(_meterFactory), ServerContexts.Options(SessionProfile.Regulated, reuseLeeway), new FakeTimeProvider(now));
}
