using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace Identity.Sessions.Tests;

public sealed class RefreshGrantPolicyTests
{
  private static readonly DateTimeOffset SignedInAt = new(2026, 12, 27, 9, 0, 0, TimeSpan.Zero);

  [Fact]
  public void Evaluate_WhenIdleExceeded_ReturnsIdleExpired()
  {
    var policy = PolicyAt(SessionProfile.Regulated, SignedInAt.AddMinutes(31));

    var outcome = policy.Evaluate(SignedInAt, SignedInAt);

    Assert.Equal(RefreshGrantOutcome.IdleExpired, outcome);
  }

  [Fact]
  public void Evaluate_WhenWithinIdle_ReturnsAllowed()
  {
    var policy = PolicyAt(SessionProfile.Regulated, SignedInAt.AddMinutes(29));

    var outcome = policy.Evaluate(SignedInAt, SignedInAt);

    Assert.Equal(RefreshGrantOutcome.Allowed, outcome);
  }

  [Fact]
  public void Evaluate_WhenPastAbsoluteCapButActive_ReturnsAbsoluteExpired()
  {
    var lastRefreshAt = SignedInAt.AddHours(10).AddMinutes(-5);
    var policy = PolicyAt(SessionProfile.Regulated, SignedInAt.AddHours(10));

    var outcome = policy.Evaluate(SignedInAt, lastRefreshAt);

    Assert.Equal(RefreshGrantOutcome.AbsoluteExpired, outcome);
  }

  [Fact]
  public void Evaluate_WhenJustUnderAbsoluteCap_ReturnsAllowed()
  {
    var lastRefreshAt = SignedInAt.AddHours(10).AddMinutes(-5);
    var policy = PolicyAt(SessionProfile.Regulated, SignedInAt.AddHours(10).AddSeconds(-1));

    var outcome = policy.Evaluate(SignedInAt, lastRefreshAt);

    Assert.Equal(RefreshGrantOutcome.Allowed, outcome);
  }

  [Fact]
  public void Evaluate_WhenConsumerActiveForAYear_ReturnsAllowed()
  {
    var lastRefreshAt = SignedInAt.AddDays(365);
    var policy = PolicyAt(SessionProfile.Consumer, lastRefreshAt.AddDays(89));

    var outcome = policy.Evaluate(SignedInAt, lastRefreshAt);

    Assert.Equal(RefreshGrantOutcome.Allowed, outcome);
  }

  [Fact]
  public void Evaluate_WithCapAndNoSessionStart_ReturnsUnverifiable()
  {
    var policy = PolicyAt(SessionProfile.Regulated, SignedInAt.AddMinutes(1));

    var outcome = policy.Evaluate(authorizationCreatedAt: null, SignedInAt);

    Assert.Equal(RefreshGrantOutcome.Unverifiable, outcome);
  }

  [Fact]
  public void Evaluate_WithoutLastRefresh_ReturnsUnverifiable()
  {
    var policy = PolicyAt(SessionProfile.Consumer, SignedInAt.AddMinutes(1));

    var outcome = policy.Evaluate(SignedInAt, lastRefreshAt: null);

    Assert.Equal(RefreshGrantOutcome.Unverifiable, outcome);
  }

  [Fact]
  public void Evaluate_WithoutCapOrSessionStartPastIdle_ReturnsIdleExpired()
  {
    var policy = PolicyAt(SessionProfile.Consumer, SignedInAt.AddDays(91));

    var outcome = policy.Evaluate(authorizationCreatedAt: null, SignedInAt);

    Assert.Equal(RefreshGrantOutcome.IdleExpired, outcome);
  }

  private static RefreshGrantPolicy PolicyAt(SessionProfile profile, DateTimeOffset now)
  {
    var options = Options.Create(new SessionLifetimeOptions { Profile = profile });
    return new RefreshGrantPolicy(options, new FakeTimeProvider(now));
  }
}
