using Microsoft.Extensions.Options;

namespace Identity.Sessions;

/// <summary>Decides whether a refresh grant may run, from the session's start and its last refresh.</summary>
public sealed class RefreshGrantPolicy
{
  private readonly SessionLimits _limits;
  private readonly TimeProvider _timeProvider;

  public RefreshGrantPolicy(IOptions<SessionLifetimeOptions> options, TimeProvider timeProvider)
  {
    ArgumentNullException.ThrowIfNull(options);
    _limits = options.Value.Resolve();
    _timeProvider = timeProvider;
  }

  /// <summary>Returns AbsoluteExpired past the cap, IdleExpired past the idle limit, otherwise Allowed.</summary>
  public RefreshGrantOutcome Evaluate(DateTimeOffset authorizationCreatedAt, DateTimeOffset lastRefreshAt)
  {
    var now = _timeProvider.GetUtcNow();
    if (_limits.AbsoluteCap is { } cap && now - authorizationCreatedAt >= cap)
    {
      return RefreshGrantOutcome.AbsoluteExpired;
    }

    return now - lastRefreshAt >= _limits.IdleLimit ? RefreshGrantOutcome.IdleExpired : RefreshGrantOutcome.Allowed;
  }
}
