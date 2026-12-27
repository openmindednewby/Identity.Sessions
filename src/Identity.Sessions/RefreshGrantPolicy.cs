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

  public bool RequiresSessionStart => _limits.AbsoluteCap is not null;

  /// <summary>Returns Unverifiable when a needed date is missing, then AbsoluteExpired, IdleExpired or Allowed.</summary>
  public RefreshGrantOutcome Evaluate(DateTimeOffset? authorizationCreatedAt, DateTimeOffset? lastRefreshAt)
  {
    if (lastRefreshAt is not { } lastRefresh || (RequiresSessionStart && authorizationCreatedAt is null))
    {
      return RefreshGrantOutcome.Unverifiable;
    }

    var now = _timeProvider.GetUtcNow();
    if (_limits.AbsoluteCap is { } cap && authorizationCreatedAt is { } createdAt && now - createdAt >= cap)
    {
      return RefreshGrantOutcome.AbsoluteExpired;
    }

    return now - lastRefresh >= _limits.IdleLimit ? RefreshGrantOutcome.IdleExpired : RefreshGrantOutcome.Allowed;
  }
}
