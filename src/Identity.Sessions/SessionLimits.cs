namespace Identity.Sessions;

/// <summary>The resolved session limits one identity service enforces.</summary>
public sealed record SessionLimits(
  TimeSpan IdleLimit,
  TimeSpan? AbsoluteCap,
  TimeSpan AccessTokenLifetime,
  TimeSpan RefreshReuseLeeway,
  PasswordChangeRevokeScope PasswordChangeRevokes)
{
  private static readonly TimeSpan AccessTokenDefault = TimeSpan.FromMinutes(5);

  /// <summary>The preset limits of a profile.</summary>
  public static SessionLimits For(SessionProfile profile) => profile switch
  {
    SessionProfile.Consumer => new SessionLimits(TimeSpan.FromDays(90), AbsoluteCap: null, AccessTokenDefault, TimeSpan.Zero, PasswordChangeRevokeScope.OtherSessions),
    SessionProfile.Regulated => new SessionLimits(TimeSpan.FromMinutes(30), TimeSpan.FromHours(10), AccessTokenDefault, TimeSpan.Zero, PasswordChangeRevokeScope.OtherSessions),
    _ => throw new ArgumentOutOfRangeException(nameof(profile), profile, "Unknown session profile."),
  };
}
