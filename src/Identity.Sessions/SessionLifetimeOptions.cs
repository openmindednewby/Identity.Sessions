namespace Identity.Sessions;

/// <summary>Session lifetime settings (section "Identity:Sessions"); a set value overrides the preset.</summary>
public sealed class SessionLifetimeOptions
{
  public const string SectionName = "Identity:Sessions";
  public const string MissingProfileMessage = "Identity:Sessions:Profile is not set; set Identity__Sessions__Profile to Consumer or Regulated.";

  public SessionProfile? Profile { get; set; }

  public TimeSpan? IdleLimit { get; set; }

  public TimeSpan? AbsoluteCap { get; set; }

  public TimeSpan? AccessTokenLifetime { get; set; }

  public TimeSpan? RefreshReuseLeeway { get; set; }

  public PasswordChangeRevokeScope? PasswordChangeRevokes { get; set; }

  /// <summary>The profile preset with every set value applied over it.</summary>
  public SessionLimits Resolve()
  {
    var preset = SessionLimits.For(Profile ?? throw new InvalidOperationException(MissingProfileMessage));
    return new SessionLimits(
      IdleLimit ?? preset.IdleLimit,
      AbsoluteCap ?? preset.AbsoluteCap,
      AccessTokenLifetime ?? preset.AccessTokenLifetime,
      RefreshReuseLeeway ?? preset.RefreshReuseLeeway,
      PasswordChangeRevokes ?? preset.PasswordChangeRevokes);
  }
}
