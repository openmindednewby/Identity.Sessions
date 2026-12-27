namespace Identity.Sessions;

/// <summary>Which sessions a password change revokes.</summary>
public enum PasswordChangeRevokeScope
{
  OtherSessions = 1,
  AllSessions = 2,
}
