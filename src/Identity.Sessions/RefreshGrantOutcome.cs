namespace Identity.Sessions;

/// <summary>The result of checking a refresh grant against the session limits.</summary>
public enum RefreshGrantOutcome
{
  Allowed = 1,
  IdleExpired = 2,
  AbsoluteExpired = 3,
  Unverifiable = 4,
}
