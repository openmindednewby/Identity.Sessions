namespace Identity.Sessions;

/// <summary>The session lifetime preset: Consumer stays signed in, Regulated ends on idle and at a hard cap.</summary>
public enum SessionProfile
{
  Consumer = 1,
  Regulated = 2,
}
