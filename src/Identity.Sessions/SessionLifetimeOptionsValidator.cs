using Microsoft.Extensions.Options;

namespace Identity.Sessions;

internal sealed class SessionLifetimeOptionsValidator : IValidateOptions<SessionLifetimeOptions>
{
  public ValidateOptionsResult Validate(string? name, SessionLifetimeOptions options) =>
    options.Profile is null
      ? ValidateOptionsResult.Fail(SessionLifetimeOptions.MissingProfileMessage)
      : ValidateOptionsResult.Success;
}
