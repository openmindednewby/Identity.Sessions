using Microsoft.Extensions.Options;
using OpenIddict.Server;

namespace Identity.Sessions.OpenIddict;

internal sealed class SessionServerOptionsValidator : IValidateOptions<OpenIddictServerOptions>
{
  private readonly bool _requiresAuthorizationStorage;

  public SessionServerOptionsValidator(bool requiresAuthorizationStorage) => _requiresAuthorizationStorage = requiresAuthorizationStorage;

  public ValidateOptionsResult Validate(string? name, OpenIddictServerOptions options) =>
    _requiresAuthorizationStorage && options.DisableAuthorizationStorage
      ? ValidateOptionsResult.Fail(OpenIddictSessionsBuilderExtensions.AuthorizationStorageRequiredMessage)
      : ValidateOptionsResult.Success;
}
