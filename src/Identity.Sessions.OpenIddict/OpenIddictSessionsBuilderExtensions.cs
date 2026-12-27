using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using OpenIddict.Server;

namespace Identity.Sessions.OpenIddict;

public static class OpenIddictSessionsBuilderExtensions
{
  public const string AuthorizationStorageRequiredMessage =
    "Identity:Sessions sets an AbsoluteCap, which reads the authorization's creation date; remove DisableAuthorizationStorage.";

  /// <summary>Sets token lifetimes from "Identity:Sessions" and adds the session handlers.</summary>
  public static OpenIddictServerBuilder AddIdentitySessions(this OpenIddictServerBuilder builder, IConfiguration configuration)
  {
    ArgumentNullException.ThrowIfNull(builder);
    ArgumentNullException.ThrowIfNull(configuration);
    var limits = (configuration.GetSection(SessionLifetimeOptions.SectionName).Get<SessionLifetimeOptions>() ?? new SessionLifetimeOptions()).Resolve();
    builder.Services.AddIdentitySessions(configuration);
    builder.Services.AddMetrics();
    builder.Services.TryAddSingleton<SessionMetrics>();
    builder.Services.AddOptions<OpenIddictServerOptions>().ValidateOnStart();
    builder.Services.AddSingleton<IValidateOptions<OpenIddictServerOptions>>(new SessionServerOptionsValidator(limits.AbsoluteCap is not null));
    return builder
      .SetAccessTokenLifetime(limits.AccessTokenLifetime)
      .SetRefreshTokenLifetime(limits.IdleLimit)
      .SetRefreshTokenReuseLeeway(limits.RefreshReuseLeeway)
      .AddEventHandler(RejectExpiredRefreshGrant.Descriptor)
      .AddEventHandler(RevokeFamilyOnRefreshTokenReuse.Descriptor)
      .AddEventHandler(AttachRefreshExpiresIn.Descriptor);
  }
}
