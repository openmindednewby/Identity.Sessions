using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Identity.Sessions;

public static class SessionServiceCollectionExtensions
{
  /// <summary>Binds "Identity:Sessions", fails startup without a Profile, registers the refresh policy.</summary>
  public static IServiceCollection AddIdentitySessions(this IServiceCollection services, IConfiguration configuration)
  {
    ArgumentNullException.ThrowIfNull(configuration);
    services.AddOptions<SessionLifetimeOptions>().Bind(configuration.GetSection(SessionLifetimeOptions.SectionName)).ValidateOnStart();
    services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<SessionLifetimeOptions>, SessionLifetimeOptionsValidator>());
    services.TryAddSingleton(TimeProvider.System);
    services.TryAddSingleton<RefreshGrantPolicy>();
    return services;
  }
}
