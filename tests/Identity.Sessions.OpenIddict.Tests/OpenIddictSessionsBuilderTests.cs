using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenIddict.Server;

namespace Identity.Sessions.OpenIddict.Tests;

public sealed class OpenIddictSessionsBuilderTests
{
  [Fact]
  public void AddIdentitySessions_WithRegulatedProfile_SetsTokenLifetimesFromPreset()
  {
    var configuration = Configuration("Regulated");

    var options = ConfiguredServerOptions(configuration);

    Assert.Equal(TimeSpan.FromMinutes(5), options.AccessTokenLifetime);
    Assert.Equal(TimeSpan.FromMinutes(30), options.RefreshTokenLifetime);
    Assert.Equal(TimeSpan.Zero, options.RefreshTokenReuseLeeway);
  }

  [Fact]
  public void AddIdentitySessions_WithConsumerProfile_SetsNinetyDayRefreshLifetime()
  {
    var configuration = Configuration("Consumer");

    var options = ConfiguredServerOptions(configuration);

    Assert.Equal(TimeSpan.FromDays(90), options.RefreshTokenLifetime);
  }

  [Fact]
  public void AddIdentitySessions_WithoutProfile_ThrowsMissingProfile()
  {
    var configuration = new ConfigurationBuilder().Build();

    var error = Assert.Throws<InvalidOperationException>(() => ConfiguredServerOptions(configuration));

    Assert.Equal(SessionLifetimeOptions.MissingProfileMessage, error.Message);
  }

  [Fact]
  public void AddIdentitySessions_WithRegulatedProfile_RegistersTheThreeSessionHandlers()
  {
    var configuration = Configuration("Regulated");

    var options = ConfiguredServerOptions(configuration);

    var handlerTypes = options.Handlers.Select(descriptor => descriptor.ServiceDescriptor.ServiceType).ToList();
    Assert.Contains(typeof(RejectExpiredRefreshGrant), handlerTypes);
    Assert.Contains(typeof(RevokeFamilyOnRefreshTokenReuse), handlerTypes);
    Assert.Contains(typeof(AttachRefreshExpiresIn), handlerTypes);
  }

  [Fact]
  public void AddIdentitySessions_WithCapAndAuthorizationStorageDisabled_FailsStartupValidation()
  {
    var configuration = Configuration("Regulated");

    var failures = ValidationFailures(configuration, server => server.DisableAuthorizationStorage());

    Assert.Contains(OpenIddictSessionsBuilderExtensions.AuthorizationStorageRequiredMessage, failures, StringComparer.Ordinal);
  }

  [Fact]
  public void AddIdentitySessions_WithoutCapAndAuthorizationStorageDisabled_PassesStartupValidation()
  {
    var configuration = Configuration("Consumer");

    var failures = ValidationFailures(configuration, server => server.DisableAuthorizationStorage());

    Assert.Empty(failures);
  }

  private static IConfiguration Configuration(string profile) =>
    new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>(StringComparer.Ordinal) { ["Identity:Sessions:Profile"] = profile }).Build();

  private static OpenIddictServerOptions ConfiguredServerOptions(IConfiguration configuration) =>
    Configure(SessionServices(configuration, _ => { }), new OpenIddictServerOptions());

  private static List<string> ValidationFailures(IConfiguration configuration, Action<OpenIddictServerBuilder> extra)
  {
    var provider = SessionServices(configuration, extra);
    var options = Configure(provider, new OpenIddictServerOptions());
    return provider.GetServices<IValidateOptions<OpenIddictServerOptions>>()
      .Select(validator => validator.Validate(Options.DefaultName, options))
      .Where(result => result.Failed)
      .SelectMany(result => result.Failures ?? [])
      .ToList();
  }

  private static ServiceProvider SessionServices(IConfiguration configuration, Action<OpenIddictServerBuilder> extra)
  {
    var services = new ServiceCollection();
    services.AddOpenIddict().AddServer(server => extra(server.AddIdentitySessions(configuration)));
    return services.BuildServiceProvider();
  }

  private static OpenIddictServerOptions Configure(ServiceProvider provider, OpenIddictServerOptions options)
  {
    foreach (var configure in provider.GetServices<IConfigureOptions<OpenIddictServerOptions>>())
    {
      configure.Configure(options);
    }

    return options;
  }
}
