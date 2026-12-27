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

  private static IConfiguration Configuration(string profile) =>
    new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>(StringComparer.Ordinal) { ["Identity:Sessions:Profile"] = profile }).Build();

  private static OpenIddictServerOptions ConfiguredServerOptions(IConfiguration configuration)
  {
    var services = new ServiceCollection();
    services.AddOpenIddict().AddServer(server => server.AddIdentitySessions(configuration));
    var options = new OpenIddictServerOptions();
    foreach (var configure in services.BuildServiceProvider().GetServices<IConfigureOptions<OpenIddictServerOptions>>())
    {
      configure.Configure(options);
    }

    return options;
  }
}
