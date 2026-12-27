using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Identity.Sessions.Tests;

public sealed class SessionLifetimeOptionsTests
{
  [Fact]
  public void Resolve_WithRegulatedProfile_Returns30MinIdleAnd10HourCap()
  {
    var options = new SessionLifetimeOptions { Profile = SessionProfile.Regulated };

    var limits = options.Resolve();

    Assert.Equal(TimeSpan.FromMinutes(30), limits.IdleLimit);
    Assert.Equal(TimeSpan.FromHours(10), limits.AbsoluteCap);
    Assert.Equal(TimeSpan.FromMinutes(5), limits.AccessTokenLifetime);
    Assert.Equal(TimeSpan.Zero, limits.RefreshReuseLeeway);
    Assert.Equal(PasswordChangeRevokeScope.OtherSessions, limits.PasswordChangeRevokes);
  }

  [Fact]
  public void Resolve_WithConsumerProfile_Returns90DayIdleAndNoCap()
  {
    var options = new SessionLifetimeOptions { Profile = SessionProfile.Consumer };

    var limits = options.Resolve();

    Assert.Equal(TimeSpan.FromDays(90), limits.IdleLimit);
    Assert.Null(limits.AbsoluteCap);
    Assert.Equal(TimeSpan.FromMinutes(5), limits.AccessTokenLifetime);
    Assert.Equal(TimeSpan.Zero, limits.RefreshReuseLeeway);
    Assert.Equal(PasswordChangeRevokeScope.OtherSessions, limits.PasswordChangeRevokes);
  }

  [Fact]
  public void Resolve_WithIdleOverride_KeepsPresetCap()
  {
    var options = new SessionLifetimeOptions { Profile = SessionProfile.Regulated, IdleLimit = TimeSpan.FromMinutes(15) };

    var limits = options.Resolve();

    Assert.Equal(TimeSpan.FromMinutes(15), limits.IdleLimit);
    Assert.Equal(TimeSpan.FromHours(10), limits.AbsoluteCap);
  }

  [Fact]
  public void Validate_WithoutProfile_FailsStartup()
  {
    var configuration = new ConfigurationBuilder()
      .AddInMemoryCollection(new Dictionary<string, string?>(StringComparer.Ordinal) { ["Identity:Sessions:IdleLimit"] = "00:30:00" })
      .Build();
    using var provider = new ServiceCollection().AddIdentitySessions(configuration).BuildServiceProvider();
    var startup = provider.GetRequiredService<IStartupValidator>();

    var failure = Assert.Throws<OptionsValidationException>(startup.Validate);

    Assert.Contains(SessionLifetimeOptions.MissingProfileMessage, failure.Message, StringComparison.Ordinal);
  }

  [Fact]
  public void Validate_WithRegulatedProfileFromConfiguration_BindsProfile()
  {
    var configuration = new ConfigurationBuilder()
      .AddInMemoryCollection(new Dictionary<string, string?>(StringComparer.Ordinal) { ["Identity:Sessions:Profile"] = "Regulated" })
      .Build();
    using var provider = new ServiceCollection().AddIdentitySessions(configuration).BuildServiceProvider();
    provider.GetRequiredService<IStartupValidator>().Validate();

    var options = provider.GetRequiredService<IOptions<SessionLifetimeOptions>>().Value;

    Assert.Equal(SessionProfile.Regulated, options.Profile);
  }
}
