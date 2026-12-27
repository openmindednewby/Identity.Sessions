using Microsoft.Extensions.Options;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.Sessions.OpenIddict;

public sealed class AttachRefreshExpiresIn : IOpenIddictServerHandler<ApplyTokenResponseContext>
{
  private readonly long _idleLimitSeconds;

  public AttachRefreshExpiresIn(IOptions<SessionLifetimeOptions> options)
  {
    ArgumentNullException.ThrowIfNull(options);
    _idleLimitSeconds = (long)options.Value.Resolve().IdleLimit.TotalSeconds;
  }

  public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
    OpenIddictServerHandlerDescriptor.CreateBuilder<ApplyTokenResponseContext>()
      .UseSingletonHandler<AttachRefreshExpiresIn>()
      .SetOrder(int.MinValue + 100_000)
      .SetType(OpenIddictServerHandlerType.Custom)
      .Build();

  public ValueTask HandleAsync(ApplyTokenResponseContext context)
  {
    ArgumentNullException.ThrowIfNull(context);
    if (!string.IsNullOrEmpty(context.Response.RefreshToken))
    {
      context.Response[SessionResponseParameters.RefreshExpiresIn] = _idleLimitSeconds;
    }

    return ValueTask.CompletedTask;
  }
}
