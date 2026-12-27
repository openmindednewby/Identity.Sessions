using System.Diagnostics.Metrics;

namespace Identity.Sessions.OpenIddict;

public sealed class SessionMetrics
{
  public const string MeterName = "Identity.Sessions";
  public const string RefreshTokenReuseCounter = "identity_sessions_refresh_token_reuse_total";

  private readonly Counter<long> _refreshTokenReuse;

  public SessionMetrics(IMeterFactory meterFactory)
  {
    ArgumentNullException.ThrowIfNull(meterFactory);
    _refreshTokenReuse = meterFactory.Create(MeterName).CreateCounter<long>(RefreshTokenReuseCounter);
  }

  /// <summary>Counts one refresh-token reuse.</summary>
  public void RefreshTokenReused() => _refreshTokenReuse.Add(1);
}
