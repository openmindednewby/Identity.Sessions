# Identity.Sessions

Session lifetime building blocks for identity services.

- `SessionLifetimeOptions` (section `Identity:Sessions`): `Profile` is required, startup fails without it.
- Presets (`SessionLimits.For`):

| Profile | Idle limit | Absolute cap | Access token | Refresh reuse leeway | Password change revokes |
|---|---|---|---|---|---|
| Consumer | 90 d | none | 5 min | 0 s | other sessions |
| Regulated | 30 min | 10 h | 5 min | 0 s | other sessions |

Any value set in the section overrides the preset.

- `RefreshGrantPolicy.Evaluate(authorizationCreatedAt, lastRefreshAt)` returns `AbsoluteExpired` past the cap,
  `IdleExpired` past the idle limit, otherwise `Allowed`. Time comes from the registered `TimeProvider`.

```csharp
builder.Services.AddIdentitySessions(builder.Configuration);
```

```json
{ "Identity": { "Sessions": { "Profile": "Regulated" } } }
```

## Identity.Sessions.OpenIddict

```csharp
services.AddScoped<ISessionAudit, MySessionAudit>();
services.AddOpenIddict().AddServer(server => server.AddIdentitySessions(configuration));
```

- Lifetimes: access from the profile, refresh = idle limit (rolling), reuse leeway from the profile.
- Refresh past the absolute cap or idle limit: `invalid_grant`.
- A reused refresh token revokes the whole authorization, calls `ISessionAudit`, counts `identity_sessions_refresh_token_reuse_total` (meter `Identity.Sessions`).
- Token responses with a refresh token carry `refresh_expires_in`.
- `SessionClaimDestinations.Applies(type)`: send amr and auth_time to `SessionClaimDestinations.AccessAndIdentity`.
