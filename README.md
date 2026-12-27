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
