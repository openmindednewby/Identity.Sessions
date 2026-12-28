# Changelog

## 1.0.0

- First public release (repository and package made public, D-SESSIONS-PUBLIC). No API change from 0.2.1.

## 0.2.1

- `RejectExpiredRefreshGrant` fails closed: a refresh grant with a missing token date, or (when a cap is set) a missing authorization id, entry or creation date, gets `invalid_grant` "The session can no longer be verified."
- Without an `AbsoluteCap` the idle limit is enforced with no authorization lookup.
- Startup validation fails when an `AbsoluteCap` is set and OpenIddict authorization storage is disabled.

## 0.2.0

- New package `Identity.Sessions.OpenIddict`: `AddIdentitySessions` on `OpenIddictServerBuilder` sets access, refresh (idle) and reuse-leeway lifetimes from the profile.
- `RejectExpiredRefreshGrant`: refresh past the absolute cap or idle limit gets `invalid_grant`.
- `RevokeFamilyOnRefreshTokenReuse`: a redeemed refresh token used again revokes its authorization and tokens, calls `ISessionAudit`, counts `identity_sessions_refresh_token_reuse_total`.
- `AttachRefreshExpiresIn`: token responses with a refresh token carry `refresh_expires_in`.
- `SessionClaimDestinations`: amr and auth_time go to the access and ID token.

## 0.1.0

- `SessionLifetimeOptions` with Consumer and Regulated presets, startup validation of `Profile`.
- `RefreshGrantPolicy` with an idle limit and an absolute cap.
