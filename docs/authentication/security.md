# Security model

This page explains how AeroFoil protects single sign-on and app passwords, and what remains your responsibility.

## Single sign-on

| Risk | How AeroFoil handles it |
| --- | --- |
| Taking over an account by creating a provider user with the same username or email | Users are matched only by issuer and subject (`sub`). Linking needs the user's own signed-in session or an admin |
| Forged or replayed sign-in callbacks | Each sign-in uses a one-time `state`, a `nonce` and PKCE (S256), stored in the session and checked on return |
| Forged ID tokens | The signature is checked against the provider's published keys, along with issuer, audience, expiry and nonce. Unsigned tokens are rejected |
| Redirecting users to another site after sign-in | Only same-site relative paths are accepted as the post-sign-in destination |
| Spoofed forwarded headers changing the callback URL | `X-Forwarded-Proto` and `X-Forwarded-Host` are used only from `security.trusted_proxies` |
| Losing access when the provider is down | The first admin is always local, the last local admin cannot switch to SSO-only, and `/login?local=1` stays available for local admins |
| Group changes demoting every admin | A mapping never removes admin access from the last admin |
| Client secret exposure | The secret is masked in the settings UI and API. Set through `AEROFOIL_OIDC_CLIENT_SECRET`, it is never written to `settings.yaml` |

The session cookie uses `SameSite=Lax` so it survives the top-level redirect back from the provider. Set a long random `AEROFOIL_SECRET_KEY` in production; it signs the session.

## Accounts and sessions

| Risk | How AeroFoil handles it |
| --- | --- |
| Someone claiming a fresh install before you do | Creating the first admin needs a one-time setup token from the server log or `config/setup-token.txt` |
| Finding out which usernames exist | Shop clients get the same *Invalid username or password.* for unknown users and wrong passwords; freeze messages are shown only after a correct password |
| Password guessing from many addresses | Failures are counted per IP (IPv6 per /64) and per account; either can trigger a temporary lockout |
| A stolen session outliving a password change | Changing or resetting a password, freezing an account or switching it to SSO-only signs out every other session and remember-me cookie. Remember-me lasts 30 days |
| Weak passwords | Passwords must be at least 8 characters |
| Cross-site request forgery | Session cookies are `SameSite=Lax`, and state-changing requests from signed-in browsers must come from the same origin |
| Clickjacking | Pages may only be framed by AeroFoil itself (`X-Frame-Options`, CSP `frame-ancestors`) |
| Cookies sent over plain HTTP | Cookies are marked `Secure` when the request arrived over HTTPS, or always with `AEROFOIL_SECURE_COOKIES=true` |
| One user's save backups mixing with another's | Usernames whose save folder name would collide with an existing user's are refused |

## App passwords

| Risk | How AeroFoil handles it |
| --- | --- |
| Stolen or leaked console credentials | Each device has its own credential with its own scopes and optional expiry; revoking one does not affect others or the account password |
| Database leaks | Only a SHA-256 hash of each password is stored. The password is about 100 bits of server-generated randomness, so a fast hash is sufficient. It is shown once and never logged |
| Guessing | Wrong passwords count toward the IP and account lockouts. Comparisons run in constant time, including for unknown usernames |
| A stale device locking out a household | Revoked or expired app passwords are refused but do not count toward the IP lockout |
| Bypassing parental controls | An app password acts as its owner, so the owner's age rating limit, cheat access and frozen state apply |
| Over-privileged devices | Access is the owner's current permissions limited to the credential's scopes, and changes to the owner apply immediately |
| Usernames colliding with app password logins | A username cannot be created or renamed to an existing app password login name, and the reverse |

## Your responsibilities

See [Exposing AeroFoil to the internet](../internet-exposure.md) for a full checklist.


- Serve AeroFoil over HTTPS when it is reachable from outside your network.
- Set `AEROFOIL_SECRET_KEY` to a long random value.
- If you use a reverse proxy, configure [trusted proxies](oidc-setup.md#reverse-proxies) rather than trusting forwarded headers from anywhere.
- Keep at least one admin with a local password, and store it safely.
- Review the [Stale SSO](admin-guide.md#finding-stale-sso-users) filter: users removed from a provider group keep their permissions, including app passwords, until they next sign in with SSO. Consider an [app password lifetime limit](app-passwords.md#lifetime-limit).
- Revoke app passwords for lost or sold consoles.
