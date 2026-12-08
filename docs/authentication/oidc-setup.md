# Single sign-on setup

AeroFoil can let users sign in to the web UI through an OpenID Connect (OIDC) provider. It is off by default and changes nothing until an admin enables it. CyberFoil and other shop clients keep using HTTP Basic auth; SSO users connect them with [app passwords](app-passwords.md).

Provider-specific steps: [Keycloak](providers/keycloak.md) · [Authentik](providers/authentik.md) · [Pocket ID](providers/pocket-id.md) · [Authelia](providers/authelia.md)

## Before you start

- Create the first AeroFoil admin with a local password. SSO stays unavailable until an admin exists, and a local admin is your recovery login if the provider is down.
- Decide the public URL users will open, for example `https://aerofoil.example.com`. The provider redirects back to `<public URL>/login/oidc/callback`.
- If AeroFoil runs behind a reverse proxy, read [Reverse proxies](#reverse-proxies) first.

## Steps

1. **Create a client in your provider.** Use the authorization code flow with a client secret (a *confidential* client). Register the redirect URI `https://aerofoil.example.com/login/oidc/callback`. AeroFoil always uses PKCE (S256), so providers that require it work too.
2. **Open Settings → Authentication** in AeroFoil. The exact callback URL AeroFoil will send is shown under **Redirect URI override**; it must match the one registered in step 1.
3. **Enter the issuer URL, client ID and client secret,** then click **Test discovery**. A green "Discovery OK" message means AeroFoil could read `<issuer>/.well-known/openid-configuration` and the issuer matched.
4. **Choose how accounts are created and what they can access** (see [Users and permissions](#users-and-permissions)).
5. **Turn on Enable single sign-on and click Save authentication.** The login page now shows **Sign in with {Button label}**.
6. **Sign in once with SSO in a private window** to confirm it works before changing anything else.
7. **Optional:** turn off **Show password login**. Local admins can still sign in at `/login?local=1`.

![Settings → Authentication](../images/authentication/settings-authentication.png)

![Login page with the single sign-on button](../images/authentication/login-sso.png)

## Users and permissions

- **Matching.** AeroFoil identifies an SSO user by the provider's issuer and subject (`sub`). It never links an SSO sign-in to an existing account because a username or email matches; use [account linking](admin-guide.md#linking-existing-accounts) for that.
- **New accounts.** With **Create accounts on first sign-in** on, a new account is created the first time someone signs in. The username comes from the **Username claim** (default `preferred_username`), falling back to the email's local part and then the subject. If the name is taken, `-2`, `-3` and so on are added. New accounts get shop access unless shop groups are configured, and never get admin access unless admin groups are configured and match.
- **Group mapping.** Put provider group names in **Admin groups**, **Shop groups** and **Save sync groups**, one per line. At every SSO sign-in, a mapped permission is turned on if the user is in one of its groups and off if not. Matching ignores case and a leading `/` (Keycloak group paths). A permission with no groups configured is left alone and managed on the Users page.
- **Admin implies everything.** Admins always get shop, save-sync and cheat access, as with local accounts.
- **Last admin guard.** A mapping never removes admin access from the last admin account.
- **Restricting sign-in.** Turn on **Only allow users in a mapped group** to reject anyone who matches none of the configured groups.
- **Groups claim.** Set **Groups claim** to the claim that holds group names (default `groups`). Dotted paths work, for example `realm_access.roles`. If the ID token has no such claim and group mappings are configured, AeroFoil also checks the provider's userinfo endpoint.

## Settings reference

Settings live in the `oidc` block of `config/settings.yaml`. The **Env var** column lists the environment variables that override them; overridden fields are read-only in the UI and are never written to `settings.yaml`.

| Setting | Env var | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `AEROFOIL_OIDC_ENABLED` | `false` | Turns single sign-on on |
| `display_name` | `AEROFOIL_OIDC_DISPLAY_NAME` | `SSO` | Button text: "Sign in with …" (max 40 characters) |
| `issuer` | `AEROFOIL_OIDC_ISSUER` | empty | Issuer URL. Must be `https`, or `http` on a private network or `localhost` |
| `client_id` | `AEROFOIL_OIDC_CLIENT_ID` | empty | Client ID from the provider |
| `client_secret` | `AEROFOIL_OIDC_CLIENT_SECRET` | empty | Client secret. Prefer the env var. Leave empty for a public client |
| `scopes` | `AEROFOIL_OIDC_SCOPES` | `openid profile email` | Requested scopes; `openid` is always added |
| `redirect_uri` | `AEROFOIL_OIDC_REDIRECT_URI` | empty | Exact callback URL, when it cannot be derived from the request |
| `username_claim` | — | `preferred_username` | Claim used for new usernames |
| `groups_claim` | — | `groups` | Claim holding group names; dotted paths allowed |
| `admin_groups` | — | `[]` | Groups that grant admin access |
| `shop_groups` | — | `[]` | Groups that grant shop access |
| `backup_groups` | — | `[]` | Groups that grant save-sync access |
| `require_group` | — | `false` | Reject users in none of the mapped groups |
| `auto_provision` | — | `true` | Create accounts on first sign-in |
| `allow_local_login` | — | `true` | Show the password form on the login page |
| `disable_local_basic_auth` | — | `false` | Refuse account passwords from shop clients; app passwords still work |
| `end_session` | — | `true` | Also sign out of the provider when it supports RP-initiated logout |

Example:

```yaml
oidc:
  enabled: true
  display_name: Example SSO
  issuer: https://auth.example.com/realms/example
  client_id: aerofoil
  client_secret: ''   # set AEROFOIL_OIDC_CLIENT_SECRET instead
  scopes: openid profile email
  username_claim: preferred_username
  groups_claim: groups
  admin_groups: [aerofoil-admins]
  shop_groups: [aerofoil-shop]
  backup_groups: [aerofoil-backup]
  require_group: false
  auto_provision: true
  allow_local_login: true
  disable_local_basic_auth: false
  end_session: true
```

Docker Compose example:

```yaml
environment:
  - AEROFOIL_OIDC_ENABLED=true
  - AEROFOIL_OIDC_ISSUER=https://auth.example.com/realms/example
  - AEROFOIL_OIDC_CLIENT_ID=aerofoil
  - AEROFOIL_OIDC_CLIENT_SECRET=change-me
  - AEROFOIL_OIDC_DISPLAY_NAME=Example SSO
```

The app-password lifetime limit is in the `security` block (`app_password_max_days`); see [App passwords](app-passwords.md#lifetime-limit).

## Reverse proxies

AeroFoil builds the callback URL from the incoming request. Behind a reverse proxy that terminates TLS, the request AeroFoil sees is plain `http` on an internal host, so the callback would be wrong. Either:

- **Trust the proxy's forwarded headers.** List the proxy in `security.trusted_proxies` and enable `security.trust_proxy_headers` (or `AEROFOIL_TRUSTED_PROXIES` and `AEROFOIL_TRUST_PROXY_HEADERS`). AeroFoil then uses `X-Forwarded-Proto` and `X-Forwarded-Host`, but only from those proxies. Make sure the proxy sends both headers.
- **Or set Redirect URI override** to the exact public callback URL, for example `https://aerofoil.example.com/login/oidc/callback`.

Check the result in **Settings → Authentication**: the callback URL shown there must match the one registered with the provider character for character.

## Signing out

Logging out of AeroFoil after an SSO sign-in also redirects to the provider's sign-out page when the provider advertises an `end_session_endpoint` and **Sign out of the provider on logout** is on. AeroFoil sends its client ID and asks the provider to return to the AeroFoil login page; some providers require that return URL to be registered as an allowed post-logout redirect URI.

## Turning SSO off

Turn off **Enable single sign-on** and save. The SSO button disappears and the password form is shown again. SSO-only accounts cannot sign in until an admin unlinks them and sets a password; see the [admin guide](admin-guide.md#sso-only-accounts).
