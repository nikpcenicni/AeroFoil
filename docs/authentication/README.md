# Authentication overview

AeroFoil has three ways to sign in. Most installs use only the first; single sign-on and app passwords are optional.

| Method | Used by | Where it works |
| --- | --- | --- |
| **Local account** (username and password) | Everyone by default | Web UI, CyberFoil and other shop clients, save sync |
| **Single sign-on** (OpenID Connect) | Users of an identity provider such as Keycloak or Authentik | Web UI only |
| **App password** (per-device login) | Any account, required for SSO-only accounts | CyberFoil and other shop clients, save sync |

## Which should I use?

- **A few people on a home network:** local accounts are enough. Consider app passwords so each console has its own revocable login.
- **You already run an identity provider:** enable [single sign-on](oidc-setup.md) so people use the same login as your other services, and manage access with provider groups.
- **Consoles:** use [app passwords](app-passwords.md). Shop clients cannot open a browser to sign in, so SSO users must use them; local users can.

## How the pieces fit

```mermaid
flowchart LR
    Browser -->|password form| Web[AeroFoil web UI]
    Browser -->|Sign in with SSO| IdP[Identity provider] -->|ID token| Web
    Console[CyberFoil] -->|HTTP Basic: app password or account password| Shop[Shop and save sync]
    Web -->|Profile: create app password| Shop
```

- Every sign-in method maps to the same AeroFoil account, so permissions, the age rating limit, cheat access and frozen state apply the same way.
- The first admin account is always created locally. Single sign-on is offered only after an admin exists.
- An account can be **local**, **local and SSO-linked** (both methods work), or **SSO-only** (no account password). See the [admin guide](admin-guide.md#account-types).

## Next steps

- [Set up single sign-on](oidc-setup.md)
- [Create an app password for CyberFoil](app-passwords.md)
- [Manage SSO users](admin-guide.md)
