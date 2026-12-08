# Authentik

Tested with Authentik 2024.12.3. Field names may differ slightly in other versions.

Replace `authentik.example.com`, the slug `aerofoil` and `aerofoil.example.com` with your own values.

## 1. Create the provider

1. Open **Applications → Providers → Create → OAuth2/OpenID Provider**.
2. **Name:** `AeroFoil`. **Authorization flow:** `default-provider-authorization-implicit-consent` (or the explicit-consent flow if you want a consent screen).
3. **Client type:** Confidential. Note the generated **Client ID** and **Client Secret**, or set your own.
4. **Redirect URIs:** strict, `https://aerofoil.example.com/login/oidc/callback`.
5. **Signing key:** select a certificate, for example `authentik Self-signed Certificate`. AeroFoil verifies ID tokens against the provider's published keys, so a signing key is required.
6. Keep the default scopes (`openid`, `email`, `profile`). Save.

## 2. Create the application

1. Open **Applications → Applications → Create**.
2. **Name:** `AeroFoil`. **Slug:** `aerofoil`. **Provider:** the provider from step 1. Save.
3. Optionally bind groups or users to the application to control who may sign in.

## 3. Groups (optional)

Authentik's default `profile` scope already includes a `groups` claim with group names. Create groups such as `aerofoil-admins` and `aerofoil-shop`, add users, and enter the same names in AeroFoil's group mappings.

## 4. Configure AeroFoil

| AeroFoil setting | Value |
| --- | --- |
| Issuer URL | `https://authentik.example.com/application/o/aerofoil/` |
| Client ID | From the provider |
| Client secret | From the provider |
| Scopes | `openid profile email` |
| Username claim | `preferred_username` |
| Groups claim | `groups` |

The issuer is the provider's **OpenID Configuration Issuer**, shown on the provider page, and ends with a slash. AeroFoil accepts it with or without the slash.

## Notes

- **Subject:** by default Authentik sends a hashed user ID as the subject (**Subject mode** on the provider). Self-service linking from the Profile page works with any mode. If admins will link users by subject, choose a mode whose value you can look up, such as the user's UUID, **before** users first sign in; changing the mode later changes every user's subject and breaks existing links.
- **Logout:** AeroFoil sends users to Authentik's end-session endpoint, which runs the provider's invalidation flow.
