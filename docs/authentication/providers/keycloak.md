# Keycloak

Tested with Keycloak 26.0.7. Field names may differ slightly in other versions.

Throughout, replace `keycloak.example.com`, the realm `example` and `aerofoil.example.com` with your own values.

## 1. Create the client

1. In your realm, open **Clients → Create client**.
2. **Client type:** OpenID Connect. **Client ID:** `aerofoil`. Click **Next**.
3. Turn on **Client authentication**. Keep **Standard flow** on; **Direct access grants** can be off. Click **Next**.
4. **Valid redirect URIs:** `https://aerofoil.example.com/login/oidc/callback`.
5. **Valid post logout redirect URIs:** `https://aerofoil.example.com/login`. Click **Save**.
6. Copy the secret from the **Credentials** tab.

## 2. Send groups (optional)

To map Keycloak groups to AeroFoil permissions:

1. Open the client, then **Client scopes → aerofoil-dedicated → Configure a new mapper → Group Membership**.
2. **Name:** `groups`. **Token Claim Name:** `groups`.
3. Turn **Full group path** off, and keep **Add to ID token** and **Add to userinfo** on. Save.
4. Create groups such as `aerofoil-admins` and `aerofoil-shop` and add users to them.

AeroFoil ignores a leading `/`, so full group paths also match top-level groups.

**Using realm roles instead of groups:** set **Groups claim** in AeroFoil to `realm_access.roles`. Keycloak does not put realm roles in the ID token or userinfo by default. Open **Client scopes → roles → Mappers → realm roles** and turn on **Add to ID token** (or **Add to userinfo**), or AeroFoil will not see them.

## 3. Configure AeroFoil

| AeroFoil setting | Value |
| --- | --- |
| Issuer URL | `https://keycloak.example.com/realms/example` |
| Client ID | `aerofoil` |
| Client secret | From the **Credentials** tab |
| Scopes | `openid profile email` |
| Username claim | `preferred_username` |
| Groups claim | `groups` (or `realm_access.roles`) |

Click **Test discovery**, enable single sign-on and save.

## Notes

- **Subject:** the subject AeroFoil stores is the Keycloak user ID, shown on the user's **Details** tab. Use it for **Link by provider subject** on the Users page.
- **Logout:** Keycloak shows a "Do you want to log out?" confirmation, because AeroFoil identifies itself with its client ID rather than an ID token. The post-logout redirect URI must be registered (step 1.5), or Keycloak shows an error instead.
- **Required user fields:** if Keycloak's user profile requires fields a user has not filled in (for example first and last name), Keycloak asks for them during sign-in before returning to AeroFoil.
