# Pocket ID

Tested with Pocket ID 1.16.0. Field names may differ slightly in other versions.

Pocket ID signs users in with passkeys only. Replace `pocketid.example.com` and `aerofoil.example.com` with your own values.

## 1. Create the client

1. Sign in to Pocket ID as an admin and open **Administration → OIDC Clients → Add OIDC Client**.
2. **Name:** `AeroFoil`.
3. **Callback URLs:** `https://aerofoil.example.com/login/oidc/callback`.
4. **Logout Callback URLs:** `https://aerofoil.example.com/login`.
5. Leave **Public Client** off. **PKCE** can be on; AeroFoil always uses it.
6. Save, then copy the generated **Client ID** (a UUID) and **Client Secret**. The secret is shown once.

## 2. Groups (optional)

1. Open **Administration → User Groups → Add Group**. The **Name** (not the **Friendly Name**) is what appears in the `groups` claim, for example `aerofoil-shop`.
2. Add users to the group.
3. Optionally, in the OIDC client's settings, restrict which user groups may use it so only those users can sign in.

## 3. Configure AeroFoil

| AeroFoil setting | Value |
| --- | --- |
| Issuer URL | `https://pocketid.example.com` (Pocket ID's `APP_URL`) |
| Client ID | The generated UUID |
| Client secret | The generated secret |
| Scopes | `openid profile email groups` |
| Username claim | `preferred_username` |
| Groups claim | `groups` |

Add `groups` to the scopes, or Pocket ID will not send group membership.

## Notes

- **Passkeys need HTTPS.** Browsers only allow passkeys on HTTPS sites or `localhost`, so serve Pocket ID over HTTPS.
- **Subject:** the subject is the Pocket ID user ID.
- **Logout:** AeroFoil sends users to Pocket ID's end-session endpoint, which returns them to the registered logout callback URL.
