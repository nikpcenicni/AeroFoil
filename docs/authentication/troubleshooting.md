# Troubleshooting sign-in

Start with the AeroFoil log: SSO problems are logged with the `oidc` logger, and **Test discovery** in **Settings → Authentication** checks the provider connection without signing anyone in.

## Messages on the login page

| Message | Likely cause | Fix |
| --- | --- | --- |
| *Single sign-on is not configured.* | SSO is off, the settings are incomplete or invalid, or no admin exists yet | Check **Settings → Authentication** for errors; create the first admin locally |
| *Sign-in was cancelled.* | The user declined consent or cancelled at the provider (`access_denied`) | Sign in again |
| *Single sign-on failed. Try again.* | State mismatch (often an expired or lost session cookie), token exchange failed, or the ID token was rejected | See [Single sign-on failed](#single-sign-on-failed) |
| *Your account is not authorised for AeroFoil.* | **Only allow users in a mapped group** is on and the user is in none of them, or **Create accounts on first sign-in** is off and no account is linked | Add the user to a mapped group, or link their account |
| *Your account is frozen.* | An admin froze the account | Unfreeze it on the Users page |
| *The sign-in provider could not be reached…* | AeroFoil could not load the provider's discovery document | Check the issuer URL and that AeroFoil's server can reach the provider |
| *Sign-in is blocked from this network.* | The client IP is locked out or on the permanent block list | Wait for the lockout or unlock it under the Activity page lockouts |

## Single sign-on failed

Look in the AeroFoil log for `SSO callback rejected` or `SSO callback failed`:

- **`mismatching_state`** — The session cookie from the start of sign-in did not come back. Common causes: the user started on one hostname and returned on another (`http://` vs `https://`, IP vs name), the browser blocks cookies, or AeroFoil restarted without a fixed `AEROFOIL_SECRET_KEY`. Use one public URL and set `AEROFOIL_SECRET_KEY`.
- **`invalid_client`** — Wrong client ID or secret, or the provider expects a different client authentication method. AeroFoil sends the secret with HTTP Basic (`client_secret_basic`), or none when the secret is empty.
- **`invalid_grant`** — The code was already used or expired, or the redirect URI differs from the one used to start sign-in. Retry; check the redirect URI.
- **Invalid claim `iss`** — The issuer in the ID token does not match the discovery document. Use the issuer exactly as the provider reports it.
- **Invalid claim `aud`** — The token was issued for a different client. Check the client ID.
- **`expired_token` or `iat` errors** — The clocks of the AeroFoil server and the provider differ by more than two minutes. Sync both with NTP.

## Provider error pages

| Provider says | Fix |
| --- | --- |
| Invalid redirect URI / `redirect_uri` mismatch | Register the callback shown under **Settings → Authentication** exactly, including scheme, host, port and path. Behind a proxy, see [Reverse proxies](oidc-setup.md#reverse-proxies) |
| Invalid scope | Remove scopes the provider does not support from **Scopes**; keep `openid` |
| Client not found / unauthorized client | Check the client ID, and that the client allows the authorization code flow |

## Test discovery errors

| Message | Fix |
| --- | --- |
| *Could not reach the issuer* | DNS, firewall or TLS problem between AeroFoil and the provider. From a Docker container, `localhost` is the container itself; use a hostname the container can resolve |
| *Discovery returned HTTP 404* | Wrong issuer path. The issuer is the URL that `/.well-known/openid-configuration` is appended to |
| *Issuer mismatch* | The provider reports a different issuer. Copy the issuer exactly from the message |
| *Discovery is missing: …* | The URL is not an OpenID Connect provider |

## Groups are not applied

1. Confirm group mappings are set and saved. Group names are compared without case and without a leading `/`.
2. Confirm the provider sends groups. Decode a fresh ID token, or check the provider's token preview, for the claim named in **Groups claim**. Some providers only include groups when the `groups` scope is requested; add it to **Scopes**.
3. Permissions update only at SSO sign-in. Sign out and sign in again.
4. A permission without groups configured is never changed by SSO.
5. The last admin is never demoted by a mapping.

## Shop clients and app passwords

| CyberFoil shows | Cause |
| --- | --- |
| *This account signs in with single sign-on. Use an app password.* | SSO-only account used its username and old password |
| *Account passwords are disabled for shop clients. Use an app password.* | **Require app passwords for shop clients** is on |
| *Invalid username or password.* | Wrong username or app password; check for typos (dashes and case do not matter in app passwords) |
| *This app password has been revoked.* / *has expired.* | Create a new app password |
| *This app password is not allowed to use shop.* | The app password only has Save sync access |
| *Too many failed attempts from this client IP…* | IP lockout after repeated wrong passwords. Revoked or expired app passwords do not count toward it |
| *Too many failed attempts for this account…* | Account lockout after repeated wrong passwords from any address. Unlock it on the Activity page (`user:<name>`) or wait |

Save sync reports *Invalid save sync credentials.* for a wrong username or password and *This app password does not include save sync access.* when the scope is missing.

## Password login is hidden and nobody can sign in

Open `/login?local=1` and sign in as an admin with a local password. If none exists, set `USER_ADMIN_NAME` and `USER_ADMIN_PASSWORD` and restart, or set `AEROFOIL_OIDC_ENABLED=false` and restart to turn SSO off. See [Recovery](admin-guide.md#recovery-when-the-provider-is-down).

## Other messages

| Message | Cause and fix |
| --- | --- |
| *Enter the setup token from the server log or config/setup-token.txt.* | Creating the first admin needs the one-time setup token. Find it with `docker logs aerofoil` or in `config/setup-token.txt` |
| *Cross-site request blocked.* (or a 403 when saving settings) | The browser's `Origin` did not match the host AeroFoil saw. Usually a reverse proxy rewrites the Host header: forward it (`proxy_set_header Host $host;`) or add your public URL to `AEROFOIL_CSRF_TRUSTED_ORIGINS` |
| *Password must be at least 8 characters.* | Choose a longer password |
| *Username already exists.* for a name that looks new | Another user's save folder would have the same name (for example `Alice` and `alice`). Choose a different name |
| *Save storage limit … reached.* | Delete old save backups, or raise `AEROFOIL_SAVE_SYNC_QUOTA_MB` |

