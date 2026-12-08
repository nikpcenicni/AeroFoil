# Authelia

Tested with Authelia 4.38. Configuration keys may differ in other versions.

Authelia is configured in its YAML file. Replace `auth.example.com` and `aerofoil.example.com` with your own values.

## 1. Hash the client secret

Authelia stores client secrets hashed. Generate a random secret, then hash it:

```bash
docker run --rm authelia/authelia:4.38 authelia crypto hash generate pbkdf2 --variant sha512 --password 'your-client-secret'
```

Put the plain secret in AeroFoil and the `Digest` value in Authelia.

## 2. Add the client

Add a client under `identity_providers.oidc.clients`. The provider also needs `hmac_secret` and `jwks` configured; see Authelia's OpenID Connect provider documentation.

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: aerofoil
        client_name: AeroFoil
        client_secret: '$pbkdf2-sha512$...'   # the Digest from step 1
        public: false
        authorization_policy: one_factor      # or two_factor
        consent_mode: implicit                # or explicit for a consent screen
        redirect_uris:
          - https://aerofoil.example.com/login/oidc/callback
        scopes: [openid, profile, email, groups]
        token_endpoint_auth_method: client_secret_basic
```

AeroFoil authenticates to the token endpoint with HTTP Basic, so `token_endpoint_auth_method` must be `client_secret_basic`.

## 3. Groups (optional)

Authelia sends a user's groups in the `groups` claim when the `groups` scope is requested. With the file backend, groups are listed per user in the users file:

```yaml
users:
  example-user:
    displayname: Example User
    email: example-user@example.com
    groups: [aerofoil-shop]
    password: '$argon2id$...'
```

## 4. Configure AeroFoil

| AeroFoil setting | Value |
| --- | --- |
| Issuer URL | `https://auth.example.com` (Authelia's `authelia_url`) |
| Client ID | `aerofoil` |
| Client secret | The plain secret from step 1 |
| Scopes | `openid profile email groups` |
| Username claim | `preferred_username` |
| Groups claim | `groups` |

## Notes

- **HTTPS is required.** Authelia only serves its portal over HTTPS. If it uses a certificate from a private CA, AeroFoil must trust that CA (for example, set `REQUESTS_CA_BUNDLE` to the CA file in the AeroFoil container), or **Test discovery** reports that it could not reach the issuer.
- **Logout:** Authelia 4.38 does not advertise an end-session endpoint, so logging out of AeroFoil does not sign the user out of Authelia.
- **Subject:** Authelia uses an opaque, per-user identifier as the subject.
