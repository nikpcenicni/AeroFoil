# AeroFoil documentation

The main [README](../README.md) covers installation and day-to-day features. These pages go deeper on topics that need more than a README section.

## Deployment

- [Exposing AeroFoil to the internet](internet-exposure.md): reverse proxy, HTTPS, trusted proxies and other settings to check first
- [Pinning and verifying images](image-verification.md): release tags, digests, cosign signatures, Kyverno and Harbor

## Authentication

- [Overview](authentication/README.md): local accounts, single sign-on and app passwords, and which to use when
- [Single sign-on setup](authentication/oidc-setup.md): connect an OpenID Connect provider, with a full settings reference
- Provider guides: [Keycloak](authentication/providers/keycloak.md), [Authentik](authentication/providers/authentik.md), [Pocket ID](authentication/providers/pocket-id.md), [Authelia](authentication/providers/authelia.md)
- [App passwords](authentication/app-passwords.md): connect CyberFoil and other shop clients
- [Admin guide](authentication/admin-guide.md): linking accounts, managed permissions, recovery
- [Troubleshooting](authentication/troubleshooting.md): error messages and fixes
- [Security model](authentication/security.md): how sign-in and credentials are protected
