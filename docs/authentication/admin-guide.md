# Admin guide: SSO users and app passwords

This page covers day-to-day admin tasks once [single sign-on](oidc-setup.md) is set up.

## Account types

| Type | Badge on the Users page | Signs in to the web UI with | Shop clients use |
| --- | --- | --- | --- |
| Local | none | Password | Account password or app password |
| Local, SSO-linked | **SSO linked** | Password or SSO | Account password or app password |
| SSO-only | **SSO** | SSO | App password only |

Accounts created by SSO sign-in start as SSO-only.

## Linking existing accounts

Linking attaches a provider identity to an existing AeroFoil account, so the person keeps their username, save backups, requests and app passwords.

**Users link themselves:**

1. They sign in with their password and open **Profile → Single sign-on**.
2. They click **Link {provider} account** and sign in at the provider.
3. They return to the Profile page with *Single sign-on account linked.* Both sign-in methods now work.

If that provider account is already linked to someone else, they see *That sign-in account is already linked to another AeroFoil user.* and nothing changes.

![Profile page after linking](../images/authentication/profile-sso.png)

**Admins link by subject:**

1. Find the user's subject (`sub`) in the provider. In Keycloak it is the user's ID; in Authentik it is shown on the user's page depending on the provider's subject mode.
2. On the **Users** page, click the shield button for the account.
3. Enter the subject under **Link by provider subject** and click **Link**.

The configured issuer is used. Issuers are compared without a trailing slash.

![Users page SSO dialog](../images/authentication/users-sso-dialog.png)

## SSO-only accounts

A linked user can choose **Profile → Single sign-on → Use single sign-on only**. Their account password is replaced with a random one, the change-password form is hidden, and shop clients must use app passwords.

This is refused for the last admin that still has a local password: *Keep at least one admin with a local password for recovery.*

**Unlinking:**

- A local, SSO-linked user can click **Unlink** on their Profile page.
- An SSO-only user cannot unlink themselves; an admin must do it.
- When an admin unlinks an SSO-only account from the shield button, the account becomes local again. Its password is still random, so the admin sees *Set a new password for this user before they can sign in.* Use the key button on the Users page to set one.

## Permissions managed by groups

When group mappings are configured, the mapped permissions of SSO-linked users are overwritten at every SSO sign-in. The **Modify user** dialog disables those checkboxes and shows *Some permissions are managed by single sign-on groups and are updated at each sign-in.* Change the user's groups in the provider instead.

Permissions without a mapping (cheat access, the age rating limit, and any of admin/shop/save-sync that has no groups) stay editable.

![Modify user dialog with group-managed permissions](../images/authentication/users-edit-managed.png)

## Finding stale SSO users

Tick **Stale SSO** above the users table to list SSO-linked accounts with no SSO sign-in for 90 days, or none at all. The shield dialog shows each user's last SSO sign-in.

Group mappings only update permissions when someone signs in. A user removed from a group at the provider keeps their AeroFoil permissions, including working app passwords, until they next sign in with SSO. Use this filter to find such accounts, then freeze or remove them, or revoke their app passwords. A [lifetime limit](app-passwords.md#lifetime-limit) on app passwords also bounds this.

## Freezing and deleting

- **Freeze** (snowflake button) blocks web sign-in, SSO sign-in and every app password for the account. Shop clients show the freeze message.
- **Delete** removes the account and all of its app passwords. The provider identity is released and can be linked to another account.

## Recovery when the provider is down

- If **Show password login** is on, admins and users with local passwords sign in as usual.
- If it is off, open `/login?local=1`. The password form appears, but only admins with a local password are accepted.
- Accounts created by `USER_ADMIN_NAME` / `USER_ADMIN_PASSWORD` are local admins and always work here.
- To turn SSO off entirely, set `AEROFOIL_OIDC_ENABLED=false` (or `oidc.enabled: false` in `settings.yaml`) and restart.

## Audit trail

Sign-in activity is recorded as access events with these kinds, among others:

| Event | Meaning |
| --- | --- |
| `oidc_login_success` | SSO sign-in |
| `oidc_login_failed_<reason>` | SSO sign-in refused: `cancelled`, `failed`, `not_authorized`, `frozen`, `error` |
| `oidc_login_blocked_ip` | SSO callback from a blocked IP |
| `oidc_link`, `oidc_unlink`, `oidc_sso_only` | Account linking changes |
| `login_denied_sso_account` | Password form used by an SSO-only account |
| `login_denied_local_disabled` | Non-admin used `/login?local=1` while password login is hidden |
| `app_password_created`, `app_password_revoked` | App password changes |
| `shop_auth_success_app_password` | Shop request with an app password |
| `shop_auth_failed_<reason>_app_password` | Shop request with a bad, revoked or expired app password |
| `save_sync_auth_*` | The same events for save sync |
