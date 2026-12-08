# App passwords

An app password is a separate login for one device, such as a Switch running CyberFoil. It works for every account, with or without single sign-on.

Why use one:

- Each console has its own login that you can revoke without changing your account password.
- You can limit a device to the shop only, or allow save sync too.
- Accounts that sign in with [single sign-on](oidc-setup.md) have no account password, so they must use app passwords on consoles.

## Create an app password

1. Sign in to the AeroFoil web UI and open **Profile**.
2. Under **App passwords**, enter a **Device label**, for example *Living room Switch*.
3. Choose **Expires** and **Access**:
   - **Shop**: browse and download from the shop.
   - **Save sync**: upload and download save backups. Shown only if your account has backup access.
4. Click **Create app password**.
5. Copy the **Username** and **Password** shown. The password is shown only once; if you lose it, revoke it and create a new one.

![Profile page right after creating an app password](../images/authentication/profile-app-password-created.png)

The username looks like `alex-living-room-switch-7k3q`. The password has 20 characters in groups of four, such as `K7QM-3XPA-9WDR-TC2H`. Dashes are optional and it is not case sensitive, so `k7qm3xpa9wdrtc2h` also works.

## Use it in CyberFoil

In CyberFoil's remote settings:

- **URL**: the shop URL shown with the new password, for example `https://aerofoil.example.com`
- **Username**: the app password username
- **Password**: the app password

## What an app password can do

An app password acts for the account that created it:

- The account's age rating limit, cheat access and frozen state apply.
- Access is the account's current permissions **limited to** the app password's scopes. Removing shop access from the account, or freezing it, immediately stops all of its app passwords.
- An app password cannot sign in to the web UI.

## Manage and revoke

The **App passwords** list on the Profile page shows each device's label, username, access, last use (time and IP address) and expiry. Click **Revoke** to stop a device; it is refused on its next request with *This app password has been revoked.* Revoked entries stay in the list for 30 days and are then deleted.

Admins can see and revoke any user's app passwords from the phone button on the **Users** page. The number next to the button is the count of active app passwords.

![Admin view of a user's app passwords](../images/authentication/users-app-passwords.png)

## Lifetime limit

Admins can set **Settings → Authentication → App passwords → Maximum lifetime (days)** (`security.app_password_max_days`). `0` means no limit.

With a limit set:

- New app passwords must expire within the limit. The **Expires** list on the Profile page only offers allowed choices, and "Never" is hidden.
- Existing app passwords stop working once they are older than the limit, even if they were created as "Never". Their list entry shows the effective expiry.

## Requiring app passwords

**Settings → Authentication → Require app passwords for shop clients** (`oidc.disable_local_basic_auth`) refuses account passwords from CyberFoil and other shop clients for everyone. Shop clients then get *Account passwords are disabled for shop clients. Use an app password.* It only takes effect while single sign-on is enabled.
