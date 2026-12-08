# Exposing AeroFoil to the internet

AeroFoil is safe to reach from outside your network when it sits behind an HTTPS reverse proxy and the settings below are in place. Work through this list before opening a port.

## Checklist

- [ ] **Create the first admin before exposing the server.** Until an admin exists, the Users page asks for a one-time setup token from the server log (`docker logs aerofoil`) or `config/setup-token.txt`. Creating the admin locally first avoids the question entirely.
- [ ] **Serve AeroFoil over HTTPS** through a reverse proxy (Caddy, Traefik, Nginx Proxy Manager, nginx).
- [ ] **Tell AeroFoil about the proxy.** Set `AEROFOIL_TRUSTED_PROXIES` to the proxy's IP or Docker network and `AEROFOIL_TRUST_PROXY_HEADERS=true`. Without this every client appears to come from the proxy: failed-login lockouts, country rules and the Activity page lose per-client detail. Settings shows a warning when forwarding headers arrive from an untrusted address.
- [ ] **Forward the Host header** (most proxies do by default; nginx needs `proxy_set_header Host $host;`). AeroFoil rejects cross-site form posts from signed-in browsers by comparing the request's `Origin` with the host it was sent to. If your proxy rewrites Host, add your public URL to `AEROFOIL_CSRF_TRUSTED_ORIGINS`.
- [ ] **Set `AEROFOIL_SECRET_KEY`** to a long random value, so sessions survive restarts and cannot be forged.
- [ ] **Limit request bodies at the proxy** to what you need (for example 1 GiB). AeroFoil's own limit is `AEROFOIL_WSGI_MAX_REQUEST_BODY_SIZE` (default 1 GiB). The web uploader sends game files in chunks, so this does not limit library uploads.
- [ ] **Keep the shop private** (Settings → Shop → uncheck public) unless you intend anyone to browse and download.
- [ ] **Use app passwords on consoles** and revoke them when a device is lost. Consider **Require app passwords for shop clients** and an app password lifetime limit.
- [ ] **Run the container as a non-root user** (the default `PUID`/`PGID` of 1000). `0` is refused unless `AEROFOIL_ALLOW_ROOT=true`.

## Optional hardening

| Setting | What it does |
| --- | --- |
| `AEROFOIL_HSTS_MAX_AGE` | Sends `Strict-Transport-Security` with this max-age on HTTPS responses. Enable once HTTPS works reliably; browsers then refuse plain HTTP for that long. Many proxies can set this instead |
| `AEROFOIL_SECURE_COOKIES=true` | Always mark cookies `Secure`. Without it, cookies are marked `Secure` automatically when the request arrived over HTTPS (directly or via a trusted proxy) |
| `AEROFOIL_AUTH_ALLOWED_COUNTRY_CODES` / `AEROFOIL_AUTH_BLOCKED_COUNTRY_CODES` | Allow or block countries at the edge (needs a GeoLite database and correct proxy settings) |
| `AEROFOIL_SAVE_SYNC_QUOTA_MB` | Per-user limit for save backup storage (default 10 GiB) |
| Settings → Shop → External access: Tinfoil/CyberFoil only | Hides the web UI from casual visitors on public IPs. It checks request headers, which any client can send, so it is not a security boundary |

## What AeroFoil does by default

- Sends `X-Frame-Options`, `Content-Security-Policy: frame-ancestors 'self'`, `X-Content-Type-Options` and `Referrer-Policy` on every response.
- Locks out an IP (IPv6 by /64) after repeated failed sign-ins, and an account after more failures from any number of addresses. Admins can unlock both on the Activity page.
- Returns the same error for unknown users and wrong passwords.
- Signs out other sessions and remember-me cookies when a password changes, an account is frozen or switched to single sign-on only.
- Requires passwords of at least 8 characters.
- Limits save archives and their extracted size.

See also: [Authentication security model](authentication/security.md).
