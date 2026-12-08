# AeroFoil Helm chart

Deploys [AeroFoil](https://github.com/luketanti/aerofoil) on Kubernetes: a Deployment with one pod, a Service, optional Ingress, and PersistentVolumeClaims for the game library, settings and app data.

## Install

```bash
helm upgrade --install aerofoil ./chart --namespace aerofoil --create-namespace -f my-values.yaml
```

Minimal `my-values.yaml` for an ingress-nginx cluster with cert-manager:

```yaml
ingress:
  enabled: true
  className: nginx
  host: aerofoil.example.com
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
persistence:
  games:
    storageClass: nfs-client
    size: 2Ti
security:
  trustedProxies: [10.244.0.0/16]   # your ingress controller's pod network
  trustProxyHeaders: true
```

Then create the first admin on the Users page. It asks for a one-time setup token:

```bash
kubectl -n aerofoil exec deploy/aerofoil -- cat /app/config/setup-token.txt
```

Or create the admin at startup with `admin.enabled`, `admin.username` and `admin.password` (or `admin.existingSecret`).

## What the chart sets up

- **One replica; the old pod stops before the new one starts.** AeroFoil uses SQLite and in-memory state, so it cannot scale out. Upgrades use `RollingUpdate` with `maxSurge: 0` and `maxUnavailable: 1`, which for one replica behaves like `Recreate`, so ReadWriteOnce volumes can move between nodes.
- **Volumes** (each a PVC by default; use `existingClaim`, `hostPath`, or `enabled: false` for an emptyDir):

  | Value | Mount | Holds | Default claim |
  | --- | --- | --- | --- |
  | `persistence.games` | `/games` | Game library | `<release>-data` |
  | `persistence.config` | `/app/config` | `settings.yaml`, database, keys | `<release>-config` |
  | `persistence.data` | `/app/data` | TitleDB, caches, cheats, save backups | `<release>-appdata` |
  | `persistence.conversionTmp` | `/app/conversion-tmp` | Optional conversion scratch space | `<release>-conversion-tmp` |

  Claims created by the chart carry `helm.sh/resource-policy: keep`, so uninstalling the release never deletes your library or saves.
- **Secret key.** A random `AEROFOIL_SECRET_KEY` is generated on first install and reused on upgrades (or bring your own with `secretKey.existingSecret`).
- **Security context.** The container starts as root so the image can create the runtime user (`puid`/`pgid`, default 1000) and fix volume ownership, then drops to that user. All other capabilities are dropped.
- **Ingress annotations** for ingress-nginx raise the body size (uploads are sent in 32 MiB chunks) and timeouts (large game downloads). Other controllers ignore them; set their equivalents if you use Traefik, HAProxy and so on.
- **Probes.** A startup probe allows up to 15 minutes for the first TitleDB download; readiness checks `/login`.

## Common settings

| Value | Default | Description |
| --- | --- | --- |
| `image.repository` / `image.tag` | `ghcr.io/nikpcenicni/aerofoil` / appVersion | Container image (appVersion is the matching release) |
| `image.digest` | empty | Pin the image by digest, e.g. `sha256:…` from the release notes |
| `image.pullPolicy` | `IfNotPresent` | Use `Always` when following `latest` |
| `puid` / `pgid` | `1000` | User the app runs as; `0` needs `allowRoot: true` |
| `admin.enabled` | `false` | Create or update an admin at startup |
| `oidc.enabled` | `false` | Single sign-on; also set `issuer`, `clientId`, `clientSecret` or `existingSecret` (key `client-secret`). The redirect URI defaults to the ingress host |
| `security.trustedProxies` / `trustProxyHeaders` | `[]` / `false` | Trust forwarded headers from the ingress controller |
| `security.hstsMaxAge` | `0` | Send HSTS on HTTPS responses |
| `security.csrfTrustedOrigins` | `[]` | Extra origins for the same-origin check; the ingress origin is added automatically |
| `security.saveSyncQuotaMb` | `10240` | Per-user save backup storage limit |
| `ingress.enabled` | `false` | Create an Ingress for `ingress.host` |
| `hostNetwork` | `false` | Needed only for LAN discovery (UDP broadcast) |
| `docsBaseUrl` | `""` | Where the web UI's documentation links point; empty keeps the URL baked into the image |
| `extraEnv` / `extraEnvFrom` | `[]` | Any other `AEROFOIL_*` variable from the main README |

See `values.yaml` for every option.

## Upgrading from chart 0.1.x

Chart 1.0 replaces the `persistence.volumes` map and fixes the image name. Rendering fails with a message if old values are passed, so nothing is changed by accident.

1. Map your old values, keeping `storageClass` and `size` identical so the existing claims are reused unchanged:

   | Chart 0.1.x | Chart 1.0 |
   | --- | --- |
   | `persistence.volumes.data` (mounted at `/games`) | `persistence.games` (claim stays `<release>-data`) |
   | `persistence.volumes.config` | `persistence.config` (claim stays `<release>-config`) |
   | `image.repository: a1ex4/aerofoil` | `image.repository: ghcr.io/nikpcenicni/aerofoil` |
   | `ingress.annotations."kubernetes.io/ingress.class"` | `ingress.className` |
   | `replicas` | removed; always 1 |

2. `/app/data` was not persisted in 0.1.x. Chart 1.0 adds `persistence.data` (claim `<release>-appdata`); TitleDB is downloaded again on the first start.
3. Run `helm upgrade` with the new values. Existing sessions end once because a secret key is now set.

## Uninstall

```bash
helm uninstall aerofoil -n aerofoil
```

PersistentVolumeClaims and the secret-key Secret are kept. Delete them with `kubectl delete pvc,secret -l app.kubernetes.io/instance=aerofoil -n aerofoil` when you no longer need the data.
