# Pinning and verifying images

AeroFoil images are published to `ghcr.io/nikpcenicni/aerofoil` for `linux/amd64` and `linux/arm64`. Every image is signed with [cosign](https://docs.sigstore.dev/cosign/overview/), so admission controllers such as Kyverno and registries such as Harbor can check that an image was built by this repository's CI before it runs.

## Which reference to use

| Reference | Moves? | Use it for |
| --- | --- | --- |
| `2.7.0` | No, published once per release | Pinning a release by tag |
| `2.7.0@sha256:…` | No, content-addressed | Strict pinning; required by most "pin by digest" policies |
| `2.7`, `2` | Yes, to the newest matching release | Picking up patch or minor releases automatically |
| `latest` | Yes, every push to `master` | Trying unreleased changes |
| `sha-<commit>` | No | A specific CI build |

Releases are created by pushing a `vX.Y.Z` Git tag. Each [GitHub release](https://github.com/nikpcenicni/AeroFoil/releases) lists the image digest, the tags that point at it, and the exact `cosign verify` command for that build.

The Helm chart defaults to the release that matches its `appVersion`. To pin by digest as well:

```yaml
image:
  tag: "2.7.0"
  digest: "sha256:<digest from the release notes>"
```

## How images are signed

Signing is keyless: there is no long-lived private key. CI signs with a short-lived certificate issued to the GitHub Actions workflow, and the signature is recorded in the public [Rekor](https://docs.sigstore.dev/logging/overview/) transparency log. The certificate identifies the workflow that built the image:

| Field | Value |
| --- | --- |
| Issuer | `https://token.actions.githubusercontent.com` |
| Identity (release) | `https://github.com/nikpcenicni/AeroFoil/.github/workflows/docker-native-build.yml@refs/tags/v<version>` |
| Identity (`latest`) | `https://github.com/nikpcenicni/AeroFoil/.github/workflows/docker-native-build.yml@refs/heads/master` |

Signatures use cosign's classic format (a `sha256-<digest>.sig` tag next to the image), which Harbor and every Kyverno release understand.

## Verify by hand

```sh
cosign verify ghcr.io/nikpcenicni/aerofoil:2.7.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/nikpcenicni/AeroFoil/\.github/workflows/docker-native-build\.yml@refs/tags/v'
```

The regular expression accepts any release. To accept only one release, use `--certificate-identity` with the full identity from the release notes.

## Kyverno

This policy admits AeroFoil pods only when the image was signed by a release build, and rewrites the image reference to its digest so the running pod cannot drift if a tag moves:

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-aerofoil-image
spec:
  validationFailureAction: Enforce
  webhookTimeoutSeconds: 30
  rules:
    - name: verify-aerofoil-signature
      match:
        any:
          - resources:
              kinds:
                - Pod
      verifyImages:
        - imageReferences:
            - "ghcr.io/nikpcenicni/aerofoil*"
          mutateDigest: true
          verifyDigest: true
          required: true
          attestors:
            - entries:
                - keyless:
                    issuer: https://token.actions.githubusercontent.com
                    subjectRegExp: '^https://github\.com/nikpcenicni/AeroFoil/\.github/workflows/docker-native-build\.yml@refs/tags/v.+$'
                    rekor:
                      url: https://rekor.sigstore.dev
```

- To also allow `latest` builds from `master`, change the end of `subjectRegExp` to `@refs/(tags/v.+|heads/master)$`.
- If pods pull through Harbor (below), set `imageReferences` to the Harbor path, for example `harbor.example.com/ghcr/nikpcenicni/aerofoil*`. The signature must be available there too, which is why the Harbor section uses replication.
- Kyverno 1.13 and later prefer a per-rule `failureAction: Enforce` over `spec.validationFailureAction`; both work.

## Harbor

To keep a pinned copy of each release in Harbor:

1. **Registry endpoint.** In *Administration → Registries*, add an endpoint of type *GitHub GHCR* with the URL `https://ghcr.io`. The image is public, so no credentials are needed.
2. **Replication rule.** In *Administration → Replications*, create a pull-based rule:
   - Source registry: the GHCR endpoint.
   - Name filter: `nikpcenicni/aerofoil`.
   - Tag filter: `[0-9]*.[0-9]*.[0-9]*`, which matches release tags only.
   - Destination: a project such as `ghcr`.
   - Trigger: scheduled, or manual after each release.

   Replication copies the cosign signature with the image. Harbor shows it as a signed accessory.
3. **Tag immutability.** In the project's *Policy → Tag Immutability*, add a rule for repositories `**` and tags `[0-9]*.[0-9]*.[0-9]*`. A release tag can then never be overwritten in Harbor.
4. **Signature enforcement (optional).** In the project's *Configuration*, enable *Cosign* under *Deployment security*. Harbor then refuses to serve unsigned images from that project.

A proxy-cache project also works for pulling releases, but it does not fetch signatures. Use replication if Harbor or Kyverno must check signatures.
