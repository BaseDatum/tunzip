# tun.zip Static Site Deployment (`deploy/site`)

Static apex site for `https://tun.zip`, built from `site/` (Vite + TypeScript + Caddy 2) and deployed to namespace `tunzip-site` on the `rwx-dev` Kubernetes cluster behind the shared HAProxy ingress controller and `cert-manager`.

## Files

| File | Purpose |
|---|---|
| `Dockerfile` | Multi-stage build (`oven/bun:1-slim` -> `caddy:2.9-alpine`, non-root `10001:10001`, port `8080`, copies repo-root `install.sh` / `install.ps1` if present) |
| `Caddyfile` | Static serving on `:8080`, `zstd` + `gzip`, immutable `/assets/*` caching, strict security headers, `text/plain` for `/install.sh`, `/install.ps1`, `/llms.txt`, `/llms-full.txt`, and `/healthz` |
| `k8s/base/` | Base Kustomize manifests: 2-replica non-root read-only `Deployment` (`ghcr.io/basedatum/tunzip-site`) + `ClusterIP` `Service` on `8080` |
| `k8s/rwx-dev/` | `rwx-dev` overlay: `Namespace` `tunzip-site`, HAProxy TLS-terminated `Ingress` for `tun.zip` via `cert-manager.io/cluster-issuer: letsencrypt`, and `ghcr-secret` pull secret |

## Architecture Note (No Collision With `*.tun.zip` Blind Edge)

- `share-edge` (namespace `theuth-share`) uses HAProxy SNI passthrough (`haproxy.org/ssl-passthrough: "true"`) for `*.tun.zip` and `*.<name>.tun.zip`, and rejects apex `tun.zip`.
- `tunzip-site` (namespace `tunzip-site`) uses a standard TLS-terminated HAProxy `Ingress` for apex `tun.zip` **only** (NOT `ssl-passthrough`), matching how `theuth.io` is served on `rwx-dev`.

---

## Step 1: Retrieve the `rwx-dev` cert-manager ACME Account URI

Before adding the apex CAA record, read the exact Let's Encrypt ACME account URI registered by the `rwx-dev` cluster's `letsencrypt` `ClusterIssuer`:

```sh
# Primary method: read status.acme.uri from the ClusterIssuer
kubectl get clusterissuer letsencrypt -o jsonpath='{.status.acme.uri}'; echo

# Inspect the full ClusterIssuer status & HTTP-01 solver config if needed
kubectl get clusterissuer letsencrypt -o yaml
```

Expected format:

```text
https://acme-v02.api.letsencrypt.org/acme/acct/<RWX_DEV_CERT_MANAGER_ACCOUNT_ID>
```

> If `status.acme.uri` is empty, verify the `ClusterIssuer` has `Ready=True` (`kubectl describe clusterissuer letsencrypt`) and check the cert-manager controller logs in namespace `cert-manager`.

---

## Step 2: Configure DNS & Narrow Apex CAA at Porkbun

`tun.zip.` currently publishes strict CAA records pinned to `share-edge`'s production ACME account (`https://acme-v02.api.letsencrypt.org/acme/acct/4035598822`, `validationmethods=dns-01`), and `share-edge` runs a daily `require_caa: true` check that flips admission to `closed` if those records are removed.

### Critical CAA Rules

1. **NEVER remove or modify `issuewild`** — `issuewild` must remain pinned exclusively to `share-edge`'s DNS-01 account so only the blind edge can issue wildcard tenant certificates.
2. **NEVER remove `share-edge`'s existing `issue` record** — `share-edge`'s daily CAA check requires both its `issue` and `issuewild` lines to remain present.
3. **NEVER add an unconstrained `0 issue "letsencrypt.org"` record** — that would weaken tenant issuance isolation.

### Exact Records to Add at Porkbun

1. **Apex `A` (or `ALIAS`) record** pointing `tun.zip.` to the `rwx-dev` HAProxy ingress public IP (the same IP currently serving `theuth.io`):
   ```text
   Host:  tun.zip. (apex / @)
   Type:  A
   Value: <rwx-dev HAProxy ingress IP>
   TTL:   300
   ```
   Check the current `theuth.io` IP first:
   ```sh
   dig +short A theuth.io
   ```

2. **ONE narrow non-wildcard `CAA` record** allowing only `rwx-dev`'s cert-manager account to issue a non-wildcard apex certificate via `http-01`:
   ```text
   Host:  tun.zip. (apex / @)
   Type:  CAA
   Flags: 0
   Tag:   issue
   Value: letsencrypt.org; accounturi=<RWX_DEV_CERT_MANAGER_ACCOUNT_URI>; validationmethods=http-01
   TTL:   300
   ```

### Verify DNS & CAA Before Applying

```sh
dig +short A tun.zip
dig +short CAA tun.zip
```

Confirm `dig +short CAA tun.zip` returns all three lines:
- `0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/4035598822; validationmethods=dns-01"` (existing `share-edge`)
- `0 issuewild "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/4035598822; validationmethods=dns-01"` (existing `share-edge` — **untouched**)
- `0 issue "letsencrypt.org; accounturi=<RWX_DEV_CERT_MANAGER_ACCOUNT_URI>; validationmethods=http-01"` (new apex site)

---

## Step 3: Build & Push Image (or Use CI)

CI (`.github/workflows/site.yml`) builds and pushes multi-arch (`linux/amd64`, `linux/arm64`) images to `ghcr.io/basedatum/tunzip-site` on every push to `main` touching `site/**`, `deploy/site/**`, `install.sh`, or `install.ps1`.

To build locally from the repository root:

```sh
docker build -f deploy/site/Dockerfile -t ghcr.io/basedatum/tunzip-site:local .

# Optional local smoke test
docker run --rm -p 8080:8080 ghcr.io/basedatum/tunzip-site:local
curl -i http://127.0.0.1:8080/healthz
curl -i http://127.0.0.1:8080/install.sh
```

---

## Step 4: Deploy to `rwx-dev`

1. Preview rendered manifests:
   ```sh
   kubectl kustomize deploy/site/k8s/rwx-dev
   ```

2. Create the namespace and copy `ghcr-secret` (if the GHCR package is private; skip if public):
   ```sh
   kubectl apply -f deploy/site/k8s/rwx-dev/namespace.yaml
   kubectl -n theuth get secret ghcr-secret -o json \
     | jq 'del(.metadata.namespace,.metadata.resourceVersion,.metadata.uid,.metadata.creationTimestamp) | .metadata.namespace="tunzip-site"' \
     | kubectl apply -f -
   ```

3. Pin the image tag in `deploy/site/k8s/rwx-dev/kustomization.yaml` (e.g. `sha-<short>`) and apply:
   ```sh
   kubectl apply -k deploy/site/k8s/rwx-dev
   ```

4. Watch rollout and TLS certificate issuance:
   ```sh
   kubectl -n tunzip-site rollout status deploy/tunzip-site
   kubectl -n tunzip-site get certificate,order,challenge,ingress,pods
   ```

5. Smoke test live HTTPS endpoints:
   ```sh
   curl -fsSI https://tun.zip/
   curl -fsSI https://tun.zip/install.sh     # verify content-type: text/plain
   curl -fsSI https://tun.zip/llms.txt
   curl -fsSI https://tun.zip/terms
   curl -fsSI https://tun.zip/abuse
   curl -fsSI https://tun.zip/og.png
   ```

6. Confirm `share-edge` in `theuth-share` remains healthy and unaffected:
   ```sh
   kubectl -n theuth-share exec deploy/theuth-share-edge -- /theuth-share-edge admin status
   ```
