---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
---

# Deploy GeoRoute on Kubernetes with Helm

Use a Deployment for periodic updates and HTTP probes. Use a CronJob for one run per schedule.
The chart renders prefix files, GoBGP feeds and IOS XE configurations. Only IOS XE supports remote apply.
For local FRR and nftables, follow the [node deployment guide](deployment.md).

## Verify the chart before installation

Download the archive `georoute-2.3.0.tgz`, checksum `georoute-2.3.0.tgz.sha256`
and bundle `georoute-2.3.0.tgz.sha256.sigstore.json` from GitHub Releases. Substitute your version.
Verify the keyless Cosign signature with GitHub Actions OIDC before checking the checksum.
Verify SLSA Build Provenance separately for the archive and the OCI manifest.
They have different digests. Stop if any check fails.

```bash
cosign verify-blob --bundle georoute-2.3.0.tgz.sha256.sigstore.json \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$' \
  georoute-2.3.0.tgz.sha256
sha256sum -c georoute-2.3.0.tgz.sha256
gh attestation verify georoute-2.3.0.tgz --repo ioplane/georoute
gh attestation verify oci://ghcr.io/ioplane/charts/georoute:2.3.0 --repo ioplane/georoute
cosign verify ghcr.io/ioplane/charts/georoute:2.3.0 \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$'
```

To install the verified archive, run `helm install georoute ./georoute-2.3.0.tgz`.
[Verify the GeoRoute image](releasing.md) separately before deployment.

## Install the OCI chart

The examples use release `2.3.0`. Choose a published version. The image tag defaults to the chart's `appVersion`.

```bash
helm install georoute oci://ghcr.io/ioplane/charts/georoute --version 2.3.0
kubectl rollout status deployment/georoute
kubectl logs deployment/georoute
```

The default Deployment writes the UZ prefix list to stdout every 12 hours.
Set `georoute.country` to a two-letter country code and `georoute.refreshInterval` to a positive duration.
Set `georoute.readyMaxAge` (default `24h`) longer than `georoute.refreshInterval`.
The Deployment passes this limit to `/ready` through `GEOROUTE_READY_MAX_AGE`.
Allow enough time for the next refresh to finish before the last successful update expires.
The Deployment uses one replica and the `Recreate` strategy to avoid concurrent writers during upgrades.

## Schedule a CronJob

Create the claim in the release namespace. Save these [values](../../deploy/helm/georoute/values.yaml) in `values.yaml`.
Use a separate release name and a dedicated claim for each writer.

```yaml
mode: cronjob
cronjob:
  schedule: "15 */6 * * *"
existingClaim: georoute-state
georoute:
  country: UZ
  target: file
  targetMode: render
  targetOutput: /var/lib/georoute/prefixes.txt
```

```bash
helm install feeds oci://ghcr.io/ioplane/charts/georoute --version 2.3.0 -f values.yaml
kubectl get cronjob georoute-feeds
```

`concurrencyPolicy: Forbid` prevents overlapping runs of the same CronJob.
`backoffLimit: 0` and `restartPolicy: Never` disable retries after a failure.
Check the router state before repeating a failed IOS XE apply.
The CronJob omits the refresh interval, readiness age limit, HTTP listener, probes and Service.
Without `existingClaim`, the Pod loses files on deletion.

## Configure targets and secrets

The ConfigMap maps non-secret values to [CLI environment variables](configuration.md).
Use `georoute.targetMode: render` for `file` and `gobgp-feed`.
For GoBGP, put a nonempty list of protected CIDRs in `protected.txt` at the root of the claim.
Use one canonical CIDR per line. Replace the example community and next hop before use.

```yaml
existingClaim: georoute-state
georoute:
  target: gobgp-feed
  targetOutput: /var/lib/georoute/feed.json
  gobgpCommunity: "64496:201"
  gobgpLocalPref: 200
  gobgpNextHop: 192.0.2.1
  manifestSecret: georoute-signing
```

For signing, create the Secret in the same namespace. Set its `GEOROUTE_MANIFEST_KEY_HEX` key to
64 hexadecimal characters. GeoRoute writes `feed.manifest` beside the feed. Omit `manifestSecret`
to disable signing. Keep secret values out of Helm values and command arguments.
Restart the Deployment after rotating the Secret.

For `iosxe`, review the rendered candidate first. To apply it, set `georoute.targetMode: apply`,
`georoute.iosxeSSHHost`, `georoute.iosxeSSHUser` and `existingClaim`. Supply regular files
`id_ed25519` and `known_hosts` at the claim root. Verify the SSH host key independently.
The private key must remain readable by UID 65532 with mode `0600` after the volume mounts.
GeoRoute rejects symlinks and broader permissions.

## Pod security and monitoring

- The Pod runs as UID/GID 65532 with `fsGroup: 65532` and `RuntimeDefault` seccomp.
  The container drops all capabilities, disables privilege escalation and uses a read-only root filesystem.
  The Pod mounts writable volumes at `/var/lib/georoute` and `/tmp` and disables service account token mounting.
- Default limits are `500m` CPU and `256Mi` memory. The termination grace period is 600 seconds.
- The Deployment probes `/live` and `/ready` on `service.port` (9090 by default).
  Readiness requires a successful, recent cycle. The default Service uses ClusterIP.
- To scrape `/metrics`, install the ServiceMonitor CRD, keep `service.enabled: true` and set
  `serviceMonitor.enabled: true`. Configure Prometheus to select the ServiceMonitor.
- Set `networkPolicy.enabled: true` on clusters that enforce NetworkPolicy.
  The policy allows outbound DNS (UDP/TCP 53) and HTTPS (TCP 443) to any destination.
  For IOS XE apply, add a rule for SSH to the router in `networkPolicy.extraEgress`.
  Ingress allows only the Deployment HTTP port. The CronJob has no ingress rule.
- `podDisruptionBudget.enabled: true` sets `minAvailable: 1` for the Deployment.
  With one replica, this can block voluntary eviction during a node drain.
