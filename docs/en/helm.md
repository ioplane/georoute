---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "howto"
template: "templates/howto.md"
---

# Deploy GeoRoute on Kubernetes with Helm

This guide is for Kubernetes operators who run GeoRoute in a cluster. It shows how to verify, install and configure the Helm chart. At the end, a hardened Pod renders prefix feeds on a schedule or applies them to a remote IOS XE router.

The chart renders prefix files, GoBGP feeds and IOS XE configurations. Only IOS XE supports remote apply. For local FRR and `nftables`, follow the [node deployment guide](deployment.md).

## Prerequisites

- `helm` with OCI registry support and `kubectl` with access to the target namespace.
- `cosign`, `sha256sum` and the GitHub CLI (`gh`) for verification.
- HTTPS access from the cluster to the prefix source and to `ghcr.io`.
- A PersistentVolumeClaim for each writer that must keep its files.

## Choose a workload mode

Use a Deployment for periodic updates and HTTP probes. Use a CronJob for one run per schedule.

```mermaid
flowchart TD
    Source{"Which chart source?"}
    Source -->|"Release archive"| Archive["Verify the Cosign bundle, checksum and provenance"]
    Source -->|"OCI registry"| OCI["Verify the provenance and Cosign signature of the manifest"]
    Archive --> Valid{"Do all checks pass?"}
    OCI --> Valid
    Valid -->|"No"| Stop["Stop. Do not install"]
    Valid -->|"Yes"| Mode{"Value of mode?"}
    Mode -->|"deployment"| Deploy["One replica, Recreate strategy, internal refresh interval"]
    Mode -->|"cronjob"| Cron["One Pod per schedule, concurrencyPolicy Forbid"]
    Deploy --> Probes["HTTP probes, metrics and Service"]
    Cron --> NoRetry["backoffLimit 0 and restartPolicy Never: no retry after a failure"]
```

| Property | Deployment | CronJob |
|---|---|---|
| Schedule | `georoute.refreshInterval` | `cronjob.schedule` |
| HTTP listener, probes and Service | Yes | No |
| Concurrent runs | One replica with `Recreate` | `concurrencyPolicy: Forbid` |
| After a failed cycle | The next refresh runs | No retry before the next schedule |

## Verify the chart before installation

The diagram shows how one verified commit produces the release files, the chart, the provenance and the signatures.

![Release supply chain of georoute from the merge request to the signed artifacts](../assets/release-supply-chain.svg)

1. Download three files from GitHub Releases. Substitute your version:

   - the archive `georoute-2.3.0.tgz`
   - the checksum `georoute-2.3.0.tgz.sha256`
   - the bundle `georoute-2.3.0.tgz.sha256.sigstore.json`

2. Verify the keyless Cosign signature with GitHub Actions OIDC before you check the checksum.
3. Verify the SLSA Build Provenance separately for the archive and the OCI manifest. They have different digests.

Stop if any check fails:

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

Expected result: each command exits with code `0`. The checksum command prints this line:

```text
georoute-2.3.0.tgz: OK
```

[Verify the GeoRoute image](releasing.md) separately before deployment.

## Install the chart

The examples use release `2.3.0`. Choose a published version. The image tag defaults to the chart's `appVersion`.

Install the verified archive:

```bash
helm install georoute ./georoute-2.3.0.tgz
```

Or install the chart from the OCI registry:

```bash
helm install georoute oci://ghcr.io/ioplane/charts/georoute --version 2.3.0
kubectl rollout status deployment/georoute
kubectl logs deployment/georoute
```

Expected result: the rollout completes after the first successful cycle. The log output contains the UZ prefix list.

The default Deployment writes the UZ prefix list to stdout every 12 hours. Set these values for your installation:

- Set `georoute.country` to a two-letter country code.
- Set `georoute.refreshInterval` to a positive duration.
- Set `georoute.readyMaxAge` (default `24h`) longer than `georoute.refreshInterval`. The Deployment passes this limit to `/ready` through `GEOROUTE_READY_MAX_AGE`.
- Allow enough time for the next refresh to finish before the last successful update expires.

The Deployment uses one replica and the `Recreate` strategy to avoid concurrent writers during upgrades.

## Schedule a CronJob

1. Create the claim in the release namespace. Use a separate release name and a dedicated claim for each writer.
2. Save these values in `values.yaml`. The chart documents all [default values](../../deploy/helm/georoute/values.yaml).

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

3. Install the chart:

   ```bash
   helm install feeds oci://ghcr.io/ioplane/charts/georoute --version 2.3.0 -f values.yaml
   kubectl get cronjob georoute-feeds
   ```

   Expected result: the CronJob `georoute-feeds` has the schedule `15 */6 * * *`.

The CronJob has these properties:

- `concurrencyPolicy: Forbid` prevents overlapping runs of the same CronJob.
- `backoffLimit: 0` and `restartPolicy: Never` disable retries after a failure. Check the router state before you repeat a failed IOS XE apply.
- The CronJob omits the refresh interval, readiness age limit, HTTP listener, probes and Service.
- Without `existingClaim`, the Pod loses its files on deletion.

## Configure targets and secrets

The ConfigMap maps non-secret values to [CLI environment variables](configuration.md). Use `georoute.targetMode: render` for `file` and `gobgp-feed`.

### GoBGP feed and signature

1. Put a nonempty list of protected CIDRs in `protected.txt` at the root of the claim. Use one canonical CIDR per line.
2. Set the target values. Replace the example community and next hop before use:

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

3. For signing, create the Secret in the same namespace. Set its `GEOROUTE_MANIFEST_KEY_HEX` key to 64 hexadecimal characters.
4. Restart the Deployment after you rotate the Secret.

GeoRoute writes `feed.manifest` beside the feed. Omit `manifestSecret` to disable signing. Keep secret values out of Helm values and command arguments.

### IOS XE apply

> **Warning:** Apply mode changes the running configuration of the router. Review the rendered candidate first.

1. Set `georoute.targetMode: apply`, `georoute.iosxeSSHHost`, `georoute.iosxeSSHUser` and `existingClaim` for the `iosxe` target.
2. Supply regular files `id_ed25519` and `known_hosts` at the claim root.
3. Verify the SSH host key independently.
4. Check that the private key remains readable by UID 65532 with mode `0600` after the volume mounts.

GeoRoute rejects symlinks and broader permissions.

## Pod security and monitoring

The chart sets this security context for the Pod and the container (`65532:65532`):

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  fsGroup: 65532
  fsGroupChangePolicy: OnRootMismatch
  seccompProfile:
    type: RuntimeDefault
containers:
  - name: georoute
    securityContext:
      readOnlyRootFilesystem: true
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
```

- The Pod runs as UID/GID 65532 with `fsGroup: 65532` and `RuntimeDefault` seccomp.
- The container drops all capabilities, disables privilege escalation and uses a read-only root filesystem.
- The Pod mounts writable volumes at `/var/lib/georoute` and `/tmp`. It disables service account token mounting.
- Default limits are `500m` CPU and `256Mi` memory. The termination grace period is 600 seconds.
- The Deployment probes `/live` and `/ready` on `service.port` (9090 by default). Readiness requires a successful, recent cycle. The default Service uses ClusterIP.
- To scrape `/metrics`, install the ServiceMonitor CRD, keep `service.enabled: true` and set `serviceMonitor.enabled: true`. Configure Prometheus to select the ServiceMonitor.
- `podDisruptionBudget.enabled: true` sets `minAvailable: 1` for the Deployment. With one replica, this can block voluntary eviction during a node drain.

Set `networkPolicy.enabled: true` on clusters that enforce NetworkPolicy:

- The policy allows outbound DNS (UDP/TCP 53) and HTTPS (TCP 443) to any destination.
- For IOS XE apply, add a rule for SSH to the router in `networkPolicy.extraEgress`.
- Ingress allows only the Deployment HTTP port. The CronJob has no ingress rule.

## Verification

Check the security context and the image of the running Deployment:

```bash
kubectl get deployment georoute -o jsonpath='{.spec.template.spec.securityContext.runAsUser} {.spec.template.spec.containers[0].image}{"\n"}'
```

Expected output for the default values:

```text
65532 ghcr.io/ioplane/georoute:2.3.0
```

For a failed probe or cycle, see the [observability reference](observability.md).

## Rollback and cleanup

1. Find the previous revision:

   ```bash
   helm history georoute
   ```

2. Return to that revision:

   ```bash
   helm rollback georoute <REVISION>
   ```

3. To remove the release, uninstall it:

   ```bash
   helm uninstall georoute
   ```

Expected result: Helm removes the chart resources. An external claim from `existingClaim` stays in place. Rollback does not restore a router configuration that an IOS XE apply changed.
