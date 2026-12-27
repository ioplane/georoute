---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "howto"
template: "templates/howto.md"
---

# Deployment guide

This guide is for network operators who install `georoute` on a Linux exit node. It shows how to configure the node from a verified release to a scheduled sync. At the end, the node advertises country prefixes and routes matching traffic through the local uplink.

For Kubernetes, use the [Helm guide](helm.md).

## Prerequisites

- Linux kernel 5.10 or newer with `nftables` enabled.
- FRRouting (`frr`) 10.1 or newer with integrated `/etc/frr/frr.conf`, `bgpd`, and `frr-reload.py`.
- Established BGP sessions to peer nodes or route reflectors.
- Permission to run `sudo` on the node.
- `cosign` and the GitHub CLI (`gh`) on the host that verifies the release.
- A checkout of the release tag for the `deploy/` files, or the packaged copies from step 1.

## Procedure overview

```mermaid
flowchart TD
    Verify["Verify the signature, checksum and provenance"] --> Valid{"Do all checks pass?"}
    Valid -->|"No"| Stop["Stop. Do not install"]
    Valid -->|"Yes"| Install["Install the binary or package"]
    Install --> Nft["Load the nftables scaffold"]
    Nft --> Rule["Configure ip rule and table 100"]
    Rule --> Frr["Prepare the FRR markers"]
    Frr --> Dry{"Does the dry run pass?"}
    Dry -->|"No"| Fix["Correct the logged error"]
    Fix --> Dry
    Dry -->|"Yes"| Sync["Run the initial sync"]
    Sync --> Mode{"Which operating mode?"}
    Mode -->|"Scheduled runs"| Timer["Enable the systemd timer"]
    Mode -->|"HTTP probes and metrics"| Daemon["Run the long-lived daemon"]
```

## Step 1 — Install `georoute`

Download packages and archives from [GitHub Releases](https://github.com/ioplane/georoute/releases/latest). The examples use release `v2.3.0`.

| System | Download | Install command (as root) |
|---|---|---|
| Debian, Ubuntu | `.deb` | `apt install ./<PACKAGE>.deb` |
| RHEL, Fedora | `.rpm` | `dnf install ./<PACKAGE>.rpm` |
| Alpine Linux | `.apk` | `apk add --allow-untrusted ./<PACKAGE>.apk` |
| Arch Linux | `.pkg.tar.zst` | `pacman -U ./<PACKAGE>.pkg.tar.zst` |
| FreeBSD | `.pkg` | `pkg add georoute_2.3.0_freebsd_amd64.pkg` |
| Any Linux | `.tar.gz` | See the archive steps below |

`--allow-untrusted` disables the signature check of `apk`. Use it only after the checks below pass. The `nftables` and systemd steps apply only to Linux. For FreeBSD, follow the [release guide](releasing.md).

### Verify and install the archive

1. Download the archive, the checksum list and its signature bundle:

   ```bash
   curl -fsSLO https://github.com/ioplane/georoute/releases/download/v2.3.0/georoute_2.3.0_linux_amd64.tar.gz
   curl -fsSLO https://github.com/ioplane/georoute/releases/download/v2.3.0/SHA256SUMS
   curl -fsSLO https://github.com/ioplane/georoute/releases/download/v2.3.0/SHA256SUMS.sigstore.json
   ```

2. Verify the keyless Cosign signature of the checksum list:

   ```bash
   cosign verify-blob --bundle SHA256SUMS.sigstore.json \
     --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
     --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$' \
     SHA256SUMS
   ```

   Expected result: exit code `0`. If any check fails, stop the installation.

3. Verify the archive checksum:

   ```bash
   grep georoute_2.3.0_linux_amd64.tar.gz SHA256SUMS | sha256sum -c -
   ```

   Expected result: exit code `0` and an `OK` line for the archive:

   ```text
   georoute_2.3.0_linux_amd64.tar.gz: OK
   ```

4. Verify the SLSA Build Provenance attestation:

   ```bash
   gh attestation verify georoute_2.3.0_linux_amd64.tar.gz --repo ioplane/georoute
   ```

   Expected result: exit code `0`.

5. Install the binary:

   ```bash
   tar -xzf georoute_2.3.0_linux_amd64.tar.gz
   sudo install -m 0755 georoute /usr/local/bin/georoute
   ```

6. Check the installed version:

   ```bash
   georoute --version
   ```

   Expected output:

   ```text
   2.3.0
   ```

### Verify and install a package

Run steps 1 to 4 with the package file name instead of the archive name. Find the exact name in `SHA256SUMS`:

```bash
grep -E '\.(deb|rpm|apk|pkg\.tar\.zst|pkg)$' SHA256SUMS
```

Then run the install command from the table. Linux packages install these files:

| File | Path |
|---|---|
| Binary | `/usr/local/bin/georoute` |
| systemd units | `/usr/lib/systemd/system/georoute@.service`, `/usr/lib/systemd/system/georoute@.timer` |
| Settings example | `/etc/georoute/georoute.env.example` |
| `nftables` scaffold | `/etc/nft.d/pbr.nft.example` |
| FRR snippet | `/usr/share/doc/georoute/frr-snippet.conf` |

If you use a package, take the source files from these paths instead of `deploy/` in the next steps. Do not copy the systemd units in step 6.

## Step 2 — Load the `nftables` policy-routing scaffold

Install [pbr.nft](../../deploy/nftables/pbr.nft) once. On reload, the script flushes only the `prerouting` and `output` chains. It preserves the `<cc>_v4` and `<cc>_v6` interval sets that `georoute` populates.

```bash
sudo install -d -m 0755 /etc/nft.d
sudo install -m 0644 deploy/nftables/pbr.nft /etc/nft.d/pbr.nft
sudo nft -f /etc/nft.d/pbr.nft
sudo nft list table inet pbr
```

Expected result: the table contains the sets `ru_v4` and `ru_v6` and the chains `prerouting` and `output`.

## Step 3 — Configure kernel `ip rule` and routing table `100`

Send `fwmark 0x201` traffic to routing table `100`. Its default route uses the local country uplink. Replace the RFC 5737 and RFC 3849 example addresses with your local gateway:

```bash
sudo ip -4 rule add fwmark 0x201 lookup 100 priority 100
sudo ip -6 rule add fwmark 0x201 lookup 100 priority 100
sudo ip -4 route add default via 192.0.2.1 dev eth0 table 100
sudo ip -6 route add default via 2001:db8::1 dev eth0 table 100
```

These commands do not survive a reboot. Add the same rules and routes to the network configuration of the node.

Check the rule and the route:

```bash
ip -4 rule show priority 100
ip -4 route show table 100
```

Expected result: the rule contains `fwmark 0x201 lookup 100`. The table contains the default route through your gateway.

## Step 4 — Prepare FRR markers and `no bgp network import-check`

Merge [frr-snippet.conf](../../deploy/examples/frr-snippet.conf) into `/etc/frr/frr.conf`:

1. Enable `no bgp network import-check` under `router bgp <ASN>`. FRR then originates country prefixes without matching Zebra static routes.
2. Place the `! BEGIN-RU-FEED-V4` / `! END-RU-FEED-V4` markers in the IPv4 `address-family` block. Indent them with two spaces.
3. Place the `! BEGIN-RU-FEED-V6` / `! END-RU-FEED-V6` markers in the IPv6 `address-family` block with the same indent.
4. Permit `CL-RU-EXIT` (`64496:201`) on outbound peer route-maps (RFC 8212).
5. Test the configuration:

   ```bash
   sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
   ```

   Expected result: exit code `0`. The output lists the lines that a reload would change.

6. Reload FRR:

   ```bash
   sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
   ```

## Step 5 — Verify with `--dry-run` and run the initial sync

1. Check the source and the prefix cover without a write:

   ```bash
   sudo georoute --country=RU --dry-run
   ```

   Expected result: exit code `0` and a `dry-run summary` record with the prefix counts.

> **Warning:** The next command changes packet forwarding and BGP advertisements. Continue only if the dry run passed.

2. Run the initial sync:

   ```bash
   sudo georoute --country=RU
   ```

   Expected result: exit code `0`. The log contains `nft sets updated`, then `frr.conf updated`.

## Step 6 — Enable systemd oneshot timer or long-lived daemon

### File ownership and download staging

Set access to the FRR files:

- Give the `frr` group read access to `/etc/frr/frr.conf` and write and search access to `/etc/frr`.
- The unit keeps `SupplementaryGroups=frr frrvty` for FRR files and sockets.
- Group membership alone cannot transfer ownership to `frr:frr`. The unit therefore includes `CAP_CHOWN` in both `CapabilityBoundingSet` and `AmbientCapabilities`.
- `georoute` sets permissions on its own temporary file before it changes the owner, so it needs no `CAP_FOWNER`.
- If `chown` fails, `georoute` removes the temporary file and leaves `frr.conf` unchanged. See [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html).

Prepare the source cache:

- Keep `--sources-cache-dir` under `/var/lib/georoute`, the writable `StateDirectory`. Use a real directory that only the service can modify.
- `PrivateTmp=true` isolates `/tmp` and `/var/tmp`. systemd cleans them when the service stops. See [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).
- For each file download, `georoute` creates a `.staging-*` directory (`0700`) inside the cache.
- After validation, it publishes the SHA-256 content file (`.blob`). Then it atomically replaces the request reference (`.ref`).
- Both files use mode `0600`. The reference timestamp sets the refresh interval.
- `georoute` removes temporary files on failure or after it reads an uncached download.

Maintain the cache:

- `georoute` ignores legacy cache names, including `asns.csv` and `table.jsonl` in `--bgptools-cache-dir`.
- A new credential fingerprint selects a separate `.ref`. Filenames contain no credentials.
- After an upgrade or credential rotation, populate the cache before you use `--dry-run`.
- `--dry-run` creates neither directory and rejects file downloads without a fresh cache entry.
- Monitor disk usage. Older content files remain available to concurrent readers. Stop all instances before you remove unreferenced files.

### Install the settings and the units

Complete these steps before Option A or Option B.

1. Install the settings. Skip the second command if `/etc/georoute/ru.env` exists, because it replaces the file:

   ```bash
   sudo install -d -m 0750 /etc/georoute
   sudo install -m 0640 deploy/systemd/georoute.env.example /etc/georoute/ru.env
   ```

2. Install the units. Skip this step if a Linux package installed them:

   ```bash
   sudo install -m 0644 deploy/systemd/georoute@.service /etc/systemd/system/georoute@.service
   sudo install -m 0644 deploy/systemd/georoute@.timer /etc/systemd/system/georoute@.timer
   sudo systemctl daemon-reload
   ```

3. Check that systemd finds both units:

   ```bash
   systemctl cat georoute@ru.service georoute@ru.timer
   ```

   Expected result: exit code `0` and the content of both units.

4. Select one operating mode: Option A for scheduled runs or Option B for the daemon.

### Option A: Oneshot timer (`georoute@<cc>.timer`, recommended default)

1. Enable the timer:

   ```bash
   sudo systemctl enable --now georoute@ru.timer
   ```

2. Check the timer:

   ```bash
   systemctl is-active georoute@ru.timer
   ```

   Expected output:

   ```text
   active
   ```

The timer starts a run 5 minutes after boot and then every 12 hours, with a random delay of up to 30 minutes. Leave `--http-addr` unset for the oneshot timer. The process exits after each run without waiting for a signal.

To add a second country (`UZ`) on the same node:

1. Create `/etc/georoute/uz.env` with `GEOROUTE_COUNTRY=UZ`.
2. Add the `uz_v4`/`uz_v6` sets with their mark rules, and the `UZ-FEED` markers.
3. Enable the second timer:

   ```bash
   sudo systemctl enable --now georoute@uz.timer
   ```

### Option B: Long-lived daemon with Prometheus `/metrics`

1. Disable the timer for that country instance:

   ```bash
   sudo systemctl disable --now georoute@ru.timer
   ```

2. Add loopback observability and ticker settings to `/etc/georoute/ru.env`:

   ```ini
   GEOROUTE_COUNTRY=RU
   GEOROUTE_HTTP_ADDR=127.0.0.1:9090
   GEOROUTE_REFRESH_INTERVAL=12h
   GEOROUTE_LOG_FORMAT=json
   ```

   Use a different port for each instance. HTTP requires a positive `--refresh-interval`.
   For local profiling, set `GEOROUTE_ENABLE_PPROF=true` (`--enable-pprof`) only with a loopback `--http-addr`.
   The IPv6 equivalent is `[::1]:9090`. Invalid combinations exit with code `2`.

3. Open a systemd drop-in with `sudo systemctl edit georoute@ru.service` and switch to `Type=simple`:

   ```ini
   [Service]
   Type=simple
   Restart=on-failure
   RestartSec=5s
   ```

4. Start the daemon:

   ```bash
   sudo systemctl enable --now georoute@ru.service
   ```

5. After the first successful cycle, check readiness:

   ```bash
   curl -fsS http://127.0.0.1:9090/ready
   ```

   Expected result: exit code `0`.

   If the daemon exits with code `1` after an HTTP error, check the listen address and port.
   If `/ready` returns `503`, check the age of `last-success` and write access to its directory.

## Verification

1. Confirm that the set contains prefixes:

   ```bash
   sudo nft list set inet pbr ru_v4 | head -n 20
   ```

   Expected result: the `elements` list contains country prefixes.

2. Confirm that the BGP sessions are established:

   ```bash
   sudo vtysh -c 'show bgp ipv4 unicast summary'
   ```

   Expected result: each neighbor has a prefix count instead of a session state.

3. Confirm that the kernel selects table `100` for a marked packet:

   ```bash
   ip -4 route get 198.51.100.10 mark 0x201
   ```

   Expected result: the output shows `table 100` and the local uplink gateway.

If a check fails, follow the [operations runbook](runbooks/operations.md).

## Rollback and cleanup

> **Warning:** A rollback withdraws country prefixes from BGP peers. Peers process the withdrawal immediately, and you cannot recall it.

1. Drain the node with section 7.2 of the [operations runbook](runbooks/operations.md). It stops the units, withdraws the routes and flushes the sets in the safe order.
2. Remove the policy rules:

   ```bash
   sudo ip -4 rule del fwmark 0x201 lookup 100 priority 100
   sudo ip -6 rule del fwmark 0x201 lookup 100 priority 100
   ```

3. Remove the default routes from table `100`:

   ```bash
   sudo ip -4 route del default table 100
   sudo ip -6 route del default table 100
   ```

Expected result: the node uses only its main routing table. The settings and the cache stay in place.

## Related documents

- [Configuration reference](configuration.md): flags, variables, defaults and exit codes.
- [Observability reference](observability.md): probes, metrics and log fields.
- [Release guide](releasing.md): complete artifact verification and FreeBSD operation.
