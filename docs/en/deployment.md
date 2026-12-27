---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Deployment guide

This guide walks an operator through installing `georoute` on a Linux exit node from scratch, configuring `nftables` policy routing and FRR BGP markers, and choosing between systemd timer and daemon operation.

## Prerequisites

- Linux kernel 5.10 or newer with `nftables` enabled.
- FRRouting (`frr`) 10.1 or newer with integrated `/etc/frr/frr.conf`, `bgpd`, and `frr-reload.py`.
- Established BGP sessions to peer nodes or route reflectors.

## Step 1 — Install `georoute`

Install from the release `.deb` or `.rpm` package on [GitHub Releases](https://github.com/ioplane/georoute/releases/latest), or install from a release archive:

```bash
curl -fsSLO https://github.com/ioplane/georoute/releases/latest/download/georoute_2.1.0_linux_amd64.tar.gz
curl -fsSLO https://github.com/ioplane/georoute/releases/latest/download/SHA256SUMS
grep georoute_2.1.0_linux_amd64.tar.gz SHA256SUMS | sha256sum -c -
tar -xzf georoute_2.1.0_linux_amd64.tar.gz
sudo install -m 0755 georoute /usr/local/bin/georoute
```

## Step 2 — Load the `nftables` policy-routing scaffold

Install [../../deploy/nftables/pbr.nft](../../deploy/nftables/pbr.nft) once. The script flushes only the `prerouting` and `output` chains on reload while preserving dynamically populated `<cc>_v4` and `<cc>_v6` interval sets.

```bash
sudo install -d -m 0755 /etc/nft.d
sudo install -m 0644 deploy/nftables/pbr.nft /etc/nft.d/pbr.nft
sudo nft -f /etc/nft.d/pbr.nft
sudo nft list table inet pbr
```

## Step 3 — Configure kernel `ip rule` and routing table `100`

Point `fwmark 0x201` traffic at routing table `100`, where the default route exits via the local country uplink (replace RFC 5737 / RFC 3849 example addresses with your local gateway):

```bash
sudo ip -4 rule add fwmark 0x201 lookup 100 priority 100
sudo ip -6 rule add fwmark 0x201 lookup 100 priority 100
sudo ip -4 route add default via 192.0.2.1 dev eth0 table 100
sudo ip -6 route add default via 2001:db8::1 dev eth0 table 100
```

## Step 4 — Prepare FRR markers and `no bgp network import-check`

Merge [../../deploy/examples/frr-snippet.conf](../../deploy/examples/frr-snippet.conf) into `/etc/frr/frr.conf`:

1. Enable `no bgp network import-check` under `router bgp <ASN>` so FRR originates country prefixes without matching Zebra static routes.
2. Place two-space-indented `! BEGIN-RU-FEED-V4` / `! END-RU-FEED-V4` and `! BEGIN-RU-FEED-V6` / `! END-RU-FEED-V6` markers inside their respective `address-family` blocks.
3. Permit `CL-RU-EXIT` (`64512:201`) on outbound peer route-maps (RFC 8212).

Validate and reload FRR:

```bash
sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
```

## Step 5 — Verify with `--dry-run` and run the initial sync

```bash
sudo georoute --country=RU --dry-run
sudo georoute --country=RU
```

Confirm populated sets and BGP advertisements:

```bash
sudo nft list set inet pbr ru_v4 | head -n 20
sudo vtysh -c 'show bgp ipv4 unicast summary'
```

## Step 6 — Enable systemd oneshot timer or long-lived daemon

### File ownership and download staging

Give the `frr` group read access to `/etc/frr/frr.conf` and write and search access to `/etc/frr`.
The unit keeps `SupplementaryGroups=frr frrvty` for FRR files and sockets.
Group membership alone cannot transfer ownership to `frr:frr`.
The unit includes `CAP_CHOWN` in both `CapabilityBoundingSet` and `AmbientCapabilities`.
`georoute` sets permissions on its own temporary file before changing ownership, so it needs no `CAP_FOWNER`.
If `chown` fails, `georoute` removes the temporary file and leaves `frr.conf` unchanged.
See [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html).

Keep `--sources-cache-dir` under `/var/lib/georoute`, the writable `StateDirectory`.
Use a real directory that only the service can modify.
`PrivateTmp=true` isolates `/tmp` and `/var/tmp` and systemd cleans them when the service stops.
See [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).
For each file download, `georoute` creates a `.staging-*` directory (`0700`) inside the cache.
After validation, it publishes the SHA-256 content file (`.blob`) and then atomically replaces the request reference (`.ref`).
Both files use mode `0600`. The reference timestamp sets the refresh interval.
GeoRoute ignores legacy cache names, including `asns.csv` and `table.jsonl` in `--bgptools-cache-dir`.
A new credential fingerprint selects a separate `.ref`. Filenames contain no credentials.
After an upgrade or credential rotation, populate the cache before using `--dry-run`.
Monitor disk usage. Older content files remain available to concurrent readers.
Stop all instances before removing unreferenced files.
It removes temporary files on failure or after reading an uncached download.
`--dry-run` creates neither directory and rejects file downloads without a fresh cache entry.

### Option A: Oneshot timer (`georoute@<cc>.timer`, recommended default)

```bash
sudo install -d -m 0750 /etc/georoute
sudo install -m 0640 deploy/systemd/georoute.env.example /etc/georoute/ru.env
sudo install -m 0644 deploy/systemd/georoute@.service /etc/systemd/system/georoute@.service
sudo install -m 0644 deploy/systemd/georoute@.timer /etc/systemd/system/georoute@.timer
sudo systemctl daemon-reload
sudo systemctl enable --now georoute@ru.timer
```

To add a second country (`UZ`) on the same node, create `/etc/georoute/uz.env` with `GEOROUTE_COUNTRY=UZ`, add `uz_v4`/`uz_v6` sets and `UZ-FEED` markers, and run `sudo systemctl enable --now georoute@uz.timer`.

Leave `--http-addr` unset for the oneshot timer. The process exits after each run without waiting for a signal.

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

3. Use a systemd drop-in (`sudo systemctl edit georoute@ru.service`) to switch to `Type=simple`:

   ```ini
   [Service]
   Type=simple
   Restart=on-failure
   RestartSec=5s
   TimeoutStopSec=15s
   ```

4. Start the daemon and check readiness:

   ```bash
   sudo systemctl enable --now georoute@ru.service
   curl -fsS http://127.0.0.1:9090/ready
   ```

   If the daemon exits with code `1` after an HTTP error, check the listen address and port.
   If `/ready` returns `503`, check the age of `last-success` and write access to its directory.
