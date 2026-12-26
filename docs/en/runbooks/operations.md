---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
---

# Day-2 operations runbook

This runbook provides step-by-step diagnostic and recovery procedures for on-call operators managing `georoute` nodes. Each procedure states the check, the expected output, and the rollback action.

## Procedure 1 — Diagnose missing BGP country advertisements

1. Check timer or daemon status and recent logs for the country instance (`ru` example):

   ```bash
   systemctl status georoute@ru.timer georoute@ru.service
   journalctl -u georoute@ru.service --no-pager -n 50
   ```

   Expected result: the last cycle logged `frr.conf updated` or `frr.conf unchanged` with exit status `0`.

2. Confirm the marker block in `/etc/frr/frr.conf` is populated:

   ```bash
   sed -n '/BEGIN-RU-FEED-V4/,/END-RU-FEED-V4/p' /etc/frr/frr.conf | head -n 10
   ```

   Expected result: `network <cidr> route-map MARK-RU-EXIT` lines appear between the markers.

3. Check that `no bgp network import-check` is active and BGP holds the routes:

   ```bash
   sudo vtysh -c 'show running-config' | grep -E 'import-check|MARK-RU-EXIT' | head -n 10
   sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT' | head -n 20
   ```

   Expected result: prefixes appear in the local BGP RIB. If missing, enable `no bgp network import-check` under `router bgp <ASN>`.

4. Verify outbound neighbor policy advertisement:

   ```bash
   sudo vtysh -c 'show bgp ipv4 unicast neighbors 203.0.113.1 advertised-routes' | head -n 20
   ```

   Expected result: country prefixes are advertised. If empty, confirm the neighbor's outbound `route-map` permits `CL-RU-EXIT`.

## Procedure 2 — Diagnose traffic bypassing the local country uplink

1. Verify the destination IP belongs to the `nftables` interval set:

   ```bash
   sudo nft get element inet pbr ru_v4 '{ 198.51.100.10 }'
   ```

   Expected result: `nft` prints the matching interval without error.

2. Verify kernel policy routing resolves table `100` when `fwmark 0x201` is present:

   ```bash
   ip -4 route get 198.51.100.10 mark 0x201
   ```

   Expected result: output shows `table 100` and the local uplink gateway. If not, restore `ip -4 rule add fwmark 0x201 lookup 100 priority 100`.

3. Trace live packet hits with a temporary counter rule:

   ```bash
   sudo nft 'add rule inet pbr prerouting ip daddr 198.51.100.10 counter comment "georoute-trace"'
   sudo nft -a list chain inet pbr prerouting | grep georoute-trace
   ```

   Remove the trace rule by handle after inspection:

   ```bash
   sudo nft delete rule inet pbr prerouting handle <HANDLE>
   ```

## Procedure 3 — Force an immediate resynchronization

> **Warning:** `--force` triggers a live `frr-reload.py` (or full `vtysh -f` prefix batch in `incremental` mode) even when `frr.conf` is unchanged. Confirm `vtysh -C -f /etc/frr/frr.conf` passes before forcing a reload during an incident.

1. Run a dry-run check first to confirm upstream reachability and prefix counts:

   ```bash
   sudo georoute --country=RU --dry-run
   ```

2. Execute the forced apply:

   ```bash
   sudo georoute --country=RU --force
   ```

   Expected result: `nft sets updated` followed by `frr.conf updated`.

## Procedure 4 — Emergency drain of a country exit node

> **Warning:** Draining withdraws all country prefixes from BGP peers and flushes local `nftables` PBR sets. Remote nodes will shift traffic to alternate exits immediately upon BGP convergence.

1. Stop the timer and service so automatic refresh does not re-populate state:

   ```bash
   sudo systemctl disable --now georoute@ru.timer georoute@ru.service
   ```

2. Clear the marker bodies in `/etc/frr/frr.conf` (keeping the `! BEGIN-RU-FEED-*` and `! END-RU-FEED-*` comment lines intact) and reload FRR first so peers stop sending traffic before local PBR drops:

   ```bash
   sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
   ```

3. Flush the `nftables` sets:

   ```bash
   sudo nft flush set inet pbr ru_v4
   sudo nft flush set inet pbr ru_v6
   ```

4. Rollback (restore service): re-enable `georoute@ru.timer` and run `sudo georoute --country=RU --force`.

## Procedure 5 — Check an interrupted FRR and nftables update

1. Read the last cycle in `journalctl -u georoute@ru.service`. Check the mode before retrying. With `--nft=true`, enable `--reload=true` and select `--frr-reload-mode=reload` or `incremental`. GeoRoute rejects `--reload=false` or `--frr-reload-mode=none` unless you set `--nft=false`. These modes stage only `frr.conf` and require read access to running FRR. Neither live plane changes.

   A marker, snapshot, `vtysh -C` or `nft -c -f -` failure leaves `frr.conf` and both live planes unchanged. Check both marker pairs, router, VRF and address families. Verify that `frr.conf` is a regular file of at most 8 MiB. For an nftables error, check both sets in step 4. GeoRoute sends the exact checked batch to `nft -f -`.
2. If the log says `apply failed and rollback verified`, the file bytes, running networks and enabled sets match their individual snapshots. The cycle still failed. Correct the original error before retrying.
3. If the log says `rollback failed`, the process exits with code 1 and leaves `last-success` unchanged. Stop automatic retries and other writers sharing the file. The independent 10-second rollback budget includes the final checks under `.georoute-frr.lock`. A timeout leaves the state unconfirmed.

   GeoRoute restores and verifies both nftables sets before restoring running routes. If restoration or verification fails, it skips FRR reload and incremental commands. It also skips both if the restored PBR sets do not fully cover every prefix FRR would reannounce. The file may already contain the previous configuration while FRR still has a partial update. Do not reload FRR until you verify both sets.
4. Compare each view with the last known good state. Check IPv4 and IPv6 separately, including withdrawn prefixes. Check the country route-map in the correct VRF.

   ```bash
   sudo vtysh -C -f /etc/frr/frr.conf
   sudo vtysh -c 'show running-config'
   sudo nft -j list set inet pbr ru_v4
   sudo nft -j list set inet pbr ru_v6
   ```

5. If the views differ, restore the approved file and both PBR sets before reannouncing routes. Verify the expected address coverage and exact BGP prefixes with step 4. Resume scheduling only after the checks pass. Use procedure 3 for the next approved feed. `--force` does not recover a lost in-memory snapshot.
