---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "runbook"
template: "../templates/runbook.md"
---

# Runbook: diagnose and recover a `georoute` node (Linux exit node)

This runbook is for on-call operators of Linux exit nodes that run `georoute` with FRR and `nftables`. It diagnoses and recovers one country instance. At the end, the instance publishes a verified prefix cover, or the node is drained from BGP.

The examples use the instance `georoute@ru`. Nobody has recorded a complete execution of this runbook. Section 8 lists known failure patterns, not traps from an execution.

| Property | Value |
|---|---|
| Host | `<HOST>` |
| Instance | `georoute@ru` |
| Proven path | Not recorded |
| Duration | Not measured |
| Last execution | Not executed |

```mermaid
flowchart TD
    Start["Section 1: run pre-flight checks"] --> Symptom{"What is the symptom?"}
    Symptom -->|"Peers lack country prefixes"| BGP["Section 2: check BGP advertisements"]
    Symptom -->|"Traffic bypasses the local uplink"| PBR["Section 3: check packet marking and PBR"]
    Symptom -->|"A cycle failed"| Log{"What does the log report?"}
    Symptom -->|"IOS XE or signed feed error"| Remote["Section 5: check the remote target"]
    Log -->|"Rollback failed"| Hold["Section 4.3: stop writers and compare both planes"]
    Log -->|"Rollback verified"| Fix["Section 4.2: correct the original error"]
    Log -->|"Circuit breaker decision"| Trip["Section 4.5: check the trip reason"]
    BGP --> Post{"Section 6: do all checks pass?"}
    PBR --> Post
    Hold --> Post
    Fix --> Post
    Trip --> Post
    Remote --> Post
    Post -->|"Yes"| Done["Finish"]
    Post -->|"No"| Drain["Section 7: roll back or drain the node"]
```

## 0. Rules without exceptions

1. If the log contains `rollback failed`, stop automatic retries and all other writers of `/etc/frr/frr.conf`.
2. After a failed rollback, do not reload FRR until you verify both `nftables` sets.
3. During a drain, do not flush `ru_v4` or `ru_v6` while any peer in any VRF still receives a managed IPv4 or IPv6 prefix.
4. Run `vtysh -C -f /etc/frr/frr.conf` before you use `--force`.
5. Do not store `GEOROUTE_CIRCUIT_BREAKER_OVERRIDE` in an `EnvironmentFile`. The override is for one oneshot run.
6. Do not put tokens, private keys or manifest keys in a ticket or a log.
7. Do not run a manual cycle for this node without the settings from `/etc/georoute/ru.env`. A bare command uses the default RIPE source, the default target and no circuit breaker. The offline commands in sections 5.2 and 5.3 do not change the node and are exempt.

## 1. Pre-flight checks

1. Check FRR:

   ```sh
   systemctl is-active frr
   ```

   Expected output:

   ```text
   active
   ```

2. Check the current FRR configuration:

   ```sh
   sudo vtysh -C -f /etc/frr/frr.conf
   ```

   Expected result: exit code `0`.

3. Back up the FRR configuration. Replace `YYYY-MM-DD` with the current date:

   ```sh
   sudo cp -p /etc/frr/frr.conf /etc/frr/frr.conf.YYYY-MM-DD
   ```

4. Compare the backup with the source:

   ```sh
   sudo cmp /etc/frr/frr.conf /etc/frr/frr.conf.YYYY-MM-DD
   ```

   Expected result: no output and exit code `0`.

5. Check the source and the prefix counts with the instance settings. This command does not change the node:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false --dry-run
   ```

   Expected result: exit code `0` and a `dry-run summary` record with the prefix counts.

All manual runs in this runbook use this command form:

- `EnvironmentFile` loads the source, target, filters, paths and circuit breaker settings of the instance.
- The flags `--refresh-interval=0 --http-addr= --enable-pprof=false` force a single run without HTTP, even if the file configures daemon mode.
- The log goes to the terminal, not to the journal of `georoute@ru.service`.
- If a systemd drop-in sets more `GEOROUTE_*` variables, add each one with `--setenv=<NAME>=<VALUE>`.
- A running instance holds its lock. In daemon mode, stop `georoute@ru.service` before a manual run without `--dry-run`. Start it again after the run.

## 2. Procedure — Diagnose missing BGP country advertisements

### 2.1 Check the instance and its last cycle

1. Check the timer and the service:

   ```sh
   systemctl status georoute@ru.timer georoute@ru.service
   ```

2. Read the recent log records:

   ```sh
   journalctl -u georoute@ru.service --no-pager -n 50
   ```

   Expected result: the last cycle logged `frr.conf updated` or `frr.conf unchanged` with exit status `0`. If the cycle failed, go to section 4.

### 2.2 Check the marker block

Confirm that the marker block in `/etc/frr/frr.conf` contains prefixes:

```sh
sed -n '/BEGIN-RU-FEED-V4/,/END-RU-FEED-V4/p' /etc/frr/frr.conf | head -n 10
```

Expected result: `network <cidr> route-map MARK-RU-EXIT` lines appear between the markers.

### 2.3 Check the local BGP table

1. Check that `no bgp network import-check` is active:

   ```sh
   sudo vtysh -c 'show running-config' | grep -E 'import-check|MARK-RU-EXIT' | head -n 10
   ```

2. Check that BGP holds the routes:

   ```sh
   sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT' | head -n 20
   ```

   Expected result: prefixes appear in the local BGP routing information base (RIB). If they are missing, enable `no bgp network import-check` under `router bgp <ASN>`.

### 2.4 Check the outbound neighbor policy

Read the routes that FRR advertises to the neighbor:

```sh
sudo vtysh -c 'show bgp ipv4 unicast neighbors 203.0.113.1 advertised-routes' | head -n 20
```

Expected result: FRR advertises the country prefixes. If the list is empty, confirm that the outbound `route-map` of the neighbor permits `CL-RU-EXIT`.

## 3. Procedure — Diagnose nftables packet marking and PBR

Use this procedure when traffic bypasses the local country uplink. Policy-based routing (PBR) selects a routing table by packet mark.

### 3.1 Check the destination in the interval set

```sh
sudo nft get element inet pbr ru_v4 '{ 198.51.100.10 }'
```

Expected result: `nft` prints the matching interval without an error.

### 3.2 Check the kernel route lookup

```sh
ip -4 route get 198.51.100.10 mark 0x201
```

Expected result: the output shows `table 100` and the local uplink gateway. If not, restore the rule:

```sh
sudo ip -4 rule add fwmark 0x201 lookup 100 priority 100
```

Repeat the route lookup. Continue only when the output shows `table 100`.

### 3.3 Trace live packets

1. Add a temporary counter rule:

   ```sh
   sudo nft 'add rule inet pbr prerouting ip daddr 198.51.100.10 counter comment "georoute-trace"'
   ```

2. Read the counter and the rule handle:

   ```sh
   sudo nft -a list chain inet pbr prerouting | grep georoute-trace
   ```

   Expected result: one rule with a packet counter and a `handle` value. The counter increases while matching traffic arrives.

3. Remove the trace rule by its handle:

   ```sh
   sudo nft delete rule inet pbr prerouting handle <HANDLE>
   ```

4. Check that the rule and its handle are gone:

   ```sh
   sudo nft -a list chain inet pbr prerouting
   ```

   Expected result: exit code `0`. The output shows the chain without a `georoute-trace` rule. If the rule remains, repeat step 3 with its handle.

## 4. Procedure — Recover from circuit breaker trip or failed rollback

### 4.1 Read the last cycle and its mode

1. Read the last cycle:

   ```sh
   journalctl -u georoute@ru.service
   ```

2. Check the mode before you retry:

   - With `--nft=true`, enable `--reload=true` and select `--frr-reload-mode=reload` or `incremental`.
   - GeoRoute rejects `--reload=false` or `--frr-reload-mode=none` unless you set `--nft=false`.
   - These two modes stage only `frr.conf` and require read access to running FRR. Neither live plane changes.

3. Find the log text in this table:

| Log text or event | State of the node | Next section |
|---|---|---|
| Marker, snapshot, `vtysh -C` or `nft -c -f -` failure | `frr.conf` and both live planes are unchanged | 4.2 |
| `apply failed and rollback verified` | File, running networks and enabled sets match their snapshots | 4.2 |
| `rollback failed` | The state is unconfirmed | 4.3 |
| `circuit breaker decision` with `allowed=false` | GeoRoute did not start the target write | 4.5 |

### 4.2 Correct a failure with an unchanged or restored state

The cycle failed, but the previous state is active.

1. For a failure before the apply, check both marker pairs, the router, the VRF and the address families.
2. Verify that `frr.conf` is a regular file of at most 8 MiB.
3. For an `nftables` error, check both sets with the commands in section 4.4. GeoRoute sends the exact checked batch to `nft -f -`.
4. Correct the original error before you retry.
5. Publish the next approved feed through the unit. In daemon mode, use `restart` instead of `start`:

   ```sh
   sudo systemctl start georoute@ru.service
   ```

6. Read the result:

   ```sh
   systemctl show georoute@ru.service --property=Result
   ```

   Expected output:

   ```text
   Result=success
   ```

7. Use section 4.7 only if FRR must apply an unchanged `frr.conf` again.

### 4.3 Contain a failed rollback

The process exits with code `1` and leaves `last-success` unchanged. The independent 10-second rollback budget includes the final checks under `.georoute-frr.lock`. A timeout leaves the state unconfirmed.

1. Stop the timer and the service of the instance:

   ```sh
   sudo systemctl stop georoute@ru.timer georoute@ru.service
   ```

2. Check that both units are inactive:

   ```sh
   systemctl is-active georoute@ru.timer georoute@ru.service
   ```

   Expected result: no line shows `active` or `activating`.

3. Stop every other writer of the shared `/etc/frr/frr.conf`, including other country instances.
4. Do not reload FRR. Continue with section 4.4.

GeoRoute restores and verifies both `nftables` sets before it restores the running routes. It skips the FRR reload and the incremental commands in two cases:

- The restoration or verification of a set fails.
- The restored PBR sets do not fully cover every prefix that FRR would reannounce.

The file may already contain the previous configuration while FRR still has a partial update.

### 4.4 Compare and restore both planes

1. Compare each view with the last known good state. Check IPv4 and IPv6 separately, including withdrawn prefixes:

   ```sh
   sudo vtysh -C -f /etc/frr/frr.conf
   sudo vtysh -c 'show running-config'
   sudo nft -j list set inet pbr ru_v4
   sudo nft -j list set inet pbr ru_v6
   ```

2. Check the country route-map in the correct VRF.
3. If all views match the last known good state, go to step 14.
4. Select the approved FRR file. Use the backup from section 1 or another reviewed copy. Replace `<APPROVED_FRR_CONF>` with its path.
5. Build one `nftables` batch for both sets from the marker blocks of the approved file:

   ```sh
   sudo awk '
     BEGIN { print "flush set inet pbr ru_v4"; print "flush set inet pbr ru_v6" }
     /BEGIN-RU-FEED-V4/ { name = "ru_v4" }
     /BEGIN-RU-FEED-V6/ { name = "ru_v6" }
     /END-RU-FEED-V/ { name = "" }
     name != "" && $1 == "network" { print "add element inet pbr " name " { " $2 " }" }
   ' <APPROVED_FRR_CONF> | sudo tee /var/lib/georoute/ru-pbr.nft > /dev/null
   ```

6. Count the managed prefixes in the approved file:

   ```sh
   sudo grep -c '^ *network .* route-map MARK-RU-EXIT$' <APPROVED_FRR_CONF>
   ```

7. Count the prefixes in the batch:

   ```sh
   sudo grep -c '^add element inet pbr ' /var/lib/georoute/ru-pbr.nft
   ```

   Continue only if both counts are equal and greater than `0`. An incomplete batch removes valid prefixes from the sets.

8. Check the batch without a change:

   ```sh
   sudo nft -c -f /var/lib/georoute/ru-pbr.nft
   ```

   Expected result: exit code `0`.

9. Restore both sets in one transaction:

   ```sh
   sudo nft -f /var/lib/georoute/ru-pbr.nft
   ```

10. Read back both sets:

    ```sh
    sudo nft list set inet pbr ru_v4
    sudo nft list set inet pbr ru_v6
    ```

    Expected result: each set contains every prefix of its address family from the batch. If a prefix is missing, do not reload FRR.

11. If `/etc/frr/frr.conf` differs from the approved file, restore it. Then compare both files:

    ```sh
    sudo cp -p <APPROVED_FRR_CONF> /etc/frr/frr.conf
    sudo cmp <APPROVED_FRR_CONF> /etc/frr/frr.conf
    ```

    Expected result: no output from `cmp` and exit code `0`.

12. Test the file:

    ```sh
    sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
    ```

    Expected result: exit code `0`.

13. Reload FRR to reannounce the routes. Then repeat step 1:

    ```sh
    sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
    ```

    Expected result: the running networks match the file. Both sets cover all of them.

14. Resume the schedule only after the checks pass. In daemon mode, start `georoute@ru.service` instead:

    ```sh
    sudo systemctl start georoute@ru.timer
    ```

15. Check the unit of the selected operating mode. In timer mode, check the timer:

    ```sh
    systemctl is-active georoute@ru.timer
    ```

    In daemon mode, check the service. The timer stays [disabled in this mode](../deployment.md):

    ```sh
    systemctl is-active georoute@ru.service
    ```

    Expected output in either mode:

    ```text
    active
    ```

`--force` does not recover a lost in-memory snapshot.

### 4.5 Handle a circuit breaker trip

One blocked key blocks the whole target for the cycle. The previous target state stays active.

1. Find the decision records:

   ```sh
   sudo journalctl -u georoute@ru.service --no-pager | grep 'circuit breaker decision'
   ```

2. Read `reason`, `drop_ratio`, `churn_ratio` and `state_file` in the record with `allowed=false`.
3. Select the action:

   | Reason | Action |
   |---|---|
   | `drop_ratio_exceeded`, `churn_ratio_exceeded`, `stale_baseline` | Confirm the change with an independent source, then continue with step 4 |
   | `empty_next` | Check the source. An override cannot publish an empty target |
   | `cold_start` | [Create the first baselines](../circuit-breaker.md) |
   | `corrupt_baseline`, `family_mismatch` | Go to section 4.6. The override does not bypass these reasons |

4. Accept the verified change once with the settings of the instance:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false \
     --circuit-breaker --circuit-breaker-override
   ```

   Expected result: exit code `0`. The log contains `overridden=true` and the original reason.

### 4.6 Replace a damaged baseline

1. Move the file from the `state_file` field out of the state directory:

   ```sh
   sudo mv /var/lib/georoute/circuit-breaker/breaker-<HEX>.json <QUARANTINE_DIR>/breaker-<HEX>.json.corrupt
   ```

2. Check that the original path no longer exists and that the moved file exists:

   ```sh
   sudo test ! -e /var/lib/georoute/circuit-breaker/breaker-<HEX>.json
   sudo ls -l <QUARANTINE_DIR>/breaker-<HEX>.json.corrupt
   ```

   Expected result: exit code `0` for each command. `ls` shows the moved file. If a check fails, do not run a refresh cycle.

3. Find the cause of the damage.
4. Check the candidate without a write:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false \
     --circuit-breaker --circuit-breaker-cold-start=seed --dry-run
   ```

   Expected result: exit code `0` and the expected prefix counts.

5. Create the new baseline:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false \
     --circuit-breaker --circuit-breaker-cold-start=seed
   ```

   Expected result: exit code `0`. The state directory contains one file for each active key.

6. Check that `/etc/georoute/ru.env` does not set `GEOROUTE_CIRCUIT_BREAKER_COLD_START=seed`. The default value is `fail`.

### 4.7 Force an immediate resynchronization

> **Warning:** `--force` triggers a live `frr-reload.py` even when `frr.conf` is unchanged. In `incremental` mode, it sends the full `vtysh -f` prefix batch. Confirm that `vtysh -C -f /etc/frr/frr.conf` passes before you force a reload during an incident.

If a standard refresh is sufficient, do not use `--force`. Follow steps 5 and 6 of section 4.2.

1. Confirm the upstream reachability and the prefix counts with the instance settings:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false --dry-run
   ```

2. Run the forced apply with the instance settings:

   ```sh
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
     /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false --force
   ```

   Expected result: `nft sets updated`, then `frr.conf updated`.

## 5. Procedure — Inspect IOS XE SSH apply or signed feed mismatch

### 5.1 Classify an IOS XE apply error

1. Read the `run failed` record of the last cycle:

   ```sh
   sudo journalctl -u georoute@ru.service --no-pager -n 50
   ```

2. Find the error text in this table. Use the first row that matches:

| Error text | Router state | Action |
|---|---|---|
| `iosxe apply prefix limit exceeded` | Unchanged | Review the prefix count and `--iosxe-apply-max-prefixes` |
| `iosxe ssh preflight` | Unchanged | Check the SSH address, the `0600` key and the `known_hosts` file |
| `iosxe preflight` | Unchanged | Correct the malformed entries in the managed prefix list or named routes |
| `iosxe archive or revert timer not supported` | Unchanged | Check `show archive` output and privileges for both probe commands |
| `iosxe rollback timer already active` | Unchanged | Check `show archive config rollback timer`. Wait for the other transaction to finish |
| `iosxe configure confirm failed or timed out` | Confirmation uncertain. Save skipped | Check the timer and running configuration before retrying |
| `iosxe ssh apply`, `iosxe apply rejected` | The running configuration can be changed and is not saved | Go to section 5.2 |
| `iosxe ssh postcheck`, `iosxe postcheck failed` | The running configuration can be changed and is not saved | Go to section 5.2 |
| `iosxe ssh save`, `iosxe save rejected` | The running configuration passed the check. The save is unconfirmed | Check the startup configuration on the router |

Check both IOS XE 17.x replies before retrying.

1. Find exactly one `The next archive file will be named <scheme>:<name>` line in `show archive`.
   The scheme must match `[A-Za-z0-9_-]+`. The path must be nonempty with no whitespace or control characters.
   Both `bootflash:archive-1` and `flash:config-1` qualify. Neither `-` nor `bootflash:` qualifies.
2. Configuration Versioning or remote archive output can omit `The maximum archive configurations allowed is <N>.`.
   If present, verify that N is a decimal integer of at least 1.
   Include indented lines. Duplicate paths or limits block apply.
3. Check that `show archive config rollback timer` reports exactly one line matching `%No Rollback Confirmed Change pending`.
   Do not retry if you see active timer details, `Archive feature not enabled` or any other diagnostic
   starting with `%`, `[Failed]` or `Failed`.

### 5.2 Compare the router with the candidate

1. Render the candidate without a connection to the router. Add the source, filter and `--iosxe-*` naming flags of the failed run:

   ```sh
   georoute --country=RU --target=iosxe --mode=render --target-output=iosxe-ru.cfg
   ```

   Expected result: exit code `0` and the file `iosxe-ru.cfg`.

2. Read the running configuration on the router with `show running-config`.
3. Compare the prefix list, the named static routes, the route-maps and the BGP stanza with the candidate.
4. Check `show archive config rollback timer` before restoring or retrying. Never cancel another operator's timer.
   If apply failed, wait for automatic rollback. GeoRoute attempts `configure revert now` only when apply succeeded
   and the configuration check before confirmation failed.
5. After `configure confirm`, GeoRoute requires an idle timer and a fresh match against the running configuration.
   If either check fails, GeoRoute skips `write memory` and preserves the circuit breaker baseline.
   In emergency mode without a timer, verify and restore the configuration manually.
   Restore any remaining differences in a maintenance window. Verify the entire cycle after retrying.

### 5.3 Check a signed feed mismatch

1. Authenticate the feed against its manifest:

   ```sh
   georoute --verify-manifest=/var/lib/georoute/uz-feed.manifest --verify-feed=/var/lib/georoute/uz-feed.json --manifest-key-file=/etc/georoute/manifest.key
   ```

   Expected result: exit code `0`.

2. If the check fails during an update, discard the read. Verify the entire pair again after publication.
3. If the check fails again, do not import the feed. Check that both files come from one writer and that the key is correct.
4. If the log contains `feed rollback failed`, stop the publisher. Verify the pair before you start it again.

## 6. Post-check

1. Check both `nftables` sets:

   ```sh
   sudo nft list set inet pbr ru_v4
   sudo nft list set inet pbr ru_v6
   ```

   Expected result: the `elements` lists contain the country prefixes.

2. Check the BGP routes in both address families:

   ```sh
   sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT' | head -n 20
   sudo vtysh -c 'show bgp ipv6 unicast route-map MARK-RU-EXIT' | head -n 20
   ```

   Expected result: the output contains the country prefixes.

3. After a completed GeoRoute cycle, check the marker of the last successful cycle. A manual FRR reload does not write this marker:

   ```sh
   sudo cat /var/lib/georoute/last-success-ru
   ```

   Expected result: one UTC timestamp that is later than the start of the recovery.

4. Check the timer. In daemon mode, check `georoute@ru.service` instead:

   ```sh
   systemctl is-active georoute@ru.timer
   ```

   Expected output:

   ```text
   active
   ```

## 7. Rollback

**Irreversible:** peers may have already processed BGP updates. Rollback cannot recall packets that used the changed routes. A successful override moves the circuit breaker baseline to the new cover.

### 7.1 One step back

1. Compare the backup from section 1 with the current file:

   ```sh
   sudo diff /etc/frr/frr.conf.YYYY-MM-DD /etc/frr/frr.conf
   ```

2. Verify that both `nftables` sets cover the prefixes in the backup. If they do not, follow section 4.4 instead.
3. Restore the backup. Then compare both files:

   ```sh
   sudo cp -p /etc/frr/frr.conf.YYYY-MM-DD /etc/frr/frr.conf
   sudo cmp /etc/frr/frr.conf.YYYY-MM-DD /etc/frr/frr.conf
   ```

   Expected result: no output from `cmp` and exit code `0`.

4. Test the restored file:

   ```sh
   sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
   ```

5. If the test passes, reload FRR:

   ```sh
   sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
   ```

6. Run steps 1 and 2 of section 6 to check `nftables` and FRR.
7. Run step 3 of section 6 only after a completed GeoRoute cycle. The manual FRR reload does not write `last-success-ru`.

### 7.2 Full rollback: drain the country exit node

> **Warning:** A drain withdraws all country prefixes from BGP peers and flushes the local PBR sets. Remote nodes shift traffic to alternate exits immediately after BGP convergence.

1. Stop and disable the timer and the service so that a refresh does not restore the state:

   ```sh
   sudo systemctl disable --now georoute@ru.timer georoute@ru.service
   ```

2. Check that both units are inactive:

   ```sh
   systemctl is-active georoute@ru.timer georoute@ru.service
   ```

   Expected output:

   ```text
   inactive
   inactive
   ```

   A `failed` service is also stopped. Do not continue if a line shows `active`, `activating` or `deactivating`.

3. Check that both units are disabled:

   ```sh
   systemctl is-enabled georoute@ru.timer georoute@ru.service
   ```

   Expected output:

   ```text
   disabled
   disabled
   ```

4. Clear the marker bodies in `/etc/frr/frr.conf`. Keep the `! BEGIN-RU-FEED-*` and `! END-RU-FEED-*` comment lines.
5. Check both marker blocks:

   ```sh
   sudo sed -n -e '/BEGIN-RU-FEED-V4/,/END-RU-FEED-V4/p' -e '/BEGIN-RU-FEED-V6/,/END-RU-FEED-V6/p' /etc/frr/frr.conf
   ```

   Expected result: only the four marker lines, without `network` lines.

6. Test the FRR configuration:

   ```sh
   sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
   ```

   Expected result: exit code `0`. The planned changes remove only the managed `network` lines.

7. Reload FRR first, so that peers stop sending traffic before the local PBR stops:

   ```sh
   sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
   ```

8. Check the running configuration of all BGP instances:

   ```sh
   sudo vtysh -c 'show running-config' | grep 'route-map MARK-RU-EXIT'
   ```

   Expected result: only the `route-map MARK-RU-EXIT permit` definition, without `network` lines. Empty output does not prove the withdrawal.

9. List the BGP instances. A line with `vrf <VRF>` names a VRF:

   ```sh
   sudo vtysh -c 'show running-config' | grep '^router bgp'
   ```

10. List all peers in both address families. Repeat the last two commands for each VRF from step 9:

    ```sh
    sudo vtysh -c 'show bgp ipv4 unicast summary'
    sudo vtysh -c 'show bgp ipv6 unicast summary'
    sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast summary'
    sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast summary'
    ```

11. Check the local BGP tables. Repeat the last two commands for each VRF:

    ```sh
    sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT'
    sudo vtysh -c 'show bgp ipv6 unicast route-map MARK-RU-EXIT'
    sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast route-map MARK-RU-EXIT'
    sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast route-map MARK-RU-EXIT'
    ```

    Expected result: no managed prefix that this node originates. The route-map has no `match` clause, so the output can contain other routes.

12. Check the routes advertised to every peer from step 10. Run the command for each address family of the peer. Read the complete output:

    ```sh
    sudo vtysh -c 'show bgp ipv4 unicast neighbors 203.0.113.1 advertised-routes'
    sudo vtysh -c 'show bgp ipv6 unicast neighbors 2001:db8:200::1 advertised-routes'
    sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast neighbors <PEER> advertised-routes'
    sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast neighbors <PEER> advertised-routes'
    ```

    Expected result: no managed prefix in any output. The marker blocks of the backup from section 1 list the managed prefixes.

> **Hard gate:** Do not flush `ru_v4` or `ru_v6` until zero managed IPv4 and IPv6 prefixes remain advertised across all peers and VRFs. A command error or an unchecked peer does not pass the gate. If a prefix remains, repeat steps 5 to 12.

13. Flush both `nftables` sets:

    ```sh
    sudo nft flush set inet pbr ru_v4
    sudo nft flush set inet pbr ru_v6
    ```

14. Check that both sets are empty:

    ```sh
    sudo nft list set inet pbr ru_v4
    sudo nft list set inet pbr ru_v6
    ```

    Expected result: exit code `0` for both commands. Each output shows the set without an `elements` list.

### 7.3 Return a drained node to service

The unit loads `/etc/georoute/ru.env`. The cleared marker blocks differ from the new feed, so this procedure does not need `--force`.

1. Run one cycle. In daemon mode, run `sudo systemctl enable --now georoute@ru.service` instead and skip steps 2, 4 and 5:

   ```sh
   sudo systemctl start georoute@ru.service
   ```

2. Read the result:

   ```sh
   systemctl show georoute@ru.service --property=Result
   ```

   Expected output:

   ```text
   Result=success
   ```

3. Complete steps 1 to 3 of section 6.
4. Enable the timer:

   ```sh
   sudo systemctl enable --now georoute@ru.timer
   ```

5. Check the timer:

   ```sh
   systemctl is-active georoute@ru.timer
   ```

   Expected output:

   ```text
   active
   ```

## 8. Traps that cost time

Not executed: no recorded traps. The rows list failure patterns that the procedures above detect.

| No. | Symptom | Cause | Fix |
|---:|---|---|---|
| 1 | `frr.conf` has `network` lines, but BGP has no routes | FRR requires each network in the RIB | Set `no bgp network import-check` in `router bgp <ASN>` |
| 2 | BGP has the routes, but the neighbor receives none | The outbound `route-map` does not permit the community | Permit `CL-RU-EXIT` in the outbound `route-map` |
| 3 | The set contains the address, but traffic uses the main table | The `fwmark 0x201` rule is missing | Add the `ip rule` from section 3.2 |
| 4 | `frr.conf` looks correct after `rollback failed`, but routes are wrong | FRR still has a partial update | Verify both sets, then follow section 4.4 |
| 5 | `--force` does not unblock a circuit breaker trip | `--force` affects only the FRR update | Follow section 4.5 |

## 9. Command cheat-sheet

```sh
# Check FRR
systemctl is-active frr
# Check the FRR configuration
sudo vtysh -C -f /etc/frr/frr.conf
# Back up the FRR configuration
sudo cp -p /etc/frr/frr.conf /etc/frr/frr.conf.YYYY-MM-DD
# Compare the backup with the source
sudo cmp /etc/frr/frr.conf /etc/frr/frr.conf.YYYY-MM-DD
# Check the source with the instance settings, without a change
sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
  /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false --dry-run
# Check the units
systemctl status georoute@ru.timer georoute@ru.service
# Read the log
journalctl -u georoute@ru.service --no-pager -n 50
# Read both marker blocks
sudo sed -n -e '/BEGIN-RU-FEED-V4/,/END-RU-FEED-V4/p' -e '/BEGIN-RU-FEED-V6/,/END-RU-FEED-V6/p' /etc/frr/frr.conf
# Check the country networks in the running FRR configuration
sudo vtysh -c 'show running-config' | grep 'route-map MARK-RU-EXIT'
# List the BGP instances and VRFs
sudo vtysh -c 'show running-config' | grep '^router bgp'
# List the IPv4 peers
sudo vtysh -c 'show bgp ipv4 unicast summary'
# List the IPv6 peers
sudo vtysh -c 'show bgp ipv6 unicast summary'
# List the IPv4 peers of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast summary'
# List the IPv6 peers of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast summary'
# Check the local IPv4 BGP routes
sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT'
# Check the local IPv6 BGP routes
sudo vtysh -c 'show bgp ipv6 unicast route-map MARK-RU-EXIT'
# Check the local IPv4 BGP routes of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast route-map MARK-RU-EXIT'
# Check the local IPv6 BGP routes of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast route-map MARK-RU-EXIT'
# Check the IPv4 routes advertised to one peer
sudo vtysh -c 'show bgp ipv4 unicast neighbors 203.0.113.1 advertised-routes'
# Check the IPv6 routes advertised to one peer
sudo vtysh -c 'show bgp ipv6 unicast neighbors 2001:db8:200::1 advertised-routes'
# Check the IPv4 routes advertised to one peer of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv4 unicast neighbors <PEER> advertised-routes'
# Check the IPv6 routes advertised to one peer of a VRF
sudo vtysh -c 'show bgp vrf <VRF> ipv6 unicast neighbors <PEER> advertised-routes'
# Find an address in the set
sudo nft get element inet pbr ru_v4 '{ 198.51.100.10 }'
# Check the marked route lookup
ip -4 route get 198.51.100.10 mark 0x201
# Check the chain for a remaining trace rule
sudo nft -a list chain inet pbr prerouting
# Read the IPv4 set as JSON
sudo nft -j list set inet pbr ru_v4
# Read the IPv6 set as JSON
sudo nft -j list set inet pbr ru_v6
# Check the set restore batch from section 4.4
sudo nft -c -f /var/lib/georoute/ru-pbr.nft
# Restore both sets in one transaction
sudo nft -f /var/lib/georoute/ru-pbr.nft
# Run one standard refresh with the instance settings
sudo systemctl start georoute@ru.service
# Read the result of the refresh
systemctl show georoute@ru.service --property=Result
# Stop the instance
sudo systemctl stop georoute@ru.timer georoute@ru.service
# Force a resynchronization with the instance settings
sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
  /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false --force
# Accept one verified circuit breaker trip with the instance settings
sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/ru.env -- \
  /usr/local/bin/georoute --refresh-interval=0 --http-addr= --enable-pprof=false \
  --circuit-breaker --circuit-breaker-override
# Verify a signed feed
georoute --verify-manifest=/var/lib/georoute/uz-feed.manifest --verify-feed=/var/lib/georoute/uz-feed.json --manifest-key-file=/etc/georoute/manifest.key
# Disable the instance before a drain
sudo systemctl disable --now georoute@ru.timer georoute@ru.service
# Check that both units are inactive
systemctl is-active georoute@ru.timer georoute@ru.service
# Check that both units are disabled
systemctl is-enabled georoute@ru.timer georoute@ru.service
# Test the FRR configuration before a reload
sudo /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
# Reload FRR
sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
# Flush the IPv4 set only after the hard gate in section 7.2
sudo nft flush set inet pbr ru_v4
# Flush the IPv6 set only after the hard gate in section 7.2
sudo nft flush set inet pbr ru_v6
# Check that the IPv4 set is empty
sudo nft list set inet pbr ru_v4
# Check that the IPv6 set is empty
sudo nft list set inet pbr ru_v6
```

## Links

- [Deployment guide](../deployment.md): initial state of the units, markers, sets and `ip rule`.
- [Configuration reference](../configuration.md): flags, defaults, IOS XE checks and exit codes.
- [Circuit breaker contract](../circuit-breaker.md): reasons, baselines and the cold start procedure.
- [Observability reference](../observability.md): probes, metrics and decision log fields.
- [Signed manifests](../manifest-and-diff.md): key rules and offline feed verification.
- [Service unit](../../../deploy/systemd/georoute@.service): timeouts, capabilities and file access.
