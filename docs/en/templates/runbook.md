---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "runbook"
template: "../templates/runbook.md"
---

# Runbook: `<scenario>` (`<environment>`)

This runbook is for on-call operators of `<environment>`. It changes the settings of one country instance on one exit node. At the end, the instance runs with the new settings, or the previous settings are active again.

> Guidance: Replace each value in angle brackets. The example changes `/etc/georoute/ru.env`. Keep all sections, their numbers and their order. Write `not applicable` in a section that does not apply. Delete all guidance blocks.

| Property | Value |
|---|---|
| Host | `<HOST>` |
| Instance | `georoute@ru` |
| Proven path | `<from state> → <to state>` |
| Duration | `<minutes>` |
| Last execution | Not executed |

```mermaid
flowchart TD
    Pre["Section 1: run pre-flight checks"] --> PreOK{"Do all checks pass?"}
    PreOK -->|"No"| Stop["Stop without a change"]
    PreOK -->|"Yes"| Change["Section 2: change settings and run one cycle"]
    Change --> ChangeOK{"Is the result success?"}
    ChangeOK -->|"Yes"| Post["Section 3: run post-checks"]
    ChangeOK -->|"No"| LogCheck{"Does the log report a failed rollback?"}
    LogCheck -->|"Yes"| Escalate["Keep the timer stopped and escalate"]
    LogCheck -->|"No"| Restore["Section 4: restore the previous settings"]
    Post --> PostOK{"Do all checks pass?"}
    PostOK -->|"Yes"| Done["Finish"]
    PostOK -->|"No"| Restore
```

## 0. Rules without exceptions

> Guidance: List each condition whose violation breaks the procedure.

1. Do not start if a pre-flight check fails.
2. Do not change another country instance at the same time.
3. If the log contains `rollback failed`, keep the timer stopped and escalate.
4. Do not put tokens or key contents in the ticket or the log.

## 1. Pre-flight checks

> Guidance: Read the live state. Create a backup and prove that it is usable.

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

3. Back up the settings. Replace `YYYY-MM-DD` with the current date:

   ```sh
   sudo cp -p /etc/georoute/ru.env /etc/georoute/ru.env.YYYY-MM-DD
   ```

4. Compare the backup with the source:

   ```sh
   sudo cmp /etc/georoute/ru.env /etc/georoute/ru.env.YYYY-MM-DD
   ```

   Expected result: no output and exit code `0`.

## 2. Procedure

> Guidance: Put commands in `sh` blocks and output in `text` blocks. Put a check after each command that changes the system. State the condition to continue.

### 2.1 Stop the schedule and install the settings

1. Stop the timer:

   ```sh
   sudo systemctl stop georoute@ru.timer
   ```

2. Check the timer:

   ```sh
   systemctl is-active georoute@ru.timer
   ```

   Expected output:

   ```text
   inactive
   ```

3. Install the reviewed settings file:

   ```sh
   sudo install -m 0600 <NEW_ENV_FILE> /etc/georoute/ru.env
   ```

4. Compare both files:

   ```sh
   sudo cmp <NEW_ENV_FILE> /etc/georoute/ru.env
   ```

   Expected result: no output and exit code `0`.

### 2.2 Run one cycle

> **Warning:** The next command can change BGP advertisements and packet forwarding. Continue only if section 2.1 passed.

1. Start one cycle:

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

   If the result differs, read the log before you go to section 4:

   ```sh
   sudo journalctl -u georoute@ru.service --no-pager -n 50
   ```

## 3. Post-check

> Guidance: Prove the outcome in the control plane and in the data plane.

1. Check both sets:

   ```sh
   sudo nft list set inet pbr ru_v4
   sudo nft list set inet pbr ru_v6
   ```

   Expected result: the `elements` lists contain the prefixes of both address families.

2. Check the BGP routes in both address families:

   ```sh
   sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT'
   sudo vtysh -c 'show bgp ipv6 unicast route-map MARK-RU-EXIT'
   ```

   Expected result: the output contains the country prefixes.

3. Start the timer:

   ```sh
   sudo systemctl start georoute@ru.timer
   ```

4. Check the timer:

   ```sh
   systemctl is-active georoute@ru.timer
   ```

   Expected output:

   ```text
   active
   ```

## 4. Rollback

> Guidance: Describe one step back and the full rollback. Name each irreversible step.

**Irreversible:** peers may have already processed new BGP updates. Rollback cannot recall packets that used the changed routes.

### 4.1 One step back

If section 2.2 did not start, complete steps 1 and 2 of section 4.2. Then start the timer as in section 3.

### 4.2 Full rollback

1. Restore the settings:

   ```sh
   sudo cp -p /etc/georoute/ru.env.YYYY-MM-DD /etc/georoute/ru.env
   ```

2. Compare both files:

   ```sh
   sudo cmp /etc/georoute/ru.env.YYYY-MM-DD /etc/georoute/ru.env
   ```

   Expected result: no output and exit code `0`.

3. Run one cycle with the previous settings:

   ```sh
   sudo systemctl start georoute@ru.service
   ```

4. Repeat all checks from section 3.

The cycle reads the current source data. The prefix list can therefore differ from the list before the change.

## 5. Traps that cost time

> Guidance: Record only traps that happened during an execution. If nobody has executed the runbook, write `Not executed: no recorded traps`. The row below shows the format.

| No. | Symptom | Cause | Fix |
|---:|---|---|---|
| 1 | FRR has `network` lines, but BGP has no routes | FRR requires each network in the RIB | Set `no bgp network import-check` in `router bgp <ASN>` |

## 6. Command cheat-sheet

> Guidance: Keep one `sh` block. Put a separate `# <comment>` line immediately above every command. Use the same commands as in the sections above.

```sh
# Check FRR
systemctl is-active frr
# Check the FRR configuration
sudo vtysh -C -f /etc/frr/frr.conf
# Back up the settings
sudo cp -p /etc/georoute/ru.env /etc/georoute/ru.env.YYYY-MM-DD
# Compare the backup with the source
sudo cmp /etc/georoute/ru.env /etc/georoute/ru.env.YYYY-MM-DD
# Stop the timer
sudo systemctl stop georoute@ru.timer
# Check the timer state
systemctl is-active georoute@ru.timer
# Install the new settings
sudo install -m 0600 <NEW_ENV_FILE> /etc/georoute/ru.env
# Compare the installed settings with the reviewed file
sudo cmp <NEW_ENV_FILE> /etc/georoute/ru.env
# Run one cycle
sudo systemctl start georoute@ru.service
# Read the result
systemctl show georoute@ru.service --property=Result
# Read the log
sudo journalctl -u georoute@ru.service --no-pager -n 50
# Check the IPv4 set
sudo nft list set inet pbr ru_v4
# Check the IPv6 set
sudo nft list set inet pbr ru_v6
# Check the IPv4 BGP routes
sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-RU-EXIT'
# Check the IPv6 BGP routes
sudo vtysh -c 'show bgp ipv6 unicast route-map MARK-RU-EXIT'
# Start the timer
sudo systemctl start georoute@ru.timer
# Roll back the settings
sudo cp -p /etc/georoute/ru.env.YYYY-MM-DD /etc/georoute/ru.env
# Compare the restored settings with the backup
sudo cmp /etc/georoute/ru.env.YYYY-MM-DD /etc/georoute/ru.env
```

## Links

> Guidance: State why each link is useful.

- [Day-2 operations runbook](../runbooks/operations.md): diagnosis of a failed cycle and an interrupted update.
- [Configuration reference](../configuration.md): names and defaults of all settings.
- [Service unit](../../../deploy/systemd/georoute@.service): timeouts, capabilities and file access.
