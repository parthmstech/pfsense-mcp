# pfSense 2.8.1 Lab VM — Setup Walkthrough

This project is developed and tested against a **disposable** pfSense lab VM.
This doc records the steps used to build it (2.7.2 install → 2.8.1 upgrade →
REST API 2.10 → API key), plus installer-automation lessons that were hard to
learn.

> Use a **disposable** lab VM for all write testing. Never point write tools
> at a production firewall until you have validated the MCP against the lab.

## Environment (example)

| Thing | Example value |
|---|---|
| Hypervisor | Proxmox VE (or any KVM host with a serial socket) |
| Lab VM | Disposable guest (e.g. VMID 300, name `pfsense-test`) |
| VM specs | 2 vCPU, 2048 MB RAM, 8 GB disk, two virtio NICs, `serial0: socket`, `vga: serial0` |
| Installer media | pfSense-CE-2.7.2 memstick/ISO (cached on the host) |
| Serial socket | e.g. `/var/run/qemu-server/<vmid>.serial0` (ONE persistent client) |

Adjust bridges, storage pools, and VMIDs for your lab.

## Why 2.7.2 first, then upgrade?

There is **no offline ISO for pfSense 2.8.x** — Netgate moved to an online
installer (store account required). The working path is:

1. Install **2.7.2** from the cached ISO/memstick (fully offline).
2. **Upgrade 2.7.2 → 2.8.1** with the built-in updater (free, no account).
   This is a major upgrade (FreeBSD 14 base) — the WAN must reach the
   internet and the upgrade takes 10–30 min.

## 1. Create the VM (Proxmox example)

```sh
qm create <vmid> --name pfsense-test --memory 2048 --cores 2 \
  --net0 virtio,bridge=vmbr0 --net1 virtio,bridge=vmbr0 \
  --scsi0 local-lvm:8 --sata1 local-lvm:1.1 \
  --boot order=sata1 --ide2 <path-to-2.7.2-iso>,media=cdrom \
  --serial0 socket --vga serial0
```

Import the memstick serial image as the boot disk (`sata1`) and use the
empty `scsi0` disk as the install target. The installer lists only `da0`
because it excludes its own boot medium.

## 2. Install 2.7.2 over the serial console

The bsdinstall dialogs are driven over the serial socket by
`scripts/pfsense_install_driver.py` (persistent-socket state machine) —
run it on the hypervisor host:

```sh
python3 scripts/pfsense_install_driver.py --socket /var/run/qemu-server/<vmid>.serial0
```

Key sequence it automates:

```
console -> copyright -> menu (Install) -> partition (Auto ZFS) -> zfs
        -> T (focus Pool Type/Disks) -> \r (open device dialog)
        -> \r (select stripe) -> disks (space marks da0, \r OK)
        -> zfs2 (\x1bOA up to Install row) -> \r (Last Chance!) -> Y (YES)
        -> install runs -> reboot -> pfSense console
```

### Installer-automation lessons (verified empirically)

These cost many failed runs to pin down — do not "simplify" them away:

- **One persistent socket.** bsdinstall dialogs abort when the serial
  client disconnects, so the driver holds ONE connection for the whole
  install. Serial output with no client attached is dropped (no buffering).
- **Never send ANSI up-arrow `\x1b[A` on the ZFS form.** The installer
  console runs in application cursor mode (`\x1b[?1h`), so `\x1b[A` is
  parsed as ESC + `[A` → ESC cancels the form → generic "ZFS setup failed"
  Abort even when nothing is wrong. Use the application-mode up-arrow
  `\x1bOA` (proven to move focus to the `>>> Install` row).
- **`T` only focuses the Pool Type/Disks row.** A following `\r` opens the
  "Select Virtual Device type" dialog (or sometimes skips straight to the
  disk checklist). The old script's "stripe" needle false-matched the
  form's own "stripe: 0 disks" text.
- **Checkbox marker is a reverse-video `*`, not an `x`.** A checked box
  draws raw `\x1b[7m*` inside `[ ]`. Matching `x` false-positives on the
  box-drawing border (`(0x`).
- **Don't press keys during a dialog's opening repaint.** A space sent too
  early is dropped; wait ~1.5 s for the checklist to finish rendering,
  then verify the box is actually checked before pressing OK.
- **"Last Chance!" confirmation needs `Y`.** After activating Install, the
  confirmation's default is NO — plain Enter returns to the form. Answer
  with the `Y` hotkey to start the install.

## 3. Configure interfaces (post-boot console)

Once the pfSense console menu is up, assign interfaces:

1. Option **1** (Assign Interfaces): WAN = first virtio NIC, LAN = second.
2. Option **2** (Set interface IP): WAN = **DHCP** (needs internet for the
   upgrade); LAN = e.g. **192.168.1.1/24**.
3. Verify the web GUI on `https://192.168.1.1` (self-signed cert).

## 4. Upgrade 2.7.2 → 2.8.1

From the pfSense GUI: **System → Update → Update settings → Branch: Latest
stable version**, then confirm the update (or `pfSense-upgrade` over the
console/SSH). Wait for the reboot; verify:

```sh
cat /etc/version      # -> 2.8.1-RELEASE
```

Fallback if the built-in upgrade fails: the Netgate Installer from the
store (requires a store account).

## 5. Install REST API package 2.10

System → Package Manager, or from the shell:

```sh
pkg-static add https://github.com/pfrest/pfSense-pkg-RESTAPI/releases/download/v2.10.0/pfSense-2.8.1-pkg-RESTAPI.pkg
```

Verify the exact asset name for your pfSense version at implementation time
(2.10.0 here, asset `pfSense-2.8.1-pkg-RESTAPI.pkg`).

Optional: install `pfSense-pkg-WireGuard` if you want the WireGuard tools
to exercise create/delete in the live suite.

## 6. Create a v2 API key + enable KeyAuth

System → REST API → Settings: enable **KeyAuth** (and usually BasicAuth)
under auth methods. Fresh installs default to BasicAuth only — without
KeyAuth the `X-API-Key` header returns 401.

System → REST API → Keys (or `POST /api/v2/auth/key` with basic auth). The
v2 key is a **single opaque string**. Store it only in local user-level
config — **never in the repo**.

## 7. Verify the v2 endpoint

```sh
curl -k -H "X-API-Key: <labkey>" https://192.168.1.1/api/v2/system/version
# -> {"status":"ok","code":200,...,"data":{... "version":"2.8.1-RELEASE" ...}}
```

## Running the live integration suite

```sh
PFSENSE_URL=https://192.168.1.1 \
PFSENSE_API_KEY=<labkey> \
uv run python scripts/live_integration_test.py
```

Or through an SSH tunnel from your laptop:

```sh
ssh -L 8443:192.168.1.1:443 user@hypervisor-host
PFSENSE_URL=https://127.0.0.1:8443 PFSENSE_API_KEY=<labkey> \
  uv run python scripts/live_integration_test.py
```

The suite exercises read tools, write-tool create/delete cycles (alias,
firewall rule, NAT rule, DHCP reservation, WireGuard tunnel+peer), service
restart, read-only mode, the audit log, and finishes with a reboot.

## Lab networking note (same bridge for WAN + LAN)

When both WAN and LAN of the lab VM share one hypervisor bridge, the host
can only reach the lab GUI at `192.168.1.1` if it has an address on that
subnet (otherwise replies/routing are asymmetric and traffic is dropped):

```sh
# on the hypervisor — temporary lab access only
ip addr add 192.168.1.2/24 dev <bridge>
ip route replace 192.168.1.1/32 dev <bridge> src 192.168.1.2
```

## Production notes

- Point the MCP at production only after the live suite passes on a lab VM.
- Prefer `PFSENSE_READ_ONLY=true` for the first production connection.
- Env vars: `PFSENSE_URL`, `PFSENSE_API_KEY`, `PFSENSE_VERIFY_SSL=false` for
  self-signed certs (see README).
- Never commit a production or lab API key.
