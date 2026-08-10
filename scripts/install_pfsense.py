#!/usr/bin/env python3
"""Drive the pfSense 2.7.2 installer over a Proxmox serial console.

Run on the Proxmox host:

    python3 install_pfsense.py <vmid>

Reboots the VM, waits for the installer to reach the terminal-type prompt,
then walks it through: terminal type -> copyright -> welcome -> Install ->
ZFS Configuration (stripe, 1 disk) -> confirmation -> reboot.

Uses generous timeouts because the installer's device-probing screen can be
slow. The serial socket is polled until the boot reaches the prompt, so the
script is safe to run immediately after a reboot.
"""

import subprocess
import sys
import time

import pexpect

SERIAL_FMT = "/var/run/qemu-server/{}.serial0"


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <vmid>", file=sys.stderr)
        return 2
    vmid = sys.argv[1]
    serial = SERIAL_FMT.format(vmid)

    print(f"### rebooting VM {vmid}...", flush=True)
    subprocess.run(["qm", "reboot", vmid], capture_output=True)
    time.sleep(5)

    child = pexpect.spawn(f"socat - UNIX-CONNECT:{serial}", encoding="utf-8", timeout=30)
    child.logfile = sys.stdout

    def send_and_wait(label: str, send: str, pattern: str, timeout: int = 60) -> None:
        print(f"\n### [{label}] sending {send!r}, waiting for {pattern!r}", flush=True)
        child.send(send)
        child.expect(pattern, timeout=timeout)
        print(f"### [{label}] matched", flush=True)

    try:
        # 0. Wait for the installer to reach the terminal-type prompt (covers boot)
        print("\n### waiting for installer boot...", flush=True)
        child.expect(r"Console type", timeout=180)
        print("### installer ready", flush=True)

        # 1. Accept terminal type (vt100 default) -> copyright notice
        send_and_wait("terminal-type", "\r", r"Accept")

        # 2. Copyright notice -> Accept -> welcome menu
        send_and_wait("copyright", "\r", r"Welcome to pfSense")

        # 3. Welcome menu -> select "Install" (option 0) -> Partitioning dialog
        #    (device probing before this screen can take a while)
        send_and_wait("welcome-install", "0\r", r"How would you like to partition", timeout=600)

        # 3b. Partitioning -> Enter selects "Auto (ZFS)" (first item) ->
        #     ZFS Configuration screen (a <8GB RAM warning may flash first)
        send_and_wait("partitioning", "\r", r"ZFS Configuration", timeout=120)

        # 4. Open Pool Type/Disks (hotkey T) -> device type dialog
        send_and_wait("pool-type", "T", r"stripe")

        # 5. Device type: stripe is default -> Enter -> disk selection dialog
        send_and_wait("device-type", "\r", r"da0")

        # 6. Disk selection: space to mark da0, Enter to confirm -> back to ZFS Config
        send_and_wait("disk-select", " ", r"1\+ Disks")
        time.sleep(1)
        child.send("\r")

        # 7. Move focus to ">>> Install" (first item) and activate it
        send_and_wait("focus-install", "\x1b[A", r"Proceed with Installation")
        time.sleep(0.5)
        child.send("\r")

        # 8. Confirmation dialog -> proceed
        send_and_wait("confirm", "\r", r"Installation complete", timeout=900)

        # 9. Reboot
        send_and_wait("reboot", "\r", r"Rebooting", timeout=120)

        print("\n### DONE - pfSense installed and rebooting", flush=True)
        return 0
    except pexpect.TIMEOUT as exc:
        print(f"\n### TIMEOUT at step: {exc}", file=sys.stderr)
        return 1
    except pexpect.EOF:
        print("\n### EOF - serial connection closed", file=sys.stderr)
        return 1
    finally:
        child.close()


if __name__ == "__main__":
    sys.exit(main())
