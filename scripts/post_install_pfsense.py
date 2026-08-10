#!/usr/bin/env python3
"""Post-install pfSense console setup: enable SSH on a fresh install.

Run on the Proxmox host after the installer finishes:

    python3 post_install_pfsense.py <vmid>

Waits for the pfSense console menu (the installer reboots into the live
system), then enables sshd via menu option 14 so the REST API package can
be installed over SSH from the Proxmox host.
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

    child = pexpect.spawn(f"socat - UNIX-CONNECT:{serial}", encoding="utf-8", timeout=30)
    child.logfile = sys.stdout

    try:
        # The installer script reboots the VM; wait for the console menu.
        # The menu banner repeats, so match the option list instead.
        print("\n### waiting for pfSense console menu...", flush=True)
        child.expect(r"Enable Secure Shell", timeout=600)
        print("### console menu up", flush=True)

        # Option 14: Enable Secure Shell (sshd)
        print("\n### enabling sshd...", flush=True)
        child.send("14\r")
        child.expect(r"Enable Secure Shell\? \[y\]", timeout=30)
        child.send("y\r")
        child.expect(r"Enter an option", timeout=60)
        print("### sshd enabled", flush=True)

        print("\n### DONE - ssh root@192.168.1.1 (use the password set during install)", flush=True)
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
