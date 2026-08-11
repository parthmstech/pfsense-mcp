#!/usr/bin/env python3
"""Watch an in-progress pfSense bsdinstall to completion over the serial
socket, then carry it through reboot to the pfSense console menu.

Attaches to the socket WITHOUT sending anything that could disturb the
running install (no nudges). Watches for:
  - install completion markers -> press Enter (ack reboot)
  - "installation step has been aborted" -> exit 2 (re-drive needed)

Usage: python3 pfsense_install_watch.py [--socket /var/run/qemu-server/300.serial0]
"""

from __future__ import annotations

import argparse
import re
import socket
import sys
import time

ANSI_RE = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b\(B|\x1b\[[0-9]*m|\x1b\[[0-9;]*H")
COMPLETE = ("installation completed", "press enter to reboot",
            "installation finished", "reboot the system")
CONSOLE = ("enter an option", "option:", "welcome to pfsense")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def drain(s: socket.socket, seconds: float = 5.0) -> bytes:
    buf = b""
    end = time.time() + seconds
    while time.time() < end:
        try:
            d = s.recv(65536)
            if not d:
                time.sleep(0.1)
                continue
            buf += d
        except socket.timeout:
            pass
        except OSError:
            break
    return buf


def connect(path: str, tries: int = 120) -> socket.socket:
    for _ in range(tries):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(1.0)
            s.connect(path)
            log("connected to serial socket")
            return s
        except OSError:
            time.sleep(1)
    raise SystemExit(f"socket {path} never became connectable")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", default="/var/run/qemu-server/300.serial0")
    args = ap.parse_args()

    s = connect(args.socket)

    end = time.time() + 50 * 60
    last = ""
    while time.time() < end:
        chunk = drain(s, 5.0)
        if not chunk:
            time.sleep(2)
            continue
        plain = ANSI_RE.sub(b"", chunk).decode("latin1", "replace")
        low = plain.lower()
        if "%" in plain or "extract" in low or "installing" in low:
            tail = plain.strip().replace("\n", " | ")[-160:]
            if tail != last:
                log(f"progress: {tail}")
                last = tail
        if any(k in low for k in COMPLETE):
            log("install completion marker seen — Enter to reboot")
            s.sendall(b"\r")
            return wait_for_console(s)
        if "installation step has been aborted" in low:
            log("Abort dialog during install — re-drive needed")
            return 2
    log("install did not complete within 50 min")
    return 3


def wait_for_console(s: socket.socket) -> int:
    log("waiting for reboot and pfSense console menu...")
    buf = b""
    end = time.time() + 10 * 60
    while time.time() < end:
        buf += drain(s, 2.0)
        plain = ANSI_RE.sub(b"", buf).decode("latin1", "replace").lower()
        if any(k in plain for k in CONSOLE):
            log("DONE: pfSense console is up")
            log("last 600 chars:\n" + ANSI_RE.sub(b"", buf).decode("latin1", "replace")[-600:])
            return 0
    log("no pfSense console within 10 min")
    return 4


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        log(f"FAILED: {e}")
        raise
