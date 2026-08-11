#!/usr/bin/env python3
"""Run a command on the pfSense guest over the serial socket, streaming ALL
console output to stdout (line-buffered) so a host-side log captures it.

The guest's only inbound channel is the serial console (pfSense's default
firewall blocks WAN inbound, so SSH/webGUI are unreachable from the host).
The driver holds ONE persistent connection so the shell never gets SIGHUP,
and Ctrl-C's the resizewin loop to reach the tcsh prompt.

Commands that need shell quoting/redirects must be wrapped with
`echo <base64> | base64 -d | sh` — tcsh mangles `2>`/`2>&1` and nested
quotes, so anything complex goes through sh.

Usage: python3 pfsense_upgrade_driver.py --cmd "sh -c '...'" [--timeout 600]
"""

from __future__ import annotations

import argparse
import re
import socket
import sys
import time

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\(B|\x1b\[[0-9]*m|\x1b\[[0-9;]*H")
# Version-agnostic: matches any pfSense-RELEASE tcsh prompt, so the driver
# keeps working across the 2.7.2 -> 2.8.1 upgrade (prompt changes on reboot).
PROMPT_RE = re.compile(r"\[\d+\.\d+\.\d+-RELEASE\]\[root@")
# Everything after the echoed command line is output we care about.
DONE_RE = re.compile(r"\[\d+\.\d+\.\d+-RELEASE\]\[root@[^\n]*: ")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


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


def drain(s: socket.socket, seconds: float = 2.0) -> str:
    buf = b""
    end = time.time() + seconds
    while time.time() < end:
        try:
            d = s.recv(65536)
            if not d:
                time.sleep(0.05)
                continue
            buf += d
        except socket.timeout:
            pass
        except OSError:
            break
    return ANSI_RE.sub("", buf.decode("latin1", "replace"))


def clean(text: str) -> str:
    """Remove backspace-echo artifacts from wrapped terminal lines."""
    out = []
    for ln in text.split("\n"):
        if "\x08" in ln:
            # terminal wrapped the echoed line with backspaces; drop them
            ln = re.sub(r".\x08", "", ln)
        out.append(ln)
    return "\n".join(out)


def to_prompt(s: socket.socket, timeout: int = 30) -> None:
    """Reach a clean tcsh prompt (Ctrl-C breaks the resizewin loop)."""
    buf = drain(s, 1.0)
    end = time.time() + timeout
    while time.time() < end:
        if PROMPT_RE.search(buf):
            return
        s.sendall(b"\x03")
        time.sleep(1)
        buf += drain(s, 1.0)
    raise SystemExit("could not reach shell prompt")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", default="/var/run/qemu-server/300.serial0")
    ap.add_argument("--cmd", default="pfSense-upgrade -c")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--capture", default="")
    args = ap.parse_args()

    s = connect(args.socket)
    to_prompt(s)
    log("shell prompt reached")
    log(f"running: {args.cmd}")
    s.sendall(args.cmd.encode() + b"\r")

    cap = open(args.capture, "a") if args.capture else None
    seen_cmd_echo = False
    end = time.time() + args.timeout
    while time.time() < end:
        chunk = drain(s, 2.0)
        if not chunk:
            # idle — but don't quit early; command may still be running
            continue
        if not seen_cmd_echo:
            # first output is the terminal echoing our command line; emit it
            # once so we know it was accepted, then skip further echoes
            seen_cmd_echo = True
        log(chunk.rstrip())
        if cap:
            cap.write(chunk)
            cap.flush()
        if DONE_RE.search(chunk):
            log("(prompt returned — command finished)")
            break
    else:
        log("TIMEOUT waiting for prompt to return")

    if cap:
        cap.close()
    log("done")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        log(f"FAILED: {e}")
        raise
