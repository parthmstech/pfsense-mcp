#!/usr/bin/env python3
"""Drive the pfSense 2.7.2 memstick-serial installer over a QEMU serial
socket with ONE persistent connection.

Content-classified state machine over the bsdinstall dialogs:

    console -> copyright -> menu -> partition -> zfs -> pool -> disks
            -> zfs2 -> (long install) -> reboot -> pfSense menu

LESSONS LEARNED (why this shape):
- bsdinstall dialogs abort when the serial client disconnects, so the
  driver holds ONE persistent socket for the whole install.
- ESC-prefixed sequences (arrows) can be parsed as cancel and kill the
  dialog, so navigation uses hotkeys, default focus, and Tab only.
- The ZFS Configuration form's first row is ">> Install — Proceed with
  Installation". Activating it opens a "Last Chance!" confirmation
  ("destroy the current contents of... da0"); plain Enter hits NO and
  returns to the form, so the driver answers YES via the Y hotkey
  (proven empirically, v10).
- The "Create ZFS boot pool" form's <Select> button is reached by Tab.
- The "T Pool Type/Disks" hotkey only FOCUSES that row (footer shows its
  help). A following Enter OPENS the "Select Virtual Device type" dialog,
  and a second Enter on the default "stripe" item proceeds to the disk
  checklist. T alone does not open the dialog (v7 probe lesson); the old
  script's "stripe" needle matched the form's own "stripe: 0 disks" text.
- The installer's disk dialog lists only da0 (it excludes its own boot
  medium), so no arrow navigation is needed there.
- The console-type prompt is answered whenever it appears in an early
  state. If the driver attaches after boot output was already printed
  (serial output is not buffered for a disconnected socket), it nudges
  with \\r, classifies the repaint, and resumes from that dialog.
- Each action's repaint is seeded into the next state's wait, so no
  dialog paint is ever lost to a discarded buffer.

Usage: python3 pfsense_install_driver.py [--socket /var/run/qemu-server/300.serial0]
"""

from __future__ import annotations

import argparse
import re
import socket
import sys
import time

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\(B|\x1b\[[0-9]*m|\x1b\[[0-9;]*H")
HOTKEY_RE = re.compile(r"\x1b\[7m([^\x1b]{1,80}?)\x1b\[m")

STATES = ["console", "copyright", "menu", "partition", "zfs", "pool",
          "disks", "zfs2", "abort"]

NEEDLES = {
    "console": ["Console type", "Boot Multi User"],
    "copyright": ["Copyright 2014", "Accept", "Netgate"],
    "menu": ["Install pfSense"],
    "partition": ["How would you like to partition", "Auto (ZFS)"],
    "zfs": ["ZFS Configuration"],
    # T+\r can go EITHER way: the "Select Virtual Device type" dialog opens
    # (then Enter selects the default stripe item), OR the dialog is skipped
    # and the disk checklist (da0) appears directly. Accept both.
    "pool": ["Select Virtual Device type", "da0"],
    "disks": ["da0"],
    "zfs2": ["ZFS Configuration"],
}

TIMEOUTS = {
    "console": 25,
    "copyright": 60,
    "menu": 60,
    "partition": 60,
    "zfs": 60,
    "pool": 30,
    "disks": 30,
    "zfs2": 30,
}

# Marker for the bsdinstall Abort dialog ("An installation step has been
# aborted...") and its Restart hotkey, used to recover from a failed step.
ABORT_MARKER = "installation step has been aborted"
ABORT_RESTART_KEY = b"R"


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s).strip()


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
    eofs = 0
    end = time.time() + seconds
    while time.time() < end:
        try:
            d = s.recv(65536)
            if not d:
                eofs += 1
                if eofs >= 3:
                    raise SystemExit("serial socket EOF (peer closed connection)")
                time.sleep(0.05)
                continue
            eofs = 0
            buf += d
        except socket.timeout:
            continue
        except OSError:
            break
    return buf.decode("latin1", "replace")


def wait_for(s: socket.socket, needles: list[str], timeout: float, what: str,
             seed: str = "") -> str:
    buf = seed
    last = len(seed)
    end = time.time() + timeout
    while time.time() < end:
        buf += drain(s, 1.0)
        # the console type prompt can surface in any early state — answer it
        if "console type" in strip_ansi(buf):
            log(f"state '{what}': console type prompt appeared — answering")
            buf = send(s, b"\r", "answer console type (late)", settle=2.0)
        plain = strip_ansi(buf)
        for n in needles:
            if n.lower() in plain.lower():
                log(f"state '{what}': seen '{n}'")
                return buf
        if len(buf) != last:
            log(f"state '{what}': buffer +{len(buf) - last} bytes (total {len(buf)})")
            last = len(buf)
    raise SystemExit(f"TIMEOUT in state {what} (needles={needles}, {len(buf)} bytes). Tail:\n{buf[-3000:]}")


def send(s: socket.socket, data: bytes, label: str, settle: float = 1.5) -> str:
    log(f"key: {label}")
    s.sendall(data)
    return drain(s, settle)


def focused_item(raw: str) -> str | None:
    """Text of the currently highlighted (reverse-video) control."""
    for m in HOTKEY_RE.finditer(raw):
        return strip_ansi(m.group(1))
    return None


def focus_is(raw: str, needle: str) -> bool:
    foc = focused_item(raw)
    return bool(foc and needle.lower() in foc.lower())


def checked_rows(raw: str) -> list[str]:
    """Rows whose checkbox is actually ticked. bsdialog marks a checked box
    by drawing a reverse-video `*` inside it (raw `\x1b[7m*`) — NOT an `x`.
    The `*` is painted at its own screen position, so after ANSI stripping
    it is NOT contiguous with the `[ ]`; match the raw marker. (The earlier
    `\x1b[7m...x` regex false-matched the box-drawing border `x` from
    `(0x`, and a post-strip `[x]` search never matched at all.)"""
    out = []
    for ln in raw.split("\n"):
        if re.search(r"\x1b\[7m\*", ln):
            out.append(strip_ansi(ln))
    return out


def classify(plain: str) -> str | None:
    """Which installer dialog is currently on screen? (latest states first)"""
    pairs = [
        ("abort", ABORT_MARKER),
        ("disks", "da0"),
        ("pool", "striping"),
        ("zfs", "ZFS Configuration"),
        ("partition", "How would you like to partition"),
        ("menu", "Install pfSense"),
        ("copyright", "Copyright 2014"),
        ("console", "Console type"),
    ]
    for name, marker in pairs:
        if marker in plain:
            return name
    return None


def run_action(state: str, buf: str, s: socket.socket) -> tuple[str, str]:
    """Execute the key sequence for `state`; return (next_state, repaint)."""
    if state == "console":
        out = send(s, b"\r", "accept vt100 / boot", settle=3.0)
        return "copyright", out
    if state == "copyright":
        out = send(s, b"\r", "accept copyright", settle=4.0)
        return "menu", out
    if state == "menu":
        if focus_is(buf, "nstall"):
            out = send(s, b"\r", "select Install (focused)", settle=3.0)
        else:
            out = send(s, b"I", "hotkey Install", settle=3.0)
        return "partition", out
    if state == "partition":
        out = send(s, b"\r", "select Auto (ZFS)", settle=3.0)
        return "zfs", out
    if state == "zfs":
        # T only FOCUSES the Pool Type/Disks row (its footer help appears);
        # a following Enter is what OPENS the "Select Virtual Device type"
        # dialog (proven empirically, v8). Two sends, same state.
        out = send(s, b"T", "focus Pool Type/Disks row (hotkey)", settle=1.5)
        out = send(s, b"\r", "open device-type dialog", settle=2.0)
        return "pool", out
    if state == "pool":
        if "Select Virtual Device type" in strip_ansi(buf):
            # Dialog open: "stripe" (the default, single-disk option) is
            # already focused — plain Enter selects it and proceeds to the
            # disk checklist (matches the old proven install_pfsense.py).
            # Do NOT try hotkeys here: on the ZFS form the same key would
            # hit Swap Size.
            out = send(s, b"\r", "select stripe (default)", settle=2.0)
            return "disks", out
        # Some paths skip the dialog and land straight on the disk
        # checklist (da0 in buffer) — nothing to do here, proceed.
        log("device-type dialog skipped; already on disk checklist")
        return "disks", buf
    if state == "disks":
        plain = strip_ansi(buf)
        has_ada = "ada0" in plain
        log(f"disk dialog contains ada0 (memstick): {has_ada}")
        if has_ada:
            # the memstick never appears, but guard against it anyway
            rows = buf.split("\n")
            focus_row = None
            target_row = None
            for i, ln in enumerate(rows):
                if "\x1b[7m" in ln and focus_row is None:
                    focus_row = i
                if re.search(r"(^|\s)da0(\s|$)", strip_ansi(ln)):
                    target_row = i
            if focus_row is None or target_row is None:
                raise SystemExit(f"cannot locate da0/focus in disk dialog. Tail:\n{buf[-3000:]}")
            raise SystemExit("ada0 in disk dialog — refusing to mark blindly; "
                             "drive this step manually")
        # Let the checklist finish rendering before pressing keys: a space
        # sent during the opening repaint is dropped (v8 lesson — da0 stayed
        # unchecked and OK led straight to the "ZFS setup failed" Abort).
        buf += drain(s, 1.5)
        for attempt in range(1, 4):
            out = send(s, b" ", f"mark da0 (attempt {attempt})", settle=2.0)
            buf += out
            checked = checked_rows(buf)
            log(f"checked rows: {checked}")
            if len(checked) == 1 and re.search(r"(^|\s)da0(\s|$)", checked[0]):
                break
        else:
            raise SystemExit(f"da0 not checked after 3 attempts. Tail:\n{buf[-3000:]}")
        out = send(s, b"\r", "OK disk selection", settle=3.0)
        return "zfs2", out
    if state == "zfs2":
        # After the disk dialog, focus is on the "T Pool Type/Disks" row.
        # Move UP one row to the ">>> Install — Proceed with Installation"
        # row. MUST use the APPLICATION-MODE up-arrow \x1bOA: the serial
        # console is in application cursor mode (\x1b[?1h), so the ANSI
        # form \x1b[A is read as ESC + "[A" -> ESC cancels the form and
        # the installer aborts with "ZFS setup failed" (v9 lesson). \x1bOA
        # is the form's own up-arrow (proven empirically, v10).
        buf = send(s, b"\x1bOA", "up to Install row (app-mode)", settle=1.5)
        if "proceed with installation" not in strip_ansi(buf).lower():
            raise SystemExit(
                f"Install row not focused after \\x1bOA. Tail:\n{buf[-3000:]}"
            )
        log("Install row focused (footer: Proceed with Installation)")
        # Activating Install opens the "Last Chance!" confirmation
        # ("destroy the current contents of... da0"). Enter alone hits NO
        # (default) and returns to the form — answer YES via the Y hotkey.
        buf = send(s, b"\r", "activate Install (Last Chance prompt)", settle=3.0)
        if "last chance" not in strip_ansi(buf).lower():
            raise SystemExit(
                f"Last Chance confirmation not seen. Tail:\n{buf[-3000:]}"
            )
        log("Last Chance confirmation seen — answering YES")
        out = send(s, b"Y", "confirm YES (start install)", settle=4.0)
        return "install", out
    if state == "abort":
        # An install step aborted (e.g. ZFS pool creation with no disks).
        # The Abort dialog offers Restart / Exit; Restart returns to the
        # partition dialog so the whole flow can be re-driven.
        log("Abort dialog seen — pressing Restart to return to partitioning")
        out = send(s, ABORT_RESTART_KEY, "restart installer", settle=3.0)
        return "partition", out
    raise SystemExit(f"unknown state {state}")


def drive_dialogs(s: socket.socket) -> tuple[str, str]:
    """Run the dialog state machine until 'install' is reached (or the
    installer aborts and is restarted). Returns the state that follows the
    dialog loop ('install' normally)."""
    state = "console"
    buf = ""
    while state != "install":
        try:
            buf = wait_for(s, NEEDLES[state], TIMEOUTS[state], state, seed=buf)
        except SystemExit:
            if state != "console":
                raise
            # late attach: serial output before our connection is lost, so
            # nudge with \r and classify where the repaint lands us
            out = send(s, b"\r", "nudge", settle=2.0)
            st = classify(strip_ansi(out))
            log(f"late attach: nudge landed at state {st!r}")
            if st is None or STATES.index(st) <= STATES.index("console"):
                raise
            state, buf = run_action(st, out, s)
            continue
        state, buf = run_action(state, buf, s)
    return state, buf


def run_install(s: socket.socket) -> tuple[str, str]:
    """Watch the long install; return the next state ('install' on success,
    'partition' if the installer aborts and must be re-driven)."""
    log("install running...")
    end = time.time() + 40 * 60
    last = ""
    while time.time() < end:
        chunk = drain(s, 5.0)
        if not chunk:
            time.sleep(2)
            continue
        plain = strip_ansi(chunk)
        if ABORT_MARKER in plain:
            log("Abort dialog seen during install — pressing Restart")
            send(s, ABORT_RESTART_KEY, "restart installer", settle=3.0)
            return "partition", chunk
        if "%" in plain or "Install" in plain or "extract" in plain.lower():
            tail = plain.strip().replace("\n", " | ")[-200:]
            if tail != last:
                log(f"progress: {tail}")
                last = tail
        if any(k in plain.lower() for k in ("installation completed", "press enter to reboot",
                                            "installation finished", "reboot the system")):
            log("install completion marker seen")
            return "install", chunk
    raise SystemExit("install did not complete within 40 min")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", default="/var/run/qemu-server/300.serial0")
    args = ap.parse_args()

    s = connect(args.socket)

    # The installer can abort mid-way (e.g. a failed ZFS step) and offer
    # Restart. run_install dismisses it (R) and returns 'partition'; the
    # next drive_dialogs pass re-drives from there. The Abort dialog seen
    # on late attach is handled inside drive_dialogs via classify 'abort'.
    while True:
        state, buf = drive_dialogs(s)
        state, buf = run_install(s)
        if state == "install":
            break
        log("install aborted — re-driving dialogs from partition")

    # ---- state: reboot + pfSense console -----------------------------------
    send(s, b"\r", "ack completion/reboot", settle=2.0)
    log("waiting for reboot and pfSense console menu...")
    buf = wait_for(s, ["Enter an option", "option:", "Welcome to pfSense"], 8 * 60, "pfSense console menu")
    log("DONE: pfSense console is up")
    log("last 800 chars:\n" + strip_ansi(buf)[-800:])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        log(f"FAILED: {e}")
        raise
