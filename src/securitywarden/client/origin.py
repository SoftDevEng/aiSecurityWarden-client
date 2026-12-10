"""What started this client: a few program names, its parent first, for the person approving its session.

``["hermes gateway", "systemd"]`` for an MCP server Hermes started, ``["python -c", "bash", "hermes gateway"]``
when an agent's own code started it. Names only: a program's file name, a script's file name and at most one
plain sub-command word. No paths, no other arguments, nothing that could hold a secret. The machine reports it,
so it can't be verified; it helps a person notice a request they didn't expect. Never raises.

``caller()`` (0.7.24) says which program is signing in (``swctl export``, ``sw-mcp serve``, or ``hermes plugin`` when
the Hermes plugin runs swctl), the Hermes profile and the local user; ``boot()`` when the machine last started, so the
server can log a restart. Both are names and numbers only, sent with the sign-in and logged in the activity log.
``SW_SEND_ORIGIN=0`` turns all of it off.
"""
from __future__ import annotations

import os
import re
import sys
import time
from typing import Any, Callable

MAX_DEPTH = 3
_WORD = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,30}$")
_INTERPRETERS = re.compile(r"^(python[0-9.]*|pythonw|py|node|nodejs|bun|deno|ruby|perl|php|bash|sh|dash|zsh|fish|"
                           r"pwsh|powershell|cmd|uv|uvx|npx|pipx)$", re.IGNORECASE)
_SHELLS = re.compile(r"^(bash|sh|dash|zsh|fish)$", re.IGNORECASE)
_INLINE = {"-c", "-e", "--eval", "-command", "/c", "/k"}


def _base(path: str) -> str:
    name = re.split(r"[\\/]", path.strip())[-1]
    return re.sub(r"\.(exe|cmd|bat|com)$", "", name, flags=re.IGNORECASE)[:40]


def label(argv: list[str]) -> str:
    """One process, as a short name: "hermes gateway", "python -c", "python -m pkg", "bash", "Claude"."""
    argv = [a for a in argv if a]
    if not argv:
        return ""
    exe = _base(argv[0])
    rest = argv[1:]
    if _INTERPRETERS.match(exe):
        for i, a in enumerate(rest):
            low = a.lower()
            if low in _INLINE or (_SHELLS.match(exe) and re.match(r"^-[a-z]*c[a-z]*$", a)):
                return f"{exe} -c" if a.startswith("-") and low not in _INLINE else f"{exe} {a}"
            if low == "-m" and i + 1 < len(rest):
                return f"{exe} -m {_base(rest[i + 1])}"
            if a.startswith("-"):
                continue
            if any(ch.isspace() for ch in a):      # inline code, not a script file
                return exe
            script = _base(a)
            sub = rest[i + 1] if i + 1 < len(rest) else ""
            return f"{script} {sub}" if _WORD.match(sub) else script
        return exe
    sub = rest[0] if rest else ""
    return f"{exe} {sub}" if _WORD.match(sub) and not sub.startswith("-") else exe


def _linux(pid: int) -> tuple[int, list[str]] | None:
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            stat = f.read().decode("utf-8", "replace")
        ppid = int(stat[stat.rindex(")") + 2:].split()[1])
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            argv = f.read().decode("utf-8", "replace").split("\0")
        if not any(argv):
            argv = [stat[stat.index("(") + 1:stat.rindex(")")]]
        return ppid, argv
    except (OSError, ValueError, IndexError):
        return None


def _psutil(pid: int) -> tuple[int, list[str]] | None:
    try:
        import psutil  # type: ignore[import-not-found]
        p = psutil.Process(pid)
        try:
            argv = p.cmdline()
        except Exception:  # noqa: BLE001 - access denied: the name will do
            argv = []
        return p.ppid(), argv or [p.name()]
    except Exception:  # noqa: BLE001 - not installed, or the process is gone
        return None


def _windows_table() -> dict[int, tuple[int, str]]:
    """pid -> (parent pid, program file name), from a Toolhelp snapshot (no arguments)."""
    import ctypes
    from ctypes import wintypes

    class Entry(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                    ("szExeFile", ctypes.c_wchar * 260)]
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    out: dict[int, tuple[int, str]] = {}
    if not snap or snap == wintypes.HANDLE(-1).value:
        return out
    try:
        e = Entry()
        e.dwSize = ctypes.sizeof(Entry)
        ok = k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            out[e.th32ProcessID] = (e.th32ParentProcessID, e.szExeFile)
            ok = k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        k32.CloseHandle(snap)
    return out


def ancestry(pid: int | None = None, *, lookup: Callable[[int], tuple[int, list[str]] | None] | None = None,
             depth: int = MAX_DEPTH) -> list[str]:
    """Labels of this process's parent, grandparent... (``depth`` of them), parent first."""
    try:
        pid = os.getppid() if pid is None else pid
        if lookup is None:
            if sys.platform.startswith("linux"):
                lookup = (lambda p: _linux(p) or _psutil(p))
            elif sys.platform == "win32":
                table = _windows_table()
                lookup = (lambda p: (table[p][0], [table[p][1]]) if p in table else _psutil(p))
            else:
                lookup = _psutil
        out: list[str] = []
        seen: set[int] = set()
        while pid and pid not in seen and len(out) < depth:
            seen.add(pid)
            found = lookup(pid)
            if not found:
                break
            ppid, argv = found
            name = label(argv)
            if name:
                out.append(name)
            if pid == 1:
                break
            pid = ppid
        return out
    except Exception:  # noqa: BLE001 - this is a courtesy for the approver; never stop a client over it
        return []


_cached: list[str] | None = None


def origin() -> list[str]:
    """This process's ancestry, worked out once."""
    global _cached
    if _cached is None:
        _cached = [] if os.environ.get("SW_SEND_ORIGIN", "1") == "0" else ancestry()
    return _cached


# -- who is signing in, and since when the machine is up (0.7.24) -----------------------------------------------------

_NAME = re.compile(r"[^A-Za-z0-9_.@ -]")
_BOOT_ID = re.compile(r"^[0-9a-f-]{8,40}$")


def _clean(v: Any, n: int = 40) -> str:
    return _NAME.sub("", str(v or "")).strip()[:n]


def hermes_profile(env: dict[str, str] | None = None) -> str:
    """The Hermes profile this runs under: set by the plugin, or from ``HERMES_HOME`` (``.../profiles/<name>``,
    otherwise "default"); "" outside Hermes."""
    env = os.environ if env is None else env
    if env.get("SW_HERMES_PROFILE"):
        return _clean(env["SW_HERMES_PROFILE"])
    home = env.get("HERMES_HOME", "")
    if not home:
        return ""
    parts = re.split(r"[\\/]+", home.rstrip("\\/"))
    return _clean(parts[-1]) if len(parts) >= 2 and parts[-2] == "profiles" else "default"


def caller(argv: list[str] | None = None, env: dict[str, str] | None = None) -> dict[str, str]:
    """``{"program", "profile", "user"}``, empty values left out."""
    env = os.environ if env is None else env
    try:
        program = _clean(env.get("SW_CALLER")) or _clean(label(list(sys.argv if argv is None else argv)))
        try:
            import getpass
            user = _clean(getpass.getuser())
        except Exception:  # noqa: BLE001 - no user name (a container with an unknown uid)
            user = ""
        out = {"program": program, "profile": hermes_profile(env), "user": user}
        return {k: v for k, v in out.items() if v}
    except Exception:  # noqa: BLE001 - a courtesy; never stop a client over it
        return {}


def _boot_linux() -> dict[str, Any] | None:
    try:
        with open("/proc/stat", encoding="ascii", errors="replace") as f:
            t = next(int(line.split()[1]) for line in f if line.startswith("btime "))
    except (OSError, ValueError, StopIteration, IndexError):
        return None
    out: dict[str, Any] = {"t": t}
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
            bid = f.read().strip().lower()
        if _BOOT_ID.match(bid):
            out["id"] = bid
    except OSError:
        pass
    return out


def _boot_windows() -> dict[str, Any] | None:
    import ctypes
    k32 = ctypes.WinDLL("kernel32")
    k32.GetTickCount64.restype = ctypes.c_ulonglong
    return {"t": int(time.time() - k32.GetTickCount64() / 1000)}


def _boot_mac() -> dict[str, Any] | None:
    import subprocess
    out = subprocess.run(["sysctl", "-n", "kern.boottime"], capture_output=True, text=True, timeout=3).stdout
    m = re.search(r"sec\s*=\s*(\d+)", out)
    return {"t": int(m.group(1))} if m else None


def boot() -> dict[str, Any]:
    """When the machine last started: ``{"t": unix seconds, "id": "..."}`` (Linux also gives a boot id, which
    changes with every start); ``{}`` if it can't tell. Windows and macOS times can be a second or two off."""
    try:
        if sys.platform.startswith("linux"):
            found = _boot_linux()
        elif sys.platform == "win32":
            found = _boot_windows()
        elif sys.platform == "darwin":
            found = _boot_mac()
        else:
            found = None
        if found and 946684800 <= found["t"] <= time.time() + 60:
            return found
    except Exception:  # noqa: BLE001
        pass
    return {}


def sign_in_details() -> dict[str, Any]:
    """What a machine token sends with its sign-in besides the proof: ``origin``, ``caller`` and ``boot``."""
    if os.environ.get("SW_SEND_ORIGIN", "1") == "0":
        return {}
    out: dict[str, Any] = {}
    if names := origin():
        out["origin"] = names
    if who := caller():
        out["caller"] = who
    if up := boot():
        out["boot"] = up
    return out
