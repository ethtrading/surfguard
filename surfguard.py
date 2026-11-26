#!/usr/bin/env python3
"""SurfGuard: WireGuard endpoint auto-recovery GUI for Linux, macOS and Windows.

Features:
- Connect/disconnect by location via wg-quick (Linux/macOS) or wireguard.exe (Windows)
- Keep the tunnel up: fast re-up of the last good endpoint, then a cursor that
  walks the subnet across retries instead of restarting at the same address
- Periodically refresh endpoint candidates in background
- Allow manual update of subnet (a.b.c) and private key
"""

from __future__ import annotations

import base64
import json
import logging
import os
import platform
import re
import socket
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from queue import Empty, Queue

import ping3
try:
    from icmplib import multiping
except ImportError:  # pragma: no cover - optional dependency fallback
    multiping = None
from dataclasses import dataclass
from pathlib import Path
from tkinter import BOTH, END, LEFT, RIGHT, TOP, W, X, Entry, Frame, Label, StringVar, Tk, messagebox, ttk


def _bundle_resource_dir() -> Path | None:
    """Resources directory inside a packaged app, if this process is one."""
    if not getattr(sys, "frozen", False):
        return None
    exe_dir = Path(sys.executable).resolve().parent
    resources = exe_dir.parent / "Resources"
    if resources.is_dir():
        return resources
    return exe_dir


def _elevated_user_home() -> Path | None:
    """Home of the person who launched the app, when this process is root.

    pkexec sets PKEXEC_UID and sudo sets SUDO_UID. A packaged app has to run
    as root to create the tunnel, but the private key and scan results belong
    in that person's account, not in /root.
    """
    for key in ("PKEXEC_UID", "SUDO_UID"):
        uid_text = os.environ.get(key, "")
        if not uid_text or uid_text == "0":
            continue
        try:
            import pwd
            entry = pwd.getpwuid(int(uid_text))
        except (ImportError, KeyError, ValueError, OSError):
            continue
        if entry.pw_dir:
            return Path(entry.pw_dir)
    return None


def _frozen_data_dir() -> Path:
    """Writable config/state directory for a packaged app.

    The app bundle itself is not a place to store the private key or scan
    results: it may be read-only, and replacing the app must not wipe them.
    Platform is read here directly because this can run while the module is
    still importing, before the IS_MAC flag exists.
    """
    override = os.environ.get("SURFGUARD_HOME")
    if override:
        return Path(override)
    home = _elevated_user_home() or Path.home()
    system = platform.system().lower()
    if system == "darwin":
        return home / "Library" / "Application Support" / "SurfGuard"
    if system == "windows":
        base = os.environ.get("LOCALAPPDATA") or str(home)
        return Path(base) / "SurfGuard"
    return home / ".local" / "share" / "surfguard"


def _seed_bundled_confs(app_dir: Path) -> None:
    """Copy factory configs into the data directory the first time."""
    resources = _bundle_resource_dir()
    if resources is None:
        return
    source = resources / "confs"
    if not source.is_dir():
        return
    dest = app_dir / "confs"
    dest.mkdir(parents=True, exist_ok=True)
    for conf in source.glob("*.conf"):
        target = dest / conf.name
        if not target.exists():
            target.write_bytes(conf.read_bytes())
    key = source / "private_key.txt"
    target_key = dest / "private_key.txt"
    if key.is_file() and not target_key.exists():
        target_key.write_bytes(key.read_bytes())
        try:
            os.chmod(target_key, 0o600)
        except OSError:
            pass


def _resolve_app_dir() -> Path:
    if getattr(sys, "frozen", False):
        app_dir = _frozen_data_dir()
        app_dir.mkdir(parents=True, exist_ok=True)
        _seed_bundled_confs(app_dir)
        return app_dir
    return Path(__file__).resolve().parent


APP_DIR = _resolve_app_dir()
CONFS_DIR = APP_DIR / "confs"
GEN_DIR = APP_DIR / "generated"
DATA_DIR = APP_DIR / "data"
STATE_FILE = DATA_DIR / "state.json"
PRIVATE_KEY_FILE = CONFS_DIR / "private_key.txt"
LOG_FILE = DATA_DIR / "surfguard.log"

# Supervisor cadence. The link is re-checked often; a failed restore retries
# on a short backoff instead of sleeping for a full minute.
CHECK_INTERVAL_SECONDS = 5
RETRY_BASE_SECONDS = 2.0
RETRY_CAP_SECONDS = 15.0
PERIODIC_REFRESH_SECONDS = 1800
PING_TARGET = "1.1.1.1"
# A handshake older than this is treated as dead. Keepalive is 25s, so 75s
# is about two missed keepalives plus margin — well inside WireGuard's 180s
# reject-after-time, so we bounce before the session is fully gone.
HANDSHAKE_STALE_SECONDS = 75
HANDSHAKE_MAX_AGE_SECONDS = 180
HANDSHAKE_PROBE_WAIT_SECONDS = 4
CONNECT_HANDSHAKE_WAIT_SECONDS = 5
PROBE_INTERFACE_SUFFIX = "-probe"
KEEPALIVE_SECONDS = 25
# How many new addresses to handshake-probe per recovery pass. The cursor
# advances, so later passes cover the rest of the subnet.
RECOVERY_PROBES_PER_PASS = 6
# TCP connect proves the tunnel actually forwards traffic. ICMP is not used:
# many endpoints (and some paths) drop ping while HTTPS works, which used to
# mark a healthy tunnel as dead and tear it down.
EGRESS_TARGETS = (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443))
EGRESS_TIMEOUT_SECONDS = 1.5

# Scan scheduling: each location is scanned within a bounded per-pass budget.
# If a location exceeds its budget it is skipped and retried after the other
# locations, so one stuck location can never block the rest of the list.
SCAN_LOCATION_BUDGET_SECONDS = 60   # max wall-clock per location per pass
SCAN_MAX_ROUNDS = 3                 # passes through the deferred queue

# Speed test — download payload size (adjustable). 3 MB keeps the test quick
# while still giving a stable average; raise it for longer/lower-variance runs.
SPEED_TEST_BYTES = 3 * 1024 * 1024
SPEED_TEST_URL = f"https://speed.cloudflare.com/__down?bytes={SPEED_TEST_BYTES}"
SPEED_TEST_MAX_SECONDS = 15

IS_WINDOWS = platform.system().lower() == "windows"
IS_MAC = platform.system().lower() == "darwin"
IS_LINUX = platform.system().lower() == "linux"

LOCATION_ORDER = [
    "jp-tok", "hk-hkg", "sg-sng", "tw-tai",
    "de-ber", "ca-tor", "us-lax", "uk-man",
]


def windows_service_is_running(query_output: str) -> bool:
    """True when ``sc query`` reports SERVICE_RUNNING (state 4).

    The numeric state is the same on every Windows language. A stopped tunnel
    service still exists, and treating that as "up" made an idle service look
    healthy whenever the open internet answered.
    """
    return re.search(r"(?im)^\s*STATE\s*:\s*4\b", query_output) is not None


def windows_tunnel_names(registry_output: str) -> list[str]:
    """Tunnel names from ``reg query ... /f WireGuardTunnel$ /k``.

    Subkeys such as ``WireGuardTunnel$jp-tok\\Parameters`` count as the same
    tunnel. ``sc query`` is not used here: it stops after a fixed buffer and
    can omit tunnels on a machine with many services.
    """
    prefix = "WireGuardTunnel$"
    names: list[str] = []
    for line in registry_output.splitlines():
        idx = line.rfind(prefix)
        if idx < 0:
            continue
        name = line[idx + len(prefix):].split("\\", 1)[0].strip()
        if name and name not in names:
            names.append(name)
    return names


def _ping_summary_rtt_ms(output: str) -> float | None:
    """Parse an RTT from ``ping`` output. None when the locale's wording differs."""
    match = re.search(r"average\s*=\s*([0-9.]+)\s*ms", output, re.IGNORECASE)
    if match:
        return float(match.group(1))
    match = re.search(r"time[=<]([0-9.]+)\s*ms", output, re.IGNORECASE)
    if match:
        return float(match.group(1))
    return None


def _hidden_run_kwargs() -> dict:
    """Keep ``ping`` and ``sc`` from opening a console on a windowed build."""
    if not IS_WINDOWS:
        return {}
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    return {
        "creationflags": subprocess.CREATE_NO_WINDOW,
        "startupinfo": startup,
    }


def _windows_wireguard_exe() -> Path | None:
    """Installed ``wireguard.exe``, wherever this Windows machine put it.

    A 32-bit process sees ``ProgramFiles`` as ``Program Files (x86)``, so the
    64-bit install directory is checked first. The official MSI installs there.
    """
    if not IS_WINDOWS:
        return None
    candidates: list[Path] = []
    for env_name, default in (
        ("ProgramW6432", r"C:\Program Files"),
        ("ProgramFiles", r"C:\Program Files"),
        ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ):
        root = os.environ.get(env_name) or default
        candidates.append(Path(root) / "WireGuard" / "wireguard.exe")
    resources = _bundle_resource_dir()
    if resources is not None:
        candidates.append(resources / "wireguard" / "wireguard.exe")
    found = shutil.which("wireguard")
    if found:
        candidates.append(Path(found))
    seen: set[str] = set()
    for path in candidates:
        key = str(path).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            if path.is_file():
                return path
        except OSError:
            continue
    return None


def _windows_tool(name: str) -> str:
    """Absolute path of ``wireguard.exe`` or ``wg.exe``, or a bare command name."""
    exe = _windows_wireguard_exe()
    if exe is None:
        return "wg" if name in ("wg", "wg.exe") else "wireguard"
    if name in ("wireguard", "wireguard.exe"):
        return str(exe)
    wg = exe.parent / "wg.exe"
    if wg.is_file():
        return str(wg)
    return "wg"


def _relaunch_windows_elevated() -> bool:
    """Ask Windows to start the packaged app as Administrator.

    Returns True when a new elevated process was launched and this process
    should exit. Cancelling the prompt returns False so the window can explain
    why the tunnel cannot be changed. The packaged startup check does not prompt.
    """
    if not IS_WINDOWS or not getattr(sys, "frozen", False):
        return False
    if os.environ.get("SURFGUARD_SELFTEST") == "1":
        return False
    try:
        import ctypes
        if ctypes.windll.shell32.IsUserAnAdmin():
            return False
        shell = ctypes.windll.shell32.ShellExecuteW
        shell.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_int,
        ]
        shell.restype = ctypes.c_void_p
        params = subprocess.list2cmdline(sys.argv[1:])
        rc = shell(
            None,
            "runas",
            sys.executable,
            params,
            str(Path(sys.executable).resolve().parent),
            1,
        )
    except Exception:
        return False
    return int(rc or 0) > 32


def _root_required_text() -> str:
    """How to relaunch so WireGuard is allowed to create a tunnel."""
    if IS_WINDOWS and getattr(sys, "frozen", False):
        return (
            "WireGuard commands require Administrator permission.\n"
            "Start SurfGuard again and choose Yes when Windows asks."
        )
    if IS_WINDOWS:
        return (
            "WireGuard commands require Administrator rights.\n"
            "Right-click surfguard.bat and choose 'Run as administrator'."
        )
    if IS_LINUX and getattr(sys, "frozen", False):
        return (
            "WireGuard commands require an administrator password.\n"
            "Open SurfGuard from the application menu so it can ask for permission."
        )
    return (
        "WireGuard commands require root. Run app with sudo.\n"
        "Example: sudo python3 surfguard.py"
    )


def _augment_path() -> None:
    """Put Homebrew and other common prefixes on PATH.

    A macOS .app or an elevated launch gets a minimal PATH that does not
    include /opt/homebrew/bin, so `wg-quick` would otherwise be "not found"
    even when WireGuard tools are installed.
    """
    extras = [
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
    ]
    # Packaged builds carry wg and wg-quick next to the app (and wireguard-go
    # on macOS) so a minimal PATH can still bring a tunnel up.
    resources = _bundle_resource_dir()
    if resources is not None:
        bundled = resources / "wireguard"
        if bundled.is_dir():
            extras.insert(0, str(bundled))
    parts = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    for extra in reversed(extras):
        if extra not in parts and os.path.isdir(extra):
            parts.insert(0, extra)
    os.environ["PATH"] = os.pathsep.join(parts)


_augment_path()


def classify_link(
    *,
    interface_up: bool,
    handshake_age: int | None,
    handshake_known: bool,
    egress_ok: bool,
    stale_after: int,
    egress_failures: int,
) -> str:
    """Classify the tunnel as up, stale, degraded, or down.

    Open-internet access is not proof the VPN is up. Callers only pass
    egress results when the WireGuard interface itself is present, so a
    tunnel that has disappeared cannot look healthy just because the normal
    network path still answers.
    """
    if not interface_up:
        return "down"
    if handshake_known and (handshake_age is None or handshake_age > stale_after):
        return "stale"
    if not egress_ok and egress_failures >= 2:
        return "degraded"
    return "up"


def retry_delay(attempt: int, *, base: float = RETRY_BASE_SECONDS, cap: float = RETRY_CAP_SECONDS) -> float:
    """Backoff for a failed restore. Caps quickly so a dead link is not left idle."""
    if attempt < 1:
        attempt = 1
    return min(cap, base * (2 ** (attempt - 1)))


def probe_window(
    cursor: int,
    count: int,
    *,
    start: int = 2,
    end: int = 255,
    skip: int | None = None,
) -> tuple[list[int], int]:
    """Next `count` host octets starting at `cursor`, wrapping through start..end.

    The second value is the cursor the following pass should resume from, so
    a short budget still walks the whole subnet instead of retrying the same
    handful of addresses forever.
    """
    if count <= 0:
        return [], cursor
    span = end - start + 1
    if span <= 0:
        return [], cursor
    if cursor < start or cursor > end:
        cursor = start
    chosen: list[int] = []
    x = cursor
    seen = 0
    while len(chosen) < count and seen < span:
        if skip is None or x != skip:
            chosen.append(x)
        x = start if x >= end else x + 1
        seen += 1
    return chosen, x

# ── Button/state colors ─────────────────────────────────────────────────────
# One hue per semantic state so the UI reads consistently on every OS, all with
# white text (each background is ≥ 4.5:1 contrast against #ffffff, WCAG AA).
BTN_CONNECTED_BG = "#15803d"   # green  — VPN active
BTN_READY_BG     = "#1d4ed8"   # blue   — endpoint found, ready to connect
BTN_SCANNING_BG  = "#b45309"   # amber  — endpoint probe in progress
BTN_NOTFOUND_BG  = "#b91c1c"   # red    — no working endpoint
BTN_HOVER_BG     = "#7c3aed"   # purple — mouse-over (theme accent)
BTN_TEXT_FG      = "#ffffff"   # all button text


@dataclass
class LocationConfig:
    name: str
    conf_path: Path
    address: str
    dns: str
    public_key: str
    allowed_ips: str
    endpoint_ip: str
    endpoint_port: int


class SurfGuardApp:
    def __init__(self, root: Tk) -> None:
        self.root = root
        self.root.title("SurfGuard")
        self.root.geometry("1020x440")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")

        GEN_DIR.mkdir(parents=True, exist_ok=True)
        DATA_DIR.mkdir(parents=True, exist_ok=True)

        self._setup_logging()

        self.state = self._load_state()
        self.active_location: str | None = None
        # What the user asked for. Distinct from active_location, which is only
        # set while a tunnel is actually up. The supervisor keeps retrying
        # desired_location until the user disconnects or quits.
        saved_desired = self.state.get("desired_location")
        if not isinstance(saved_desired, str) or not saved_desired:
            saved_desired = self.state.get("active_location")
        self.desired_location: str | None = saved_desired if isinstance(saved_desired, str) and saved_desired else None
        self.link_phase = "down"
        self._connect_gen = 0
        self._egress_failures = 0
        self._recover_cursors: dict[str, int] = {}
        self._last_logged_phase: tuple[str, str] | None = None
        self._last_status: str | None = None
        self.private_key = self._load_private_key()
        self.startup_notice = ""
        self.stop_event = threading.Event()
        # Thread-safety primitives must exist before _load_locations(), which
        # calls _save_state() and therefore _save_state's state_lock.
        # tunnel_lock is an RLock so a bring-up can call helpers that also
        # take it (probe, teardown) without deadlocking.
        self.state_lock = threading.RLock()
        self.tunnel_lock = threading.RLock()
        self.bulk_scan_lock = threading.Lock()
        self._scan_jobs = 0
        self._scan_jobs_lock = threading.Lock()
        self.scan_now_button = None
        self.ui_queue = Queue()
        self.refresh_lock = threading.Lock()
        self.refresh_pending = False
        self.restore_done = threading.Event()
        self.locations = self._load_locations()
        if self.desired_location not in self.locations:
            self.desired_location = None

        self.status_var = StringVar(value="Ready")
        self.key_var = StringVar(value=self.private_key)
        self.protection_var = StringVar(value="DISCONNECTED \u2014 UNPROTECTED")

        self.location_buttons: dict[str, ttk.Button] = {}
        self.location_labels: dict[str, Label] = {}
        self.speed_labels: dict[str, Label] = {}
        self.subnet_entries: dict[str, Entry] = {}
        self.default_button_bg = ""
        self.scanning_locations: set[str] = set()
        self.speed_testing = False
        self.scan_reasons: dict[str, str] = {}

        self._build_ui()
        self.root.after(40, self._drain_ui_queue)

        # Mark all locations as scanning and refresh UI before threads start.
        # The location the user wants connected is owned by the supervisor, so
        # it is not shown as a blocking scan.
        for name in self._ordered_names():
            if name != self.desired_location:
                self.scanning_locations.add(name)
        if self.desired_location:
            self.link_phase = "connecting"
        self._refresh_ui()

        # Restore first, then scan other locations. The scan waits until the
        # restore attempt has finished so it cannot steal the session.
        threading.Thread(target=self._initial_restore, name="surfguard-restore", daemon=True).start()
        threading.Thread(target=self._startup_scan_all, name="surfguard-scan", daemon=True).start()
        threading.Thread(target=self._connection_supervisor_loop, name="surfguard-link", daemon=True).start()
        threading.Thread(target=self._periodic_refresh_loop, name="surfguard-refresh", daemon=True).start()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        if IS_WINDOWS and getattr(sys, "frozen", False) and not self._is_root():
            self.startup_notice = (
                "Administrator permission was not granted, so SurfGuard cannot change the tunnel. "
                "Close the app, start it again, and choose Yes."
            )
        if self.private_key and not self._is_valid_private_key(self.private_key):
            key_notice = "Warning: private_key.txt is not a valid WireGuard key; scans may fail."
            self.startup_notice = (self.startup_notice + " " if self.startup_notice else "") + key_notice
        if self.startup_notice:
            self._set_status(self.startup_notice)
        else:
            self._set_status("Running. No connection yet.")

    def _setup_logging(self) -> None:
        # Keep recent history across launches so a stuck session can be
        # diagnosed after a restart. Trim from the front once the file is large.
        try:
            if LOG_FILE.exists() and LOG_FILE.stat().st_size > 1_500_000:
                tail = LOG_FILE.read_bytes()[-400_000:]
                LOG_FILE.write_bytes(tail)
        except OSError:
            pass
        logging.basicConfig(
            filename=LOG_FILE,
            filemode="a",
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s",
        )
        logging.info("---- session start ----")

    def _on_main_thread(self) -> bool:
        return threading.current_thread() is threading.main_thread()

    def _post_ui(self, fn, *args) -> None:
        """Run a callable on the Tk main thread (thread-safe)."""
        self.ui_queue.put((fn, args))

    def _drain_ui_queue(self) -> None:
        try:
            while True:
                fn, args = self.ui_queue.get_nowait()
                try:
                    fn(*args)
                except Exception:  # pragma: no cover - defensive
                    logging.exception("UI callback error")
        except Empty:
            pass
        try:
            self.root.after(40, self._drain_ui_queue)
        except Exception:  # pragma: no cover - window may be closing
            pass

    def _schedule_refresh(self) -> None:
        """Coalesce concurrent _refresh_ui() requests into a single UI update."""
        with self.refresh_lock:
            if self.refresh_pending:
                return
            self.refresh_pending = True
        self._post_ui(self._refresh_ui)

    def _set_status(self, text: str) -> None:
        # The supervisor repeats "VPN healthy" every few seconds. Log transitions
        # only, so a real failure is easy to find in the log.
        if text != self._last_status:
            logging.info(text)
            self._last_status = text
        if self._on_main_thread():
            self.status_var.set(text)
        else:
            self._post_ui(self.status_var.set, text)

    def _load_state(self) -> dict:
        if STATE_FILE.exists():
            try:
                data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                # Guard against a file that is valid JSON but not an object
                # (e.g. [], null, "text") which would crash the app downstream.
                if isinstance(data, dict):
                    if not isinstance(data.get("locations"), dict):
                        data["locations"] = {}
                    data.setdefault("active_location", None)
                    # Speed results are session-only: drop any persisted
                    # measurements so the UI starts clean and only shows values
                    # after a fresh speed test is run in this session.
                    for loc_state in data["locations"].values():
                        if isinstance(loc_state, dict):
                            loc_state.pop("download_mbps", None)
                    return data
            except (json.JSONDecodeError, OSError, UnicodeDecodeError):
                pass
        return {"locations": {}, "active_location": None}

    def _save_state(self) -> None:
        with self.state_lock:
            self.state["active_location"] = self.active_location
            self.state["desired_location"] = self.desired_location
            STATE_FILE.write_text(json.dumps(self.state, indent=2), encoding="utf-8")

    def _load_private_key(self) -> str:
        if not PRIVATE_KEY_FILE.exists():
            return ""
        try:
            return PRIVATE_KEY_FILE.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            logging.warning("Failed to read private key file %s", PRIVATE_KEY_FILE)
            return ""

    def _save_private_key(self, key: str) -> None:
        PRIVATE_KEY_FILE.write_text(key.strip() + "\n", encoding="utf-8")
        if not IS_WINDOWS:
            try:
                os.chmod(PRIVATE_KEY_FILE, 0o600)
            except OSError:
                pass
        self.private_key = key.strip()

    @staticmethod
    def _is_valid_private_key(key: str) -> bool:
        """True when `key` is a plausible WireGuard private key.

        WireGuard private keys are 44-char base64 strings decoding to 32 bytes.
        """
        key = (key or "").strip()
        if len(key) != 44:
            return False
        try:
            raw = base64.b64decode(key, validate=True)
        except Exception:
            return False
        return len(raw) == 32

    def _parse_conf(self, conf_path: Path) -> LocationConfig:
        lines = conf_path.read_text(encoding="utf-8").splitlines()
        values: dict[str, str] = {}

        for line in lines:
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip()

        endpoint = values.get("Endpoint", "")
        if ":" not in endpoint:
            raise ValueError(f"Invalid Endpoint in {conf_path.name}")

        endpoint_ip, endpoint_port = endpoint.rsplit(":", 1)

        return LocationConfig(
            name=conf_path.stem,
            conf_path=conf_path,
            address=values.get("Address", ""),
            dns=values.get("DNS", ""),
            public_key=values.get("PublicKey", ""),
            allowed_ips=values.get("AllowedIPs", "0.0.0.0/0"),
            endpoint_ip=endpoint_ip,
            endpoint_port=int(endpoint_port),
        )

    def _load_locations(self) -> dict[str, LocationConfig]:
        locations: dict[str, LocationConfig] = {}
        for conf in sorted(CONFS_DIR.glob("*.conf")):
            try:
                loc = self._parse_conf(conf)
                locations[loc.name] = loc
                self._ensure_location_state(loc)
            except Exception as exc:  # pragma: no cover - GUI app fallback
                logging.error("Failed to parse %s: %s", conf, exc)

        self._save_state()
        return locations

    def _ensure_location_state(self, loc: LocationConfig) -> None:
        pieces = loc.endpoint_ip.split(".")
        if len(pieces) != 4:
            return

        subnet = ".".join(pieces[:3])
        x = int(pieces[3])

        state_locs = self.state.setdefault("locations", {})
        item = state_locs.setdefault(loc.name, {})

        # The endpoint port always reflects the .conf — there is no UI override.
        item["endpoint_port"] = loc.endpoint_port

        if "subnet" not in item:
            # Fresh location: derive everything from the .conf.
            item["subnet"] = subnet
            item["current_x"] = x
            item["last_known_good_x"] = x
            item["conf_subnet"] = subnet
            return

        # Remember the .conf subnet so we can detect when the user edits a .conf
        # Endpoint. Existing state predates this field, so default to the current
        # conf subnet (meaning "no change detected yet").
        old_conf_subnet = item.get("conf_subnet", subnet)
        item["conf_subnet"] = subnet

        # If the .conf Endpoint subnet changed AND the stored subnet was derived
        # from the old .conf value (rather than a manual user override), adopt
        # the new subnet and reset the discovered endpoint.
        if subnet != old_conf_subnet and item.get("subnet") == old_conf_subnet:
            item["subnet"] = subnet
            item["current_x"] = x
            item["last_known_good_x"] = x

    def _ordered_names(self) -> list[str]:
        """Return location names in the preferred display order, excluding unlisted locations."""
        order = {name: i for i, name in enumerate(LOCATION_ORDER)}
        return sorted(
            (n for n in self.locations if n in order),
            key=lambda n: order[n],
        )

    def _build_ui(self) -> None:
        BG       = "#1e1e2e"
        PANEL    = "#2a2a3e"
        ACCENT   = BTN_HOVER_BG
        BTN_FG   = BTN_TEXT_FG
        BTN_BG   = "#3b3b52"
        LBL_FG   = "#cdd6f4"
        HDR_FG   = "#cba6f7"
        ENTRY_BG = "#313244"
        ENTRY_FG = "#cdd6f4"
        SEP_BG   = "#45475a"
        STATUS_BG = "#181825"

        self.default_button_bg = BTN_BG

        # ── ttk button styles ──────────────────────────────────────────
        # The `clam` theme is drawn by Tk itself on every OS, so button
        # background/foreground colors render identically on macOS/Linux/
        # Windows. (Native aqua buttons ignore `background`, which produced
        # unreadable white-on-white buttons.)
        ttk_style = ttk.Style(self.root)
        ttk_style.theme_use("clam")

        # Generic action buttons (Save, Reload Confs, Scan Now, …).
        ttk_style.configure(
            "Action.TButton",
            background=BTN_BG, foreground=BTN_TEXT_FG,
            font=("Helvetica", 9), padding=(10, 4),
            relief="flat", borderwidth=0, focuscolor=BTN_BG,
        )
        ttk_style.map(
            "Action.TButton",
            background=[
                ("disabled", BTN_SCANNING_BG),
                ("active", BTN_HOVER_BG),
                ("pressed", BTN_HOVER_BG),
            ],
            foreground=[
                ("disabled", BTN_TEXT_FG),
                ("active", BTN_TEXT_FG),
                ("pressed", BTN_TEXT_FG),
            ],
        )

        # Location button state styles (one per semantic state).
        for state_name, bg in (
            ("Connected", BTN_CONNECTED_BG),
            ("Ready",     BTN_READY_BG),
            ("Scanning",  BTN_SCANNING_BG),
            ("Notfound",  BTN_NOTFOUND_BG),
        ):
            style_name = f"{state_name}.Location.TButton"
            ttk_style.configure(
                style_name,
                background=bg, foreground=BTN_TEXT_FG,
                font=("Helvetica", 9, "bold"),
                relief="flat", borderwidth=0, focuscolor=bg,
            )
            ttk_style.map(
                style_name,
                background=[("active", BTN_HOVER_BG)],
                foreground=[("active", BTN_TEXT_FG)],
            )

        # ── Protection banner (top) ───────────────────────────────────
        self.protection_label = Label(
            self.root, textvariable=self.protection_var, anchor=W,
            font=("Helvetica", 11, "bold"), bg=BTN_NOTFOUND_BG, fg=BTN_TEXT_FG,
            padx=10, pady=6,
        )
        self.protection_label.pack(side=TOP, fill=X)

        top = Frame(self.root, bg=BG)
        top.pack(fill=BOTH, expand=True, padx=0, pady=0)

        # ── Left panel: location buttons ──────────────────────────────
        left = Frame(top, bg=PANEL, padx=14, pady=12)
        left.pack(side=LEFT, fill=BOTH, expand=False, padx=(10, 4), pady=10)

        Label(left, text="LOCATIONS", font=("Helvetica", 11, "bold"),
              bg=PANEL, fg=HDR_FG).pack(anchor=W, pady=(0, 8))

        for name in self._ordered_names():
            row = Frame(left, bg=PANEL)
            row.pack(fill=X, pady=3)

            btn = ttk.Button(
                row, text=name.upper(), width=14,
                style="Ready.Location.TButton", cursor="hand2",
                command=lambda n=name: self._toggle_connection(n),
            )
            btn.pack(side=LEFT)
            self.location_buttons[name] = btn

            lbl = Label(row, text="", width=40, anchor=W,
                        font=("Helvetica", 9), bg=PANEL, fg=LBL_FG)
            lbl.pack(side=LEFT, padx=(10, 0))
            self.location_labels[name] = lbl

            speed = Label(row, text="", width=14, anchor=W,
                          font=("Helvetica", 9), bg=PANEL, fg=LBL_FG)
            speed.pack(side=LEFT, padx=(6, 0))
            self.speed_labels[name] = speed

        # ── Right panel: settings ─────────────────────────────────────
        right = Frame(top, bg=PANEL, padx=14, pady=12)
        right.pack(side=LEFT, fill=BOTH, expand=True, padx=(4, 10), pady=10)

        Label(right, text="SETTINGS", font=("Helvetica", 11, "bold"),
              bg=PANEL, fg=HDR_FG).pack(anchor=W, pady=(0, 8))

        # Private key
        key_row = Frame(right, bg=PANEL)
        key_row.pack(fill=X, pady=(0, 4))
        Label(key_row, text="Private key:", width=13, anchor=W,
              font=("Helvetica", 9), bg=PANEL, fg=LBL_FG).pack(side=LEFT)
        Entry(key_row, textvariable=self.key_var, show="*", width=35,
              bg=ENTRY_BG, fg=ENTRY_FG, insertbackground=ENTRY_FG,
              relief="flat", font=("Helvetica", 9)).pack(side=LEFT, fill=X, expand=True)
        ttk.Button(key_row, text="Save", command=self._save_key_action,
                   style="Action.TButton", cursor="hand2").pack(side=LEFT, padx=(6, 0))

        # Separator
        Frame(right, bg=SEP_BG, height=1).pack(fill=X, pady=8)

        Label(right, text="Endpoint subnets (a.b.c)",
              font=("Helvetica", 9, "bold"), bg=PANEL, fg=HDR_FG).pack(anchor=W, pady=(0, 4))

        subnet_grid = Frame(right, bg=PANEL)
        subnet_grid.pack(fill=X)
        names = self._ordered_names()
        cols = 2
        for idx, name in enumerate(names):
            col = idx % cols
            row_num = idx // cols
            cell = Frame(subnet_grid, bg=PANEL)
            cell.grid(row=row_num, column=col, sticky="w", padx=(0, 16), pady=2)
            Label(cell, text=f"{name}:", width=10, anchor=W,
                  font=("Helvetica", 9), bg=PANEL, fg=LBL_FG).pack(side=LEFT)
            entry = Entry(cell, width=16, bg=ENTRY_BG, fg=ENTRY_FG,
                          insertbackground=ENTRY_FG, relief="flat",
                          font=("Helvetica", 9))
            entry.pack(side=LEFT)
            subnet = self.state["locations"][name].get("subnet", "")
            entry.insert(0, subnet)
            self.subnet_entries[name] = entry

        # Separator
        Frame(right, bg=SEP_BG, height=1).pack(fill=X, pady=8)

        # Action buttons — row 1: conf management
        action_row1 = Frame(right, bg=PANEL)
        action_row1.pack(fill=X, pady=(0, 4))
        for txt, cmd in (
            ("Save Subnets",  self._save_subnets_action),
            ("Reload Confs",  self._reload_confs_action),
            ("Scan Now",      self._scan_now_action),
        ):
            btn = ttk.Button(action_row1, text=txt, command=cmd,
                             style="Action.TButton", cursor="hand2")
            btn.pack(side=LEFT, padx=(0, 6))
            if txt == "Scan Now":
                self.scan_now_button = btn

        # Action buttons — row 2: scan / disconnect
        action_row2 = Frame(right, bg=PANEL)
        action_row2.pack(fill=X, pady=(0, 4))
        for txt, cmd in (
            ("Speed Test",      self._speed_test_action),
            ("Check Speed",     self._check_speed_action),
            ("Disconnect All",  self._disconnect_all_action),
        ):
            ttk.Button(action_row2, text=txt, command=cmd,
                       style="Action.TButton", cursor="hand2",
                       ).pack(side=LEFT, padx=(0, 6))

        # Status bar
        status_bar = Label(self.root, textvariable=self.status_var, anchor=W,
                           bg=STATUS_BG, fg="#a6e3a1",
                           font=("Helvetica", 9), padx=10, pady=5)
        status_bar.pack(side=TOP, fill=X)

    def _style_location_button(self, btn: ttk.Button, state: str) -> None:
        """Apply the shared, cross-platform color for a location-button state."""
        style_name = {
            "connected": "Connected.Location.TButton",
            "ready":     "Ready.Location.TButton",
            "scanning":  "Scanning.Location.TButton",
            "notfound":  "Notfound.Location.TButton",
        }[state]
        btn.configure(style=style_name)

    def _refresh_ui(self) -> None:
        if not self._on_main_thread():
            self._schedule_refresh()
            return
        self.refresh_pending = False

        active = self.active_location
        desired = self.desired_location
        phase = self.link_phase
        if phase == "up" and active and active in self.locations:
            self.protection_var.set(f"VPN CONNECTED \u2014 PROTECTED ({active.upper()})")
            self.protection_label.configure(bg=BTN_CONNECTED_BG, fg=BTN_TEXT_FG)
        elif desired and phase in ("connecting", "reconnecting", "degraded"):
            label = "CONNECTING" if phase == "connecting" else "RECONNECTING"
            self.protection_var.set(f"VPN {label} \u2014 {desired.upper()}")
            self.protection_label.configure(bg=BTN_SCANNING_BG, fg=BTN_TEXT_FG)
        else:
            self.protection_var.set("VPN DISCONNECTED \u2014 UNPROTECTED")
            self.protection_label.configure(bg=BTN_NOTFOUND_BG, fg=BTN_TEXT_FG)

        for name in self._ordered_names():
            loc = self.locations[name]
            st = self.state["locations"].get(name, {})
            scanning = name in self.scanning_locations

            if scanning:
                endpoint = f"{st.get('subnet', '?.?.?')}.?:{loc.endpoint_port}"
                self.location_labels[name].configure(text=f"  SCANNING...  {endpoint}")
                self._style_location_button(self.location_buttons[name], "scanning")
            elif not self._has_valid_x(st):
                reason_txt = {"no-ping-replies": "no ping", "no-wg-handshake": "no handshake"}.get(
                    st.get("scan_reason", ""), ""
                )
                label = f"  IP NOT FOUND  {st.get('subnet', '?.?.?')}.?"
                if reason_txt:
                    label += f" [{reason_txt}]"
                self.location_labels[name].configure(text=label)
                self._style_location_button(self.location_buttons[name], "notfound")
            else:
                current_x = int(st.get('current_x', 0))
                endpoint = f"{st.get('subnet', '0.0.0')}.{current_x}:{loc.endpoint_port}"
                if desired == name and phase in ("connecting", "reconnecting", "degraded"):
                    status_txt = "\u25cf RECONNECTING"
                    state = "scanning"
                elif active == name and phase == "up":
                    status_txt = "\u25cf CONNECTED"
                    state = "connected"
                else:
                    status_txt = "\u25cb disconnected"
                    state = "ready"
                self.location_labels[name].configure(
                    text=f"  {status_txt}  {endpoint}"
                )
                self._style_location_button(self.location_buttons[name], state)

            if "download_mbps" not in st:
                self.speed_labels[name].configure(text="")
            elif st["download_mbps"] is None:
                self.speed_labels[name].configure(text="N/A")
            else:
                self.speed_labels[name].configure(text=f"\u2193 {st['download_mbps']:.1f} Mbps")

    def _save_key_action(self) -> None:
        key = self.key_var.get().strip()
        if not key:
            messagebox.showerror("Invalid Key", "Private key cannot be empty")
            return
        if not self._is_valid_private_key(key):
            messagebox.showerror(
                "Invalid Key",
                "Private key must be a 44-character base64 string (32 bytes).",
            )
            return
        self._save_private_key(key)
        self._set_status("Private key saved")

    def _save_subnets_action(self) -> None:
        def _valid_subnet(subnet: str) -> bool:
            parts = subnet.split(".")
            return (
                len(parts) == 3
                and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
            )

        changed = False
        for name, entry in self.subnet_entries.items():
            subnet = entry.get().strip()
            if not _valid_subnet(subnet):
                messagebox.showerror("Invalid subnet", f"{name}: expected a.b.c (each 0-255)")
                return
            st = self.state["locations"][name]
            if st.get("subnet") != subnet:
                changed = True
            st["subnet"] = subnet

        self._save_state()
        self._refresh_ui()
        if changed:
            self._set_status("Subnets saved. Re-scanning endpoints...")
            self._run_scan_async(verify_last_good=True, fast=False, label="Re-scan")
        else:
            self._set_status("Subnets saved")

    def _apply_scan_button(self, busy: bool) -> None:
        """Show Scanning… and ignore clicks while a scan owns the button."""
        if not self._on_main_thread():
            self._post_ui(self._apply_scan_button, busy)
            return
        btn = self.scan_now_button
        if btn is None:
            return
        if busy:
            btn.configure(text="Scanning...", state="disabled")
        else:
            btn.configure(text="Scan Now", state="normal")

    def _try_begin_scan_job(self, detail: str) -> bool:
        """Claim the single scan slot. False means a scan is already running."""
        with self._scan_jobs_lock:
            if self._scan_jobs > 0 or self.speed_testing:
                return False
            acquired = self.bulk_scan_lock.acquire(blocking=False)
            if not acquired:
                return False
            self.bulk_scan_lock.release()
            self._scan_jobs += 1
        self._apply_scan_button(True)
        self._set_status(detail)
        return True

    def _end_scan_job(self) -> None:
        with self._scan_jobs_lock:
            self._scan_jobs = max(0, self._scan_jobs - 1)
            busy = self._scan_jobs > 0
        self._apply_scan_button(busy)

    def _run_scan_async(self, *, verify_last_good: bool, fast: bool, label: str) -> None:
        """Run one full endpoint scan. Extra clicks while it runs do not queue another."""
        if self.speed_testing:
            self._set_status(f"{label} skipped: speed test in progress.")
            return
        if not self._try_begin_scan_job(
            f"{label} in progress. Each location shows SCANNING until it is done."
        ):
            self._set_status("Scan already in progress. Wait until the button says Scan Now again.")
            return

        def _run() -> None:
            try:
                if self.speed_testing:
                    self._set_status(f"{label} skipped: speed test in progress.")
                    return
                with self.bulk_scan_lock:
                    self._scan_all_locations(verify_last_good=verify_last_good, fast=fast, label=label)
                self._set_status(f"{label} complete.")
            finally:
                self._end_scan_job()

        threading.Thread(target=_run, daemon=True).start()

    def _scan_now_action(self) -> None:
        self._run_scan_async(verify_last_good=True, fast=False, label="Manual scan")

    def _reload_confs_action(self) -> None:
        self.locations = self._load_locations()
        # Re-sync the subnet entry fields with any values adopted from the .conf.
        for name, entry in self.subnet_entries.items():
            if name in self.state["locations"]:
                entry.delete(0, END)
                entry.insert(0, self.state["locations"][name].get("subnet", ""))
        self._set_status("Confs reloaded. Re-scanning endpoints...")
        self._refresh_ui()
        self._run_scan_async(verify_last_good=True, fast=False, label="Reload scan")

    def _check_speed_action(self) -> None:
        """Measure the current connection's download speed without touching the VPN."""
        def _run():
            self._set_status("Checking current download speed...")
            mbps = self._measure_download_mbps()
            if mbps is None:
                self._set_status("Speed check failed (no response)")
            else:
                self._set_status(f"Current download speed: {mbps:.1f} Mbps")
        threading.Thread(target=_run, daemon=True).start()

    def _speed_test_action(self) -> None:
        """Run a per-location speed test; disconnects and reconnects the VPN."""
        if self.speed_testing:
            messagebox.showinfo("Speed test running", "A speed test is already in progress.")
            return
        if not self.private_key:
            messagebox.showerror("Missing key", "private_key.txt is empty")
            return
        if not self._is_valid_private_key(self.private_key):
            messagebox.showerror(
                "Invalid key",
                "private_key.txt is not a valid WireGuard key (44-char base64).",
            )
            return
        if not self._is_root():
            self._warn_needs_privilege()
            return

        if not messagebox.askyesno(
            "Speed Test",
            "This will disconnect the VPN, connect to each location one by one to "
            "measure download speed, then reconnect to the fastest location.\n\nContinue?",
        ):
            return

        threading.Thread(target=self._run_speed_test_all, daemon=True).start()

    def _measure_download_mbps(self) -> float | None:
        """Download SPEED_TEST_BYTES and return Mbps, or None on failure."""
        try:
            start = time.monotonic()
            received = 0
            req = urllib.request.Request(
                SPEED_TEST_URL,
                headers={"User-Agent": "Mozilla/5.0 (SurfGuard speed test)"},
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    received += len(chunk)
                    if time.monotonic() - start > SPEED_TEST_MAX_SECONDS:
                        break
            elapsed = time.monotonic() - start
            if elapsed <= 0 or received <= 0:
                return None
            return (received * 8) / elapsed / 1_000_000.0
        except Exception as exc:  # pragma: no cover - network/HTTP errors
            logging.warning("Speed test failed: %s", exc)
            return None

    def _store_speed(self, name: str, mbps: float | None) -> None:
        with self.state_lock:
            self.state["locations"][name]["download_mbps"] = mbps
            self._save_state()
        self._refresh_ui()

    def _run_speed_test_all(self) -> None:
        """Disconnect the VPN, measure each location, then reconnect to the fastest."""
        self.speed_testing = True
        saved_desired = self.desired_location
        try:
            self._disconnect_active()

            results: dict[str, float | None] = {}
            for name in self._ordered_names():
                if self.stop_event.is_set():
                    break
                st = self.state["locations"][name]
                if not self._has_valid_x(st):
                    self._store_speed(name, None)
                    results[name] = None
                    continue

                self._set_status(f"Speed test: connecting {name}...")
                if not self._connect_location(name):
                    self._store_speed(name, None)
                    results[name] = None
                    continue

                if not self._egress_ok():
                    self._set_status(f"Speed test: {name} tunnel not working, skipping")
                    self._store_speed(name, None)
                    results[name] = None
                    self._disconnect_active()
                    continue

                self._set_status(f"Speed test: measuring {name}...")
                mbps = self._measure_download_mbps()
                results[name] = mbps
                self._store_speed(name, mbps)
                if mbps is not None:
                    self._set_status(f"Speed test: {name} = {mbps:.1f} Mbps")
                self._disconnect_active()

            measured = {n: v for n, v in results.items() if v is not None}
            if measured:
                fastest = max(measured, key=lambda n: measured[n])
                if self._connect_location(fastest):
                    self._set_status(
                        f"Speed test complete. Fastest: {fastest} ({measured[fastest]:.1f} Mbps), connected."
                    )
                else:
                    self._set_status(
                        f"Speed test complete. Fastest: {fastest} ({measured[fastest]:.1f} Mbps), but reconnect failed."
                    )
            else:
                self.desired_location = saved_desired
                self.active_location = None
                self.link_phase = "reconnecting" if saved_desired else "down"
                self._save_state()
                self._refresh_ui()
                if saved_desired:
                    self._set_status(f"Speed test complete. No measurement; restoring {saved_desired}.")
                else:
                    self._set_status("Speed test complete. No working location found.")
        finally:
            self.speed_testing = False
            self._refresh_ui()

    def _is_root(self) -> bool:
        if IS_WINDOWS:
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                return False
        return hasattr(os, "geteuid") and os.geteuid() == 0

    def _warn_needs_privilege(self) -> None:
        title = "Admin required" if IS_WINDOWS else "Root required"
        messagebox.showwarning(title, _root_required_text())

    def _run_cmd(self, cmd: list[str], timeout: int = 20) -> subprocess.CompletedProcess:
        """Run a command and always return a CompletedProcess.

        Missing executables (e.g. `wg`/`wg-quick` are not present on a default
        Windows install, only `wireguard.exe` is) and timeouts are reported as
        a non-zero return code instead of raising, so callers that inspect
        `returncode` keep working on every platform.
        """
        try:
            return subprocess.run(
                cmd, text=True, capture_output=True, timeout=timeout, **_hidden_run_kwargs()
            )
        except FileNotFoundError:
            return subprocess.CompletedProcess(
                cmd, 127, stdout="", stderr=f"command not found: {cmd[0]}"
            )
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(
                cmd, 124, stdout="", stderr=f"timed out after {timeout}s"
            )

    def _list_wg_interfaces(self) -> list[str]:
        if IS_WINDOWS:
            return self._list_wg_tunnel_services()
        result = self._run_cmd(["wg", "show", "interfaces"], timeout=10)
        if result.returncode != 0:
            return []
        return [x for x in result.stdout.strip().split() if x]

    def _list_wg_tunnel_services(self) -> list[str]:
        """Enumerate WireGuard tunnel services on Windows.

        WireGuard for Windows installs each tunnel as a service named
        ``WireGuardTunnel$<name>``. The names are read from the service
        registry keys, which stay in English on every display language and
        are not cut off the way a long ``sc query`` listing is.
        """
        result = self._run_cmd(
            [
                "reg", "query",
                r"HKLM\SYSTEM\CurrentControlSet\Services",
                "/f", "WireGuardTunnel$", "/k",
            ],
            timeout=15,
        )
        # 0: matches. 1: the search ran and found nothing.
        if result.returncode not in (0, 1):
            return []
        return windows_tunnel_names(result.stdout)

    def _drop_stale_mac_mapping(self, iface: str) -> None:
        """Remove a macOS wg-quick name file whose utun is already gone.

        A leftover ``/var/run/wireguard/<name>.name`` makes the next
        ``wg-quick up`` fail with "interface already exists" even though
        nothing is connected, which is one way the app used to get stuck.
        """
        if not IS_MAC:
            return
        run_dir = Path("/var/run/wireguard")
        name_file = run_dir / f"{iface}.name"
        try:
            real = name_file.read_text(encoding="utf-8").strip()
        except OSError:
            return
        if not real or real in self._list_wg_interfaces():
            return
        try:
            name_file.unlink(missing_ok=True)
        except OSError:
            pass
        try:
            (run_dir / f"{real}.sock").unlink(missing_ok=True)
        except OSError:
            pass

    def _teardown_interface(self, iface: str) -> tuple[bool, str]:
        if IS_WINDOWS:
            return self._teardown_interface_windows(iface)

        self._drop_stale_mac_mapping(iface)

        attempts: list[tuple[list[str], str]] = []
        generated_conf = GEN_DIR / f"{iface}.conf"
        if generated_conf.exists():
            attempts.append((["wg-quick", "down", str(generated_conf)], f"config {generated_conf}"))

        attempts.append((["wg-quick", "down", iface], f"interface {iface}"))
        if IS_LINUX:
            attempts.append((["ip", "link", "delete", "dev", iface], f"ip link delete {iface}"))

        outputs: list[str] = []
        for cmd, label in attempts:
            result = self._run_cmd(cmd, timeout=30)
            combined = (result.stdout + "\n" + result.stderr).strip()
            if result.returncode == 0:
                return True, label
            if combined:
                outputs.append(f"{label}: {combined}")
            else:
                outputs.append(f"{label}: rc={result.returncode}")

        if IS_MAC:
            # `wg show interfaces` reports the utunN device name, but wg-quick
            # down requires the config name, so a bare utunN cannot be torn
            # down via wg-quick. Removing its control socket stops the
            # userspace wireguard-go daemon, which also removes the utunN
            # device; drop any <config>.name files that pointed at it too.
            sock = Path(f"/var/run/wireguard/{iface}.sock")
            if sock.exists():
                try:
                    sock.unlink()
                    self._remove_stale_name_files(iface)
                    return True, f"removed {sock}"
                except OSError as exc:
                    outputs.append(f"remove {sock}: {exc}")

        return False, " | ".join(outputs)

    def _teardown_interface_windows(self, iface: str) -> tuple[bool, str]:
        """Stop and uninstall a WireGuard tunnel service, waiting for removal.

        ``wireguard.exe /uninstalltunnelservice`` is asynchronous: it sends a
        stop control and marks the service for deletion, then returns before the
        service is actually gone. Reinstalling the same tunnel name right away
        makes WireGuard report "Tunnel already installed and running", so we
        stop the service first (``sc stop`` waits for STOPPED) and then block
        until the service has been fully deleted.
        """
        wg_exe = _windows_tool("wireguard")
        service_name = f"WireGuardTunnel${iface}"

        if not self._wg_tunnel_service_exists(iface):
            return True, "no tunnel service to remove"

        out = ""
        for attempt in range(2):
            # `sc stop` is synchronous — it returns once the service is STOPPED.
            self._run_cmd(["sc", "stop", service_name], timeout=30)
            uninstall = self._run_cmd([wg_exe, "/uninstalltunnelservice", iface], timeout=30)
            out = (uninstall.stdout + "\n" + uninstall.stderr).strip()
            if self._wait_windows_tunnel_gone(iface, 8 if attempt == 0 else 4):
                return True, out or f"wireguard /uninstalltunnelservice {iface}"

        return False, f"wireguard /uninstalltunnelservice {iface}: {out or 'service still present'}"

    def _wait_windows_tunnel_gone(self, iface: str, timeout_s: float) -> bool:
        """Block until a WireGuard tunnel service is fully removed.

        ``sc query`` exits non-zero both when the service is gone and when it is
        only marked for deletion, so we confirm two consecutive failures spaced
        apart — by then the service control manager has finished the deletion.
        """
        service_name = f"WireGuardTunnel${iface}"
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            if self._run_cmd(["sc", "query", service_name], timeout=10).returncode != 0:
                time.sleep(0.6)
                if self._run_cmd(["sc", "query", service_name], timeout=10).returncode != 0:
                    return True
            time.sleep(0.3)
        return self._run_cmd(["sc", "query", service_name], timeout=10).returncode != 0

    def _startup_sync_vpn_state(self) -> None:
        """Adopt a healthy tunnel for the saved location, otherwise clear leftovers.

        A tunnel that is already up and passing traffic is kept. Anything else
        (stale utun, probe interface, a tunnel for a location the user did not
        ask for) is torn down so the route table is clean before we reconnect.
        """
        keep: str | None = None
        if self.desired_location and self.desired_location in self.locations:
            if self._assess_link(self.desired_location) == "up":
                keep = self.desired_location
                self.active_location = keep
                self.link_phase = "up"
                self._egress_failures = 0
                self._set_status(f"Restored existing tunnel for {keep}.")
                self._save_state()

        interfaces = self._list_wg_interfaces()
        if not interfaces:
            if not keep:
                self.active_location = None
            return

        if not self._is_root():
            if not keep:
                self.active_location = None
            if IS_WINDOWS:
                self._set_status(
                    "A WireGuard tunnel is still up and this process is not Administrator, "
                    "so it was left alone."
                )
            else:
                self._set_status(
                    "A WireGuard tunnel is still up and this process is not root, so it was left alone."
                )
            return

        keep_real = self._real_wg_interface(keep) if keep else None
        failed: list[str] = []
        for iface in interfaces:
            if keep and iface in (keep, keep_real):
                continue
            ok, detail = self._teardown_interface(iface)
            if not ok:
                failed.append(f"{iface} ({detail})")

        if not keep:
            self.active_location = None
        if failed:
            self._set_status(f"Startup cleanup incomplete. Failed: {', '.join(failed)}")
        elif not keep:
            self._set_status("Startup: cleared leftover WireGuard interfaces.")
        self._save_state()

    def _initial_restore(self) -> None:
        """Clean leftover tunnels, then bring the saved location back immediately."""
        try:
            self._startup_sync_vpn_state()
            if self.desired_location and self.link_phase != "up":
                self.link_phase = "connecting"
                self._refresh_ui()
                self._set_status(f"Restoring {self.desired_location}...")
                if not self._bring_up(self.desired_location):
                    if self.desired_location:
                        self.link_phase = "reconnecting"
                        self._refresh_ui()
        except Exception:
            logging.exception("Initial restore failed")
        finally:
            self.restore_done.set()

    def _startup_scan_all(self) -> None:
        """Verify last-known endpoints and scan any that fail, in the background."""
        # Wait until the first restore attempt has the tunnel lock to itself.
        self.restore_done.wait()
        if not self._try_begin_scan_job(
            "Startup scan in progress. Each location shows SCANNING until it is done."
        ):
            return
        try:
            with self.bulk_scan_lock:
                self._scan_all_locations(verify_last_good=True, fast=True, label="Startup")
            self._set_status("Startup scan complete.")
        finally:
            self._end_scan_job()

    def _scan_all_locations(self, *, verify_last_good: bool, fast: bool, label: str) -> None:
        """Scan every location using a deferred queue.

        Each location gets a bounded per-pass budget (SCAN_LOCATION_BUDGET_SECONDS).
        A location that does not resolve within its budget is skipped and retried
        after the remaining locations, so a stuck location cannot block the rest
        of the list. Skipped locations are retried at the end, up to
        SCAN_MAX_ROUNDS passes in total.
        """
        names = self._ordered_names()
        for name in names:
            self.scanning_locations.add(name)
        self._refresh_ui()

        pending = list(names)
        rounds = 0
        while pending and not self.stop_event.is_set():
            rounds += 1
            deferred: list[str] = []
            for name in pending:
                if self.stop_event.is_set():
                    break
                # A background probe holds the tunnel lock for several seconds.
                # While the user's tunnel is down, let the supervisor use that
                # lock instead of delaying the reconnect behind an unrelated scan.
                waiting_for_link = False
                while (
                    self.desired_location
                    and self.link_phase != "up"
                    and not self.speed_testing
                    and not self.stop_event.is_set()
                ):
                    if not waiting_for_link:
                        self._set_status(
                            f"{label}: waiting for {self.desired_location} to reconnect, then the scan continues."
                        )
                        waiting_for_link = True
                    self.stop_event.wait(0.5)
                if self.stop_event.is_set():
                    break
                deadline = time.time() + SCAN_LOCATION_BUDGET_SECONDS
                try:
                    done = self._scan_one_location(
                        name,
                        verify_last_good=verify_last_good and rounds == 1,
                        fast=fast,
                        deadline=deadline,
                        label=label,
                    )
                except Exception:  # pragma: no cover - keep the loop alive
                    logging.exception("%s scan error for %s", label, name)
                    self._finalize_unresolved(name)
                    continue
                if not done:
                    deferred.append(name)

            if self.stop_event.is_set():
                break
            pending = deferred
            if not pending or rounds >= SCAN_MAX_ROUNDS:
                break
            self._set_status(f"{label}: {len(pending)} location(s) deferred, retrying...")

        if not self.stop_event.is_set():
            for name in pending:
                self._finalize_unresolved(name)
        self._refresh_ui()

    def _scan_one_location(
        self, name: str, *, verify_last_good: bool, fast: bool, deadline: float, label: str
    ) -> bool:
        """Scan one location within `deadline`.

        Returns True when the location is resolved (found an endpoint, or
        confirmed none exist); False when it should be deferred to a later round.
        """
        st = self.state["locations"][name]
        subnet = st["subnet"]

        # Without Administrator rights a Windows probe cannot install a tunnel
        # service. Continuing would treat "no handshake" as "no endpoint" and
        # wipe the saved address. Leave the saved endpoint alone.
        if IS_WINDOWS and not self._is_root():
            logging.info("[%s] %s: skipped (Administrator permission is required)", label, name)
            self.scanning_locations.discard(name)
            self._refresh_ui()
            return True

        # Probing the location the user is holding open would start a second
        # session with the same key and kick the live tunnel off the server.
        if name == self.desired_location:
            logging.info("[%s] %s: skipped (connection supervisor owns this location)", label, name)
            self.scanning_locations.discard(name)
            self._refresh_ui()
            return True

        # 1) Cheap re-verify of the last-known-good endpoint.
        if verify_last_good:
            last_good = int(st.get("last_known_good_x", 0))
            if 2 <= last_good <= 255:
                if time.time() >= deadline:
                    return False
                endpoint_ip = f"{subnet}.{last_good}"
                self._set_status(f"{label}: checking {name} ({endpoint_ip})...")
                if self._probe_endpoint_with_test_tunnel(name, endpoint_ip):
                    logging.info("[%s] %s: last-known-good .%d OK", label, name, last_good)
                    with self.state_lock:
                        st["current_x"] = last_good
                        self._save_state()
                    self.scanning_locations.discard(name)
                    self._refresh_ui()
                    return True
                logging.info("[%s] %s: last-known-good .%d failed, running scan", label, name, last_good)

        # 2) Bounded scan of the subnet.
        current_x = int(st.get("current_x", 2))
        self._set_status(f"{label} scan: {name} ({subnet}.x)...")
        best_x, complete = self._find_best_x(name, subnet, current_x, fast=fast, deadline=deadline)

        if best_x is not None:
            self._apply_scan_result(name, best_x, reconnect=False)
            self.scanning_locations.discard(name)
            self._refresh_ui()
            return True

        if complete:
            # Scanned the whole range without success — resolved negatively.
            self._apply_scan_result(name, None, reconnect=False)
            self.scanning_locations.discard(name)
            self._refresh_ui()
            return True

        # Budget exhausted without a definitive answer — defer to a later round.
        return False

    def _finalize_unresolved(self, name: str) -> None:
        """Mark a location unresolved after retries, keeping its last-known-good
        endpoint so the button stays usable rather than being disabled."""
        st = self.state["locations"][name]
        last_good = int(st.get("last_known_good_x", 0))
        with self.state_lock:
            if 2 <= last_good <= 255:
                st["current_x"] = last_good
            self._save_state()
        self.scanning_locations.discard(name)
        self._refresh_ui()
        logging.warning("[SCAN] %s: unresolved after retries; keeping last-known-good .%d", name, last_good)

    def _generate_runtime_conf(
        self,
        name: str,
        *,
        interface_name: str | None = None,
        override_endpoint_ip: str | None = None,
        override_allowed_ips: str | None = None,
    ) -> Path:
        if name not in self.locations:
            raise ValueError(f"Unknown location: {name}")

        loc = self.locations[name]
        st = self.state["locations"][name]
        endpoint_ip = override_endpoint_ip or f"{st['subnet']}.{int(st['current_x'])}"
        allowed_ips = override_allowed_ips or loc.allowed_ips
        iface = interface_name or name

        content = (
            "#\n"
            "# Generated by SurfGuard\n"
            "#\n"
            "[Interface]\n"
            f"Address = {loc.address}\n"
            f"PrivateKey = {self.private_key}\n"
            f"DNS = {loc.dns}\n"
            "[Peer]\n"
            f"PublicKey = {loc.public_key}\n"
            f"AllowedIPs = {allowed_ips}\n"
            f"Endpoint = {endpoint_ip}:{loc.endpoint_port}\n"
            f"PersistentKeepalive = {KEEPALIVE_SECONDS}\n"
        )

        out = GEN_DIR / f"{iface}.conf"
        out.write_text(content, encoding="utf-8")
        if not IS_WINDOWS:
            os.chmod(out, 0o600)
        return out

    def _derive_probe_allowed_ip(self, loc: LocationConfig) -> str:
        """Best-effort guess of peer tunnel IP from local interface IP (x.x.x.1/32)."""
        first_addr = loc.address.split(",")[0].strip()
        local_ip = first_addr.split("/", 1)[0].strip()
        parts = local_ip.split(".")
        if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            return f"{parts[0]}.{parts[1]}.{parts[2]}.1/32"
        return "10.0.0.1/32"

    def _derive_probe_peer_ip(self, loc: LocationConfig) -> str:
        """Return just the peer tunnel IP without prefix length."""
        return self._derive_probe_allowed_ip(loc).split("/")[0]

    def _real_wg_interface(self, iface: str) -> str:
        """Map a wg-quick config/interface name to the real device name.

        On macOS wg-quick runs every tunnel as a ``utunN`` device and records
        the mapping in ``/var/run/wireguard/<name>.name``; ``wg show <config>``
        does not work there. On Linux the config name is the device name, so
        the original name is returned unchanged.
        """
        if not IS_MAC:
            return iface
        try:
            name_file = Path(f"/var/run/wireguard/{iface}.name")
            real = name_file.read_text(encoding="utf-8").strip()
            if real:
                return real
        except OSError:
            pass
        return iface

    def _remove_stale_name_files(self, real_iface: str) -> None:
        """Remove wg-quick ``<config>.name`` mapping files pointing at ``real_iface``."""
        run_dir = Path("/var/run/wireguard")
        if not run_dir.is_dir():
            return
        try:
            for name_file in run_dir.glob("*.name"):
                try:
                    if name_file.read_text(encoding="utf-8").strip() == real_iface:
                        name_file.unlink(missing_ok=True)
                except OSError:
                    pass
        except OSError:
            pass

    def _wait_for_recent_handshake(
        self,
        iface: str,
        peer_public_key: str,
        max_wait_s: float,
        cancel=None,
    ) -> bool:
        real_iface = self._real_wg_interface(iface)
        deadline = time.monotonic() + max_wait_s
        while time.monotonic() < deadline:
            if self.stop_event.is_set() or (cancel is not None and cancel()):
                return False
            age = self._latest_handshake_age(real_iface, peer_public_key)
            if age is not None and age <= HANDSHAKE_MAX_AGE_SECONDS:
                return True
            time.sleep(0.4)
        return False

    def _generate_probe_wg_conf(self, name: str, endpoint_ip: str, allowed_ip: str, iface: str) -> Path:
        """Generate a wg setconf-compatible file for isolated probe interfaces."""
        if name not in self.locations:
            raise ValueError(f"Unknown location: {name}")

        loc = self.locations[name]
        content = (
            "[Interface]\n"
            f"PrivateKey = {self.private_key}\n"
            "[Peer]\n"
            f"PublicKey = {loc.public_key}\n"
            f"AllowedIPs = {allowed_ip}\n"
            f"Endpoint = {endpoint_ip}:{loc.endpoint_port}\n"
            "PersistentKeepalive = 5\n"
        )

        out = GEN_DIR / f"{iface}.wg.conf"
        out.write_text(content, encoding="utf-8")
        if not IS_WINDOWS:
            os.chmod(out, 0o600)
        return out

    def _generate_probe_quick_conf(self, name: str, endpoint_ip: str, allowed_ip: str, iface: str) -> Path:
        """Generate a wg-quick probe config that avoids host route/DNS changes."""
        if name not in self.locations:
            raise ValueError(f"Unknown location: {name}")

        loc = self.locations[name]
        content = (
            "[Interface]\n"
            f"PrivateKey = {self.private_key}\n"
            "Table = off\n"
            "[Peer]\n"
            f"PublicKey = {loc.public_key}\n"
            f"AllowedIPs = {allowed_ip}\n"
            f"Endpoint = {endpoint_ip}:{loc.endpoint_port}\n"
            # A short keepalive makes wireguard-go initiate a handshake almost
            # immediately after the probe interface comes up. Without outbound
            # traffic (macOS has no SO_BINDTODEVICE equivalent here) a longer
            # interval could exceed the HANDSHAKE_PROBE_WAIT_SECONDS budget and
            # produce false "no handshake" results.
            "PersistentKeepalive = 1\n"
        )

        out = GEN_DIR / f"{iface}.conf"
        out.write_text(content, encoding="utf-8")
        if not IS_WINDOWS:
            os.chmod(out, 0o600)
        return out

    def _probe_endpoint_with_test_tunnel_linux(self, name: str, endpoint_ip: str) -> bool:
        """Linux probe via ip link + wg setconf — zero impact on main routing table.

        Steps:
          1. ip link add  (raw WireGuard interface, no address, no routes)
          2. wg setconf   (peer config + PersistentKeepalive=5)
          3. ip link set up
          4. UDP socket bound with SO_BINDTODEVICE → WG initiates handshake immediately
          5. wg show latest-handshakes — check success within HANDSHAKE_PROBE_WAIT_SECONDS
          6. ip link delete (always cleaned up)

        Using SO_BINDTODEVICE bypasses the routing table entirely; no route entries are
        added or removed so internet traffic is completely unaffected.
        """
        if name not in self.locations:
            return False

        loc = self.locations[name]
        iface = f"{name}{PROBE_INTERFACE_SUFFIX}"
        peer_ip = self._derive_probe_peer_ip(loc)
        wg_conf = self._generate_probe_wg_conf(name, endpoint_ip, f"{peer_ip}/32", iface)

        logging.info("[PROBE] %s: testing %s (tunnel peer %s)", name, endpoint_ip, peer_ip)

        try:
            # Clean up any leftover probe interface from a previous run.
            self._run_cmd(["ip", "link", "delete", "dev", iface], timeout=5)

            r = self._run_cmd(["ip", "link", "add", "dev", iface, "type", "wireguard"], timeout=10)
            if r.returncode != 0:
                logging.warning("[PROBE] ip link add failed: %s", r.stderr.strip())
                return False

            r = self._run_cmd(["wg", "setconf", iface, str(wg_conf)], timeout=10)
            if r.returncode != 0:
                logging.warning("[PROBE] wg setconf failed: %s", r.stderr.strip())
                return False

            r = self._run_cmd(["ip", "link", "set", "up", "dev", iface], timeout=5)
            if r.returncode != 0:
                logging.warning("[PROBE] ip link set up failed: %s", r.stderr.strip())
                return False

            # Force an immediate handshake attempt by sending a UDP datagram bound
            # directly to the probe interface (SO_BINDTODEVICE).  The packet itself
            # will fail silently if the tunnel peer is unreachable — that is fine;
            # WireGuard will still initiate the handshake attempt.
            _SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
            _sock = None
            try:
                _sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                _sock.setsockopt(socket.SOL_SOCKET, _SO_BINDTODEVICE, (iface + "\0").encode())
                _sock.settimeout(0.1)
                _sock.sendto(b"\x00" * 16, (peer_ip, 1))
            except Exception as exc:
                logging.debug("[PROBE] socket trigger (expected): %s", exc)
            finally:
                if _sock is not None:
                    try:
                        _sock.close()
                    except Exception:
                        pass

            ok = self._wait_for_recent_handshake(iface, loc.public_key, HANDSHAKE_PROBE_WAIT_SECONDS)
            logging.info("[PROBE] %s  %s", "HANDSHAKE OK " if ok else "no handshake  ", endpoint_ip)
            return ok
        finally:
            self._run_cmd(["ip", "link", "delete", "dev", iface], timeout=5)
            try:
                wg_conf.unlink(missing_ok=True)
            except OSError:
                pass

    def _probe_endpoint_with_wgquick_table_off(self, name: str, endpoint_ip: str) -> bool:
        """Portable probe using wg-quick with Table=off to avoid internet interruption.

        Works on Linux and macOS — does not rely on Linux-specific `ip link` or
        SO_BINDTODEVICE. Safer but slightly slower than the native Linux probe.
        """
        if name not in self.locations:
            return False

        loc = self.locations[name]
        iface = f"{name}{PROBE_INTERFACE_SUFFIX}"
        allowed_ip = self._derive_probe_allowed_ip(loc)
        conf = self._generate_probe_quick_conf(name, endpoint_ip, allowed_ip, iface)

        try:
            self._teardown_interface(iface)
            ok, out = self._wg_quick_up(conf)
            if not ok:
                logging.warning("Probe wg-quick(Table=off) failed for %s via %s: %s", name, endpoint_ip, out)
                return False
            result = self._wait_for_recent_handshake(iface, loc.public_key, HANDSHAKE_PROBE_WAIT_SECONDS)
            logging.info(
                "[PROBE] %s  %s  (%s)", "HANDSHAKE OK " if result else "no handshake  ",
                endpoint_ip, self._real_wg_interface(iface),
            )
            return result
        finally:
            self._wg_quick_down(conf)
            self._teardown_interface(iface)
            try:
                conf.unlink(missing_ok=True)
            except OSError:
                pass

    def _probe_endpoint_with_test_tunnel(self, name: str, endpoint_ip: str) -> bool:
        """Handshake probe on an isolated interface. One tunnel operation at a time."""
        if not self.tunnel_lock.acquire(timeout=60):
            logging.warning("[PROBE] %s: skipped, another tunnel operation is in progress", endpoint_ip)
            return False
        try:
            return self._probe_endpoint_impl(name, endpoint_ip)
        finally:
            self.tunnel_lock.release()

    def _probe_endpoint_impl(self, name: str, endpoint_ip: str) -> bool:
        """Handshake probe on isolated interface without touching active tunnel."""
        if name not in self.locations:
            return False
        if not self._is_root():
            if IS_WINDOWS:
                # A ping is not a WireGuard handshake, and a tunnel service
                # cannot be installed without Administrator permission.
                logging.info("[PROBE] %s: skipped, Administrator permission is required", endpoint_ip)
                return False
            # Graceful fallback when running without privileges.
            return self._ping_ip_confirmed(endpoint_ip)

        if IS_LINUX:
            return self._probe_endpoint_with_test_tunnel_linux(name, endpoint_ip)

        if IS_MAC:
            # macOS uses userspace wireguard-go (no kernel wireguard module and
            # no SO_BINDTODEVICE), so the native Linux probe cannot run. Fall
            # back to the portable wg-quick Table=off probe, which is safe
            # because it adds no host routes.
            return self._probe_endpoint_with_wgquick_table_off(name, endpoint_ip)

        loc = self.locations[name]
        iface = f"{name}{PROBE_INTERFACE_SUFFIX}"
        allowed_ip = self._derive_probe_allowed_ip(loc)
        # Use the portable Table=off probe conf (no Address, no routes) plus
        # PersistentKeepalive=1. The keepalive is what makes WireGuard initiate
        # a handshake immediately — without it (and with no outbound traffic
        # matching AllowedIPs) the tunnel never handshakes and
        # `wg show latest-handshakes` stays at 0, so the probe would always
        # report "no handshake" even for a perfectly reachable endpoint.
        conf = self._generate_probe_quick_conf(name, endpoint_ip, allowed_ip, iface)

        try:
            # WireGuard's /uninstalltunnelservice is asynchronous, so a
            # still-stopping leftover makes the next /installtunnelservice fail
            # with "Tunnel already installed and running". Wait for a full
            # removal before installing the probe tunnel again.
            removed, detail = self._teardown_interface(iface)
            if not removed:
                logging.warning("Probe teardown failed for %s: %s", iface, detail)
                return False
            ok, out = self._wg_quick_up(conf)
            if not ok:
                logging.warning("Probe up failed for %s via %s: %s", name, endpoint_ip, out)
                return False
            if not self._wg_cli_available():
                # No `wg` CLI to read handshake state (some Windows installs
                # ship only wireguard.exe). The tunnel service installed
                # successfully, so treat it as a pass instead of falsely
                # reporting the endpoint as dead — this stops the startup scan
                # from zeroing otherwise-valid endpoints.
                return True
            ok = self._wait_for_recent_handshake(iface, loc.public_key, HANDSHAKE_PROBE_WAIT_SECONDS)
            logging.info("[PROBE] %s  %s  (%s)", "HANDSHAKE OK " if ok else "no handshake  ", endpoint_ip, iface)
            return ok
        finally:
            self._wg_quick_down(conf)
            self._teardown_interface(iface)
            try:
                conf.unlink(missing_ok=True)
            except OSError:
                pass

    def _wg_quick_up(self, conf_path: Path) -> tuple[bool, str]:
        if IS_WINDOWS:
            # wireguard.exe /installtunnelservice <conf_path>
            if _windows_wireguard_exe() is None:
                return False, (
                    "WireGuard for Windows is not installed "
                    "(expected C:\\Program Files\\WireGuard\\wireguard.exe). "
                    "SurfGuard-Setup.exe installs it, or download it from "
                    "https://www.wireguard.com/install/."
                )
            result = self._run_cmd(
                [_windows_tool("wireguard"), "/installtunnelservice", str(conf_path)],
                timeout=30,
            )
        else:
            result = self._run_cmd(["wg-quick", "up", str(conf_path)], timeout=30)
        ok = result.returncode == 0
        out = (result.stdout + "\n" + result.stderr).strip()
        return ok, out

    def _wg_quick_down(self, conf_path: Path) -> tuple[bool, str]:
        if IS_WINDOWS:
            # Tunnel is identified by name (conf stem), not path
            result = self._run_cmd(
                [_windows_tool("wireguard"), "/uninstalltunnelservice", conf_path.stem],
                timeout=30,
            )
        else:
            result = self._run_cmd(["wg-quick", "down", str(conf_path)], timeout=30)
        ok = result.returncode == 0
        out = (result.stdout + "\n" + result.stderr).strip()
        return ok, out

    def _disconnect_active(self) -> None:
        """Tear down whatever is up. Does not clear desired_location."""
        name = self.active_location
        if not name:
            return
        with self.tunnel_lock:
            ok, out = self._teardown_interface(name)
            if not ok:
                self._set_status(f"Disconnect failed for {name}: {out}")
            else:
                self._set_status(f"Disconnected {name}")
                if self.active_location == name:
                    self.active_location = None
            self._save_state()
            self._refresh_ui()

    def _user_connect(self, name: str) -> None:
        """User asked for `name`. Remember it and bring that tunnel up."""
        with self.tunnel_lock:
            self._connect_gen += 1
            previous = self.active_location
            self.desired_location = name
            self.link_phase = "connecting"
            self._egress_failures = 0
            if previous and previous != name:
                self._teardown_interface(previous)
                self.active_location = None
            self._save_state()
        self._refresh_ui()
        self._set_status(f"Connecting {name}...")
        if self._bring_up(name):
            return
        if self.desired_location == name:
            self.link_phase = "reconnecting"
            self._refresh_ui()
            self._set_status(f"{name}: not up yet, retrying automatically")

    def _user_disconnect(self) -> None:
        """User asked to stop. The supervisor will not bring the tunnel back."""
        with self.tunnel_lock:
            self._connect_gen += 1
            name = self.active_location or self.desired_location
            self.desired_location = None
            self.active_location = None
            self.link_phase = "down"
            self._egress_failures = 0
            detail = ""
            ok = True
            if name:
                ok, detail = self._teardown_interface(name)
            self._save_state()
        self._refresh_ui()
        if name and not ok:
            self._set_status(f"Disconnect failed for {name}: {detail}")
        else:
            self._set_status("Disconnected")

    def _bring_up(self, name: str, *, require_desired: bool = True) -> bool:
        """Install the tunnel for `name` on its current endpoint and confirm it.

        Returns True only when the handshake is up and traffic flows. A failed
        attempt leaves the interface down so the next retry starts clean, which
        avoids the macOS failure mode where a half-removed utun keeps `wg-quick
        up` from ever succeeding again.
        """
        if name not in self.locations:
            return False
        if not self._has_valid_x(self.state["locations"].get(name, {})):
            self._set_status(f"{name}: no endpoint to connect to")
            return False

        with self.tunnel_lock:
            gen = self._connect_gen
            if require_desired and self.desired_location != name:
                return False
            conf = self._generate_runtime_conf(name)
            self._teardown_interface(name)
            if require_desired and (self._connect_gen != gen or self.desired_location != name):
                return False
            ok, out = self._wg_quick_up(conf)
            if not ok:
                self.active_location = None
                self._set_status(f"Connect failed for {name}: {out}")
                self._save_state()
                self._refresh_ui()
                return False

            loc = self.locations[name]

            def _cancelled() -> bool:
                if not require_desired:
                    return self.stop_event.is_set()
                return self._connect_gen != gen or self.desired_location != name

            handshook = True
            if self._handshake_known():
                handshook = self._wait_for_recent_handshake(
                    name,
                    loc.public_key,
                    CONNECT_HANDSHAKE_WAIT_SECONDS,
                    cancel=_cancelled,
                )
            if _cancelled():
                self._teardown_interface(name)
                if self.active_location == name:
                    self.active_location = None
                self._save_state()
                self._refresh_ui()
                return False
            if not handshook:
                self._teardown_interface(name)
                self.active_location = None
                self._set_status(f"{name}: tunnel started but no handshake")
                self._save_state()
                self._refresh_ui()
                return False

            self.active_location = name
            self.state["locations"][name]["last_connect_ok"] = int(time.time())
            egress = self._egress_ok()
            if not egress:
                # One slow reply is common right after the handshake. A second
                # failure means this endpoint is up but not forwarding.
                time.sleep(0.8)
                egress = self._egress_ok()
            if egress:
                self._egress_failures = 0
                self.link_phase = "up"
                self._set_status(f"Connected {name}")
            else:
                self._egress_failures = max(self._egress_failures, 1)
                self.link_phase = "degraded"
                self._set_status(f"Connected {name}, waiting for traffic")
            self._save_state()
            self._refresh_ui()
            return egress

    def _connect_location(self, name: str) -> bool:
        """Connect to a location. Used by the speed test; the supervisor is paused."""
        self.desired_location = name
        self.link_phase = "connecting"
        self._refresh_ui()
        return self._bring_up(name, require_desired=True)

    def _toggle_connection(self, name: str) -> None:
        if self.speed_testing:
            messagebox.showinfo("Speed test running", "Wait for the speed test to finish.")
            return

        if not self.private_key:
            messagebox.showerror("Missing key", "private_key.txt is empty")
            return

        if not self._is_valid_private_key(self.private_key):
            messagebox.showerror(
                "Invalid key",
                "private_key.txt is not a valid WireGuard key (44-char base64).",
            )
            return

        if not self._is_root():
            self._warn_needs_privilege()
            return

        if not self._has_valid_x(self.state["locations"].get(name, {})):
            messagebox.showinfo("No endpoint", "No working endpoint found yet for this location.")
            return

        # Clicking the location we are trying to hold open cancels it, including
        # while a reconnect is still in progress. Switching locations is handled
        # inside _user_connect so the supervisor cannot race the teardown.
        if self.desired_location == name:
            threading.Thread(target=self._user_disconnect, name="surfguard-disconnect", daemon=True).start()
            return

        threading.Thread(
            target=self._user_connect, args=(name,), name="surfguard-connect", daemon=True
        ).start()

    def _ping_ip(self, ip: str, timeout_s: float = 0.5) -> bool:
        try:
            result = ping3.ping(ip, timeout=timeout_s, unit="s")
            return result is not None and result is not False
        except Exception:
            return False

    def _ping_ip_confirmed(self, ip: str, timeout_s: float = 0.5) -> bool:
        """Ping with one retry — avoids false negatives from a single dropped packet."""
        if self._ping_ip(ip, timeout_s):
            return True
        return self._ping_ip(ip, timeout_s)

    def _system_ping(self, ip: str, timeout_s: float = 0.5) -> tuple[bool, float]:
        """Ping one IP with the OS ping binary. Returns ``(alive, rtt_ms)``.

        Unlike ping3/icmplib this needs no raw sockets and therefore works
        without admin rights on Windows — it is exactly what a user's manual
        ``ping`` does, so results match what the user can reproduce by hand.

        Two probes per host are sent so a single dropped ICMP packet (WireGuard
        endpoints often rate-limit ICMP) does not produce a false negative.
        """
        if IS_WINDOWS:
            timeout_ms = max(1, int(round(timeout_s * 1000)))
            # -n 2: send two echoes, succeed if at least one reply arrives.
            cmd = ["ping", "-n", "2", "-w", str(timeout_ms), ip]
        elif IS_MAC:
            # macOS ping -W is milliseconds. Linux ping -W is seconds.
            # Passing "1" on macOS waits 1ms and reports every host as dead.
            wait_ms = max(100, int(round(timeout_s * 1000)))
            cmd = ["ping", "-c", "2", "-W", str(wait_ms), ip]
        else:
            cmd = ["ping", "-c", "2", "-W", str(max(1, int(round(timeout_s)))), ip]
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_s * 2 + 3,
                **_hidden_run_kwargs(),
            )
        except Exception as exc:
            logging.debug("[PING] system ping %s error: %s", ip, exc)
            return False, 999.0

        output = (result.stdout or "") + "\n" + (result.stderr or "")
        # Windows ping returns 0 when any echo arrives, including on a
        # non-English system whose summary line is not the word "Average".
        if result.returncode != 0:
            return False, 999.0
        rtt = _ping_summary_rtt_ms(output)
        return True, 999.0 if rtt is None else rtt

    def _system_ping_sweep(self, subnet: str, start_x: int, end_x: int) -> list[tuple[int, float]]:
        """Batch-ping a subnet range with the OS ping binary in parallel.

        Returns ``(x, rtt_ms)`` pairs for responding hosts. Worker count is
        bounded to keep the sweep fast without Windows process/port exhaustion.
        """
        if start_x > end_x:
            return []

        addresses = [f"{subnet}.{x}" for x in range(start_x, end_x + 1)]
        if not addresses:
            return []

        results: list[tuple[int, float]] = []
        workers = min(64, len(addresses))
        try:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                futures = {executor.submit(self._system_ping, ip, 0.5): ip for ip in addresses}
                for future in futures:
                    alive, rtt = future.result()
                    if alive:
                        ip = futures[future]
                        results.append((int(ip.rsplit(".", 1)[1]), rtt))
        except Exception as exc:
            logging.warning("[STEP 1] OS ping sweep failed for %s.%d-%d: %s", subnet, start_x, end_x, exc)
            return []

        results.sort(key=lambda t: t[1])  # lowest RTT first
        return results

    def _fast_ping_candidates(self, subnet: str, start_x: int, end_x: int) -> list[tuple[int, float]]:
        """Return (x, avg_rtt_ms) pairs for responsive hosts, sorted by RTT ascending.

        Windows: use the OS ``ping`` command (reliable and admin-free; WireGuard
        endpoints answer ICMP echo but often not the UDP probes icmplib uses in
        unprivileged mode, and the app may be running in an interpreter where
        icmplib is not installed).

        Linux/macOS: prefer icmplib ``multiping`` and fall back to the OS ping
        when icmplib is unavailable.
        """
        if start_x > end_x:
            return []

        addresses = [f"{subnet}.{x}" for x in range(start_x, end_x + 1)]
        if not addresses:
            return []

        if IS_WINDOWS:
            logging.info("[STEP 1] Ping sweep %s.%d-%d (%d addresses, OS ping)...", subnet, start_x, end_x, len(addresses))
            results = self._system_ping_sweep(subnet, start_x, end_x)
        elif multiping is None:
            logging.info("[STEP 1] Ping sweep %s.%d-%d (%d addresses, OS ping fallback)...", subnet, start_x, end_x, len(addresses))
            results = self._system_ping_sweep(subnet, start_x, end_x)
        else:
            logging.info("[STEP 1] Multiping %s.%d-%d (%d addresses)...", subnet, start_x, end_x, len(addresses))
            try:
                hosts = multiping(
                    addresses,
                    count=2,
                    interval=0.1,
                    timeout=0.4,
                    concurrent_tasks=128,
                    privileged=self._is_root(),
                )
            except Exception as exc:
                logging.warning("[STEP 1] Multiping failed for %s.%d-%d: %s", subnet, start_x, end_x, exc)
                return []
            results = []
            for host in hosts:
                if not host.is_alive:
                    continue
                try:
                    x = int(host.address.rsplit(".", 1)[1])
                    results.append((x, host.avg_rtt if host.avg_rtt is not None else 999.0))
                except (ValueError, IndexError):
                    continue

        results.sort(key=lambda t: t[1])  # lowest RTT first
        logging.info("[STEP 1] Alive IPs (%d): %s", len(results), [f"{subnet}.{x}({rtt:.0f}ms)" for x, rtt in results])
        return results

    def _internet_ok(self) -> bool:
        return self._ping_ip(PING_TARGET, timeout_s=1)

    def _internet_ok_confirmed(self) -> bool:
        """Confirm internet is truly gone: 3 attempts with 1s gaps.
        Returns False only if ALL 3 fail."""
        for attempt in range(3):
            if self._ping_ip(PING_TARGET, timeout_s=1):
                return True
            if attempt < 2:
                time.sleep(1)
        return False

    def _wg_interface_exists(self, iface: str) -> bool:
        if IS_WINDOWS:
            result = self._run_cmd(["sc", "query", f"WireGuardTunnel${iface}"], timeout=10)
            return windows_service_is_running(result.stdout)
        return self._real_wg_interface(iface) in self._list_wg_interfaces()

    def _wg_tunnel_service_exists(self, iface: str) -> bool:
        """True when a WireGuard tunnel service named for `iface` exists on Windows."""
        result = self._run_cmd(["sc", "query", f"WireGuardTunnel${iface}"], timeout=10)
        return result.returncode == 0

    def _wg_cli(self) -> str:
        """Return the `wg` CLI command, preferring the copy next to wireguard.exe.

        On Windows `wg.exe` ships alongside `wireguard.exe`. Resolving that
        copy makes handshake checks work when an elevated app has a short PATH.
        """
        if IS_WINDOWS:
            return _windows_tool("wg")
        return "wg"

    def _wg_cli_available(self) -> bool:
        """True when the `wg` CLI is installed (needed to read handshake state).

        WireGuard for Windows normally ships `wireguard.exe` plus `wg.exe`;
        when `wg.exe` is absent there is no way to read handshake state. In that
        case _run_cmd returns returncode 127, which we treat as "handshake
        verification unavailable".
        """
        return self._run_cmd([self._wg_cli(), "show", "interfaces"], timeout=5).returncode != 127

    def _latest_handshake_age(self, iface: str, peer_public_key: str) -> int | None:
        result = self._run_cmd([self._wg_cli(), "show", iface, "latest-handshakes"], timeout=10)
        if result.returncode != 0:
            return None

        now = int(time.time())
        for line in result.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) != 2:
                continue
            if parts[0] != peer_public_key:
                continue
            try:
                ts = int(parts[1])
            except ValueError:
                return None
            if ts == 0:
                return None
            return max(0, now - ts)

        return None

    def _handshake_known(self) -> bool:
        """True when we can read handshake timestamps from the wg CLI."""
        return self._wg_cli_available()

    def _egress_ok(self, timeout: float = EGRESS_TIMEOUT_SECONDS) -> bool:
        """True when any well-known host accepts a TCP connection.

        Run in parallel so a blackholed tunnel costs one timeout, not three.
        ICMP is intentionally not used: a dropped ping used to tear down a
        tunnel that was still passing HTTPS.
        """
        def _try(host: str, port: int) -> bool:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    return True
            except OSError:
                return False

        pool = ThreadPoolExecutor(max_workers=len(EGRESS_TARGETS))
        futures = [pool.submit(_try, host, port) for host, port in EGRESS_TARGETS]
        try:
            pending = set(futures)
            while pending:
                done, pending = wait(pending, timeout=timeout + 0.4, return_when=FIRST_COMPLETED)
                if not done:
                    return False
                for fut in done:
                    try:
                        if fut.result():
                            return True
                    except Exception:
                        continue
            return False
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def _remember_phase(self, name: str, phase: str, age: int | None) -> str:
        token = (name, phase)
        if token != self._last_logged_phase:
            logging.info("[LINK] %s -> %s (handshake_age=%s)", name, phase, age)
            self._last_logged_phase = token
        return phase

    def _assess_link(self, name: str) -> str:
        """Return up, stale, degraded, or down for the tunnel `name`.

        The interface has to exist before egress is even checked. A missing
        tunnel plus a working normal network used to be reported as healthy,
        so the app never reconnected.
        """
        if name not in self.locations:
            return "down"
        interface_up = self._wg_interface_exists(name)
        if not interface_up:
            self._egress_failures = 0
            return self._remember_phase(name, "down", None)

        known = self._handshake_known()
        age: int | None = None
        if known:
            age = self._latest_handshake_age(
                self._real_wg_interface(name), self.locations[name].public_key
            )
            if age is None or age > HANDSHAKE_STALE_SECONDS:
                self._egress_failures = 0
                return self._remember_phase(name, "stale", age)

        egress = self._egress_ok()
        if egress:
            self._egress_failures = 0
            failures = 0
        else:
            self._egress_failures += 1
            failures = self._egress_failures
        phase = classify_link(
            interface_up=True,
            handshake_age=age,
            handshake_known=known,
            egress_ok=egress,
            stale_after=HANDSHAKE_STALE_SECONDS,
            egress_failures=failures,
        )
        return self._remember_phase(name, phase, age)

    def _interruptible_wait(self, seconds: float) -> bool:
        """Wait up to `seconds`. Return True if the app is closing.

        Returns early when the user disconnects, so a backoff cannot keep a
        tunnel the user just turned off from being torn down for 15 seconds.
        The wait itself uses the monotonic clock via Event.wait, so a Mac
        sleep freezes it and the next check runs within one interval of wake.
        """
        end = time.monotonic() + seconds
        while not self.stop_event.is_set():
            if self.desired_location is None:
                return False
            remaining = end - time.monotonic()
            if remaining <= 0:
                return False
            if self.stop_event.wait(min(0.4, remaining)):
                return True
        return True

    def _ping_ip_edge_failed(self, ip: str) -> bool:
        """Confirm that ip is truly unreachable: 3 attempts with 0.3s gaps.
        Returns True only if ALL 3 attempts fail."""
        for attempt in range(3):
            if self._ping_ip(ip, timeout_s=0.5):
                return False  # it responded — not a real edge
            if attempt < 2:
                time.sleep(0.3)
        return True  # all 3 failed — confirmed edge

    def _find_best_x(
        self, name: str, subnet: str, current_x: int, *, fast: bool = False, deadline: float | None = None
    ) -> tuple[int | None, bool]:
        """Scan for working endpoints. Returns ``(best_x, complete)``.

        fast=True:   return as soon as the FIRST working endpoint is found.
        fast=False:  collect multiple working endpoints, rank by RTT.
        complete=True  means the scan reached a definitive answer (found an
        endpoint, or exhausted all candidates); complete=False means it was cut
        short by the deadline/stop flag before finding anything.
        """
        MAX_WORKING = 5
        start = current_x if 2 <= current_x <= 255 else 2
        scan_range = list(range(start, 256)) + list(range(2, start))
        mode = "Fast" if fast else "Full"

        logging.info("[SCAN] === %s scan %s  subnet=%s.2-255  start_x=%d ===", mode, name, subnet, start)

        # Step 1: multiping full range → (x, avg_rtt_ms) sorted by RTT
        self._set_status(f"[Step 1] Multiping {subnet}.2-255...")
        alive_with_rtt = self._fast_ping_candidates(subnet, 2, 255)
        rtt_map: dict[int, float] = {x: rtt for x, rtt in alive_with_rtt}
        alive_set = set(rtt_map)

        # Build candidate list: alive IPs in RTT order, or full range if no ICMP replies.
        # Crucially, when at least one host answers ICMP but none handshake, we must
        # still fall back to probing the rest of the range — a WireGuard endpoint may
        # drop or rate-limit ICMP while still completing a handshake.
        if not alive_set:
            logging.info("[SCAN] No ICMP responses — will WG-probe all %d addresses.", len(scan_range))
            self._set_status(f"No ping replies; WG-probing all {len(scan_range)} IPs...")
            candidates = scan_range
        else:
            alive_candidates = [x for x, _ in alive_with_rtt]  # RTT-sorted order
            fallback = [x for x in scan_range if x not in alive_set]
            candidates = alive_candidates + fallback
            logging.info(
                "[SCAN] Step 2: WG-probing %d candidate(s) (then %d fallback)",
                len(alive_candidates), len(fallback),
            )
            self._set_status(f"[Step 2] WG probing {len(alive_candidates)} candidate(s)...")

        # Step 2: WG-probe candidates
        working: list[int] = []
        complete = True
        for x in candidates:
            if self.stop_event.is_set():
                complete = False
                break
            if deadline is not None and time.time() >= deadline:
                complete = False
                break
            endpoint_ip = f"{subnet}.{x}"
            self._set_status(f"[Step 2] WG probe {endpoint_ip}...")
            if self._probe_endpoint_with_test_tunnel(name, endpoint_ip):
                working.append(x)
                logging.info("[SCAN] Working endpoint: %s (total: %d)", endpoint_ip, len(working))
                if fast:
                    break  # Fast mode: first hit is enough
                if len(working) >= MAX_WORKING:
                    break  # Collected enough

        if not working:
            if not complete:
                logging.info("[SCAN] %s: scan budget reached before finding an endpoint", name)
            else:
                logging.info("[SCAN] No working endpoint found for %s in %s.2-255", name, subnet)
                self.scan_reasons[name] = "no-ping-replies" if not alive_set else "no-wg-handshake"
            return None, complete

        # Rank by RTT; endpoints without ICMP data sorted last
        working_ranked = sorted(working, key=lambda x: rtt_map.get(x, float("inf")))
        best_x = working_ranked[0]
        rtt_info = [f"{subnet}.{x}({rtt_map.get(x, 0):.0f}ms)" for x in working_ranked]
        logging.info("[SCAN] Working endpoints (by RTT): %s | selected: %s.%d", rtt_info, subnet, best_x)
        self._set_status(f"Best: {subnet}.{best_x} ({len(working_ranked)} working found)")
        return best_x, True

    def _has_valid_x(self, st: dict) -> bool:
        """True if the scan has found a valid current_x (> 1)."""
        return int(st.get("current_x", 0)) > 1

    def _apply_scan_result(self, name: str, result: int | None, reconnect: bool) -> bool:
        if name not in self.locations:
            return False

        with self.state_lock:
            st = self.state["locations"][name]
            old_x = int(st.get("current_x", 0))

            if result is None:
                st["current_x"] = 0
                st["scan_reason"] = self.scan_reasons.get(name, "no-wg-handshake")
                st["last_scan_at"] = int(time.time())
            else:
                st["current_x"] = result
                st["last_known_good_x"] = result
                st["last_scan_at"] = int(time.time())
                st.pop("scan_reason", None)
            self._save_state()

        self._refresh_ui()

        if result is None:
            self._set_status(f"No reachable endpoint found for {name}")
            return False

        new_x = result
        if new_x != old_x:
            self._set_status(f"Updated {name}: x={new_x} (was {old_x})")
        else:
            self._set_status(f"{name}: x={new_x} (unchanged)")

        if reconnect and self._is_root() and self.desired_location == name:
            # Same path as the supervisor: confirm the handshake and egress,
            # and do it under the tunnel lock so a scan cannot race it.
            return self._bring_up(name)

        return True

    def _disconnect_all_action(self) -> None:
        """Tear down all active WireGuard interfaces."""
        if not self._is_root():
            self._warn_needs_privilege()
            return

        if not messagebox.askyesno(
            "Disconnect All",
            "Tear down all active WireGuard interfaces? Your connection will be unprotected.",
        ):
            return

        def _run() -> None:
            with self.tunnel_lock:
                self._connect_gen += 1
                self.desired_location = None
                self.active_location = None
                self.link_phase = "down"
                self._egress_failures = 0
            interfaces = self._list_wg_interfaces()
            if not interfaces:
                self._save_state()
                self._refresh_ui()
                self._set_status("No active WireGuard interfaces to disconnect.")
                return
            failed: list[str] = []
            for iface in interfaces:
                ok, detail = self._teardown_interface(iface)
                if not ok:
                    failed.append(f"{iface} ({detail})")
            self._save_state()
            self._refresh_ui()
            if failed:
                self._set_status(f"Disconnect all incomplete. Failed: {', '.join(failed)}")
            else:
                self._set_status(f"Disconnected all WireGuard interfaces ({len(interfaces)}).")

        threading.Thread(target=_run, daemon=True).start()

    def _nudge_handshake(self, name: str) -> bool:
        """Send traffic so a stale but living tunnel can handshake again."""
        if self.desired_location != name:
            return False
        self._egress_ok()
        time.sleep(2)
        if self.desired_location != name or self.speed_testing:
            return False
        return self._assess_link(name) == "up"

    def _scan_for_replacement(self, name: str) -> bool:
        """Find a new endpoint after the current one failed to come back.

        The current address is tried by `_bring_up` before this runs. This pass
        probes a handful of candidates and remembers where it stopped, so the
        next retry continues through the subnet instead of starting over.
        """
        if name not in self.locations or self.desired_location != name:
            return False
        st = self.state["locations"][name]
        subnet = st["subnet"]
        current_x = int(st.get("current_x", 0))
        self.link_phase = "reconnecting"
        self._refresh_ui()
        self._set_status(f"{name}: searching for a live endpoint...")

        # Drop the dead tunnel first. A probe uses the same private key, and a
        # second session to this server would invalidate the one we still have.
        with self.tunnel_lock:
            if self.desired_location != name:
                return False
            if self._wg_interface_exists(name):
                self._teardown_interface(name)
            self.active_location = None

        alive = self._fast_ping_candidates(subnet, 2, 255)
        if alive:
            candidates = [x for x, _ in alive if x != current_x][:RECOVERY_PROBES_PER_PASS]
            if not candidates:
                candidates = [x for x, _ in alive][:RECOVERY_PROBES_PER_PASS]
            logging.info("[RECOVER] %s: probing ICMP responders %s", name, candidates)
        else:
            cursor = self._recover_cursors.get(name)
            if cursor is None:
                cursor = current_x + 1 if 2 <= current_x < 255 else 2
            skip = current_x if 2 <= current_x <= 255 else None
            candidates, cursor = probe_window(cursor, RECOVERY_PROBES_PER_PASS, skip=skip)
            self._recover_cursors[name] = cursor
            logging.info(
                "[RECOVER] %s: no ICMP replies, probing %s (resume at .%s)",
                name, candidates, cursor,
            )

        gen = self._connect_gen
        for x in candidates:
            if (
                self.stop_event.is_set()
                or self.desired_location != name
                or self._connect_gen != gen
                or self.speed_testing
            ):
                return False
            endpoint_ip = f"{subnet}.{x}"
            self._set_status(f"{name}: probing {endpoint_ip}...")
            if not self._probe_endpoint_with_test_tunnel(name, endpoint_ip):
                continue
            with self.state_lock:
                st["current_x"] = x
                st["last_known_good_x"] = x
                st["last_scan_at"] = int(time.time())
                st.pop("scan_reason", None)
                self._save_state()
            self._set_status(f"{name}: switching to {endpoint_ip}")
            if self.desired_location == name and self._bring_up(name):
                return True
        self._set_status(f"{name}: no new endpoint this pass")
        return False

    def _connection_supervisor_loop(self) -> None:
        """Keep desired_location connected until the user turns it off.

        Fast path: the interface is missing or the handshake is stale, so
        bring the same endpoint back. That covers sleep, Wi-Fi changes, and a
        crashed wireguard-go. Only when that endpoint itself will not handshake
        do we search the subnet, a few addresses at a time.
        """
        self.restore_done.wait()
        attempt = 0
        while not self.stop_event.is_set():
            try:
                if self.speed_testing or not self.desired_location:
                    attempt = 0
                    if self.stop_event.wait(1.0):
                        return
                    continue

                name = self.desired_location
                phase = self._assess_link(name)
                if phase == "up":
                    attempt = 0
                    if self.link_phase != "up" or self.active_location != name:
                        self.active_location = name
                        self.link_phase = "up"
                        self._save_state()
                        self._refresh_ui()
                    if self._scan_jobs == 0:
                        self._set_status(f"{name}: VPN healthy")
                    if self._interruptible_wait(CHECK_INTERVAL_SECONDS):
                        return
                    continue

                if self.desired_location != name or self.speed_testing:
                    continue

                self.link_phase = "reconnecting"
                self._refresh_ui()
                self._set_status(f"{name}: link {phase}, reconnecting")

                restored = False
                if self.speed_testing or self.desired_location != name:
                    continue
                if phase == "stale" and self._nudge_handshake(name):
                    restored = True
                elif not self.speed_testing and self.desired_location == name and self._bring_up(name):
                    restored = True
                if not restored and self.desired_location == name and not self.speed_testing:
                    restored = self._scan_for_replacement(name)

                if restored and self.desired_location == name:
                    attempt = 0
                    self.link_phase = "up"
                    self.active_location = name
                    self._save_state()
                    self._refresh_ui()
                    self._set_status(f"{name}: VPN restored")
                    continue

                if self.desired_location != name:
                    continue
                attempt += 1
                delay = retry_delay(attempt)
                self.link_phase = "reconnecting"
                self._refresh_ui()
                self._set_status(
                    f"{name}: still down, retrying in {delay:.0f}s (attempt {attempt})"
                )
                if self._interruptible_wait(delay):
                    return
            except Exception:
                logging.exception("Connection supervisor error")
                if self.stop_event.wait(RETRY_BASE_SECONDS):
                    return

    def _periodic_refresh_loop(self) -> None:
        """Periodically re-verify every location's endpoint in the background.

        Uses isolated probe interfaces, so it is safe even while a VPN is active.
        It only updates stored state — it never reconnects or disrupts the
        active tunnel.
        """
        # First refresh runs after one full interval so it never competes with
        # the startup scan.
        self.stop_event.wait(PERIODIC_REFRESH_SECONDS)
        while not self.stop_event.is_set():
            try:
                if not self.speed_testing and self._try_begin_scan_job(
                    "Refresh scan in progress. Each location shows SCANNING until it is done."
                ):
                    try:
                        with self.bulk_scan_lock:
                            self._scan_all_locations(verify_last_good=True, fast=True, label="Refresh")
                    finally:
                        self._end_scan_job()
            except Exception:  # pragma: no cover - background loop guard
                logging.exception("Periodic refresh error")
            self.stop_event.wait(PERIODIC_REFRESH_SECONDS)

    def _on_close(self) -> None:
        self.stop_event.set()
        self._save_state()
        self.root.destroy()


def _run_selftest() -> None:
    """Confirm a packaged build can import Tk and see its data directory.

    The report file is written before printing. A windowed Windows build has
    no console, and printing first would hide a startup failure.
    """
    import tkinter
    if IS_WINDOWS:
        tool = f"wireguard={_windows_wireguard_exe() or ''}"
    else:
        tool = f"wg-quick={shutil.which('wg-quick')}"
    text = f"ok tk={tkinter.TkVersion} home={APP_DIR} {tool}\n"
    report = os.environ.get("SURFGUARD_SELFTEST_FILE", "")
    if report:
        Path(report).write_text(text, encoding="utf-8")
    if sys.stdout is not None:
        try:
            print(text, end="")
        except OSError:
            pass


def main() -> None:
    if os.environ.get("SURFGUARD_SELFTEST") == "1":
        _run_selftest()
        return
    if _relaunch_windows_elevated():
        return
    if not CONFS_DIR.exists():
        raise SystemExit(f"Missing conf directory: {CONFS_DIR}")

    root = Tk()
    app = SurfGuardApp(root)
    app._refresh_ui()
    root.mainloop()


if __name__ == "__main__":
    main()
