#!/usr/bin/env python3
"""SurfGuard: WireGuard endpoint auto-recovery GUI for Linux, macOS and Windows.

Features:
- Connect/disconnect by location via wg-quick (Linux/macOS) or wireguard.exe (Windows)
- Monitor VPN health every minute
- Auto-scan Endpoint x octet when connectivity fails
- Periodically refresh endpoint candidates in background
- Allow manual update of subnet (a.b.c) and private key
"""

from __future__ import annotations

import json
import logging
import os
import platform
import re
import subprocess
import sys
import threading
import time

import ping3
from dataclasses import dataclass
from pathlib import Path
from tkinter import BOTH, END, LEFT, RIGHT, TOP, W, X, BooleanVar, Button, Entry, Frame, Label, Radiobutton, StringVar, Tk, messagebox


def _resolve_app_dir() -> Path:
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        for candidate in (exe_dir, exe_dir.parent):
            if (candidate / "confs").exists():
                return candidate
        return exe_dir
    return Path(__file__).resolve().parent


APP_DIR = _resolve_app_dir()
CONFS_DIR = APP_DIR / "confs"
GEN_DIR = APP_DIR / "generated"
DATA_DIR = APP_DIR / "data"
STATE_FILE = DATA_DIR / "state.json"
PRIVATE_KEY_FILE = CONFS_DIR / "private_key.txt"
LOG_FILE = DATA_DIR / "surfguard.log"

CHECK_INTERVAL_SECONDS = 60
PERIODIC_REFRESH_SECONDS = 1800
PING_TARGET = "1.1.1.1"
HANDSHAKE_MAX_AGE_SECONDS = 180

IS_WINDOWS = platform.system().lower() == "windows"
# WireGuard for Windows installs wireguard.exe here by default
_WG_EXE = (
    Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "WireGuard" / "wireguard.exe"
    if IS_WINDOWS else None
)

LOCATION_ORDER = [
    "uk-man", "jp-tok", "hk-hkg", "sg-sng", "tw-tai",
    "de-ber", "ca-tor", "us-lax",
]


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
        self.root.geometry("1020x406")
        self.root.resizable(False, False)
        self.root.configure(bg="#1e1e2e")

        GEN_DIR.mkdir(parents=True, exist_ok=True)
        DATA_DIR.mkdir(parents=True, exist_ok=True)

        self._setup_logging()

        self.state = self._load_state()
        self.active_location: str | None = None
        self.private_key = self._load_private_key()
        self.locations = self._load_locations()
        self.startup_notice = ""
        self.stop_event = threading.Event()
        self.ui_lock = threading.Lock()

        self.status_var = StringVar(value="Ready")
        self.key_var = StringVar(value=self.private_key)

        self.location_buttons: dict[str, Button] = {}
        self.location_labels: dict[str, Label] = {}
        self.subnet_entries: dict[str, Entry] = {}
        self.default_button_bg = ""
        self.scanning_locations: set[str] = set()
        self.use_high_ip = BooleanVar(value=self.state.get("use_high_ip", False))

        self._build_ui()
        self._startup_sync_vpn_state()

        # Mark all locations as scanning and refresh UI before threads start
        for name in self._ordered_names():
            self.scanning_locations.add(name)
        self._refresh_ui()

        # Launch startup scan for all locations in background
        threading.Thread(target=self._startup_scan_all, daemon=True).start()

        self.health_thread = threading.Thread(target=self._health_monitor_loop, daemon=True)
        self.health_thread.start()

        self.refresh_thread = threading.Thread(target=self._periodic_refresh_loop, daemon=True)
        self.refresh_thread.start()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        if self.startup_notice:
            self._set_status(self.startup_notice)
        else:
            self._set_status("Running. No connection yet.")

    def _setup_logging(self) -> None:
        logging.basicConfig(
            filename=LOG_FILE,
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s",
        )

    def _set_status(self, text: str) -> None:
        self.status_var.set(text)
        logging.info(text)

    def _load_state(self) -> dict:
        if STATE_FILE.exists():
            try:
                return json.loads(STATE_FILE.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                pass
        return {"locations": {}, "active_location": None}

    def _save_state(self) -> None:
        self.state["active_location"] = self.active_location
        STATE_FILE.write_text(json.dumps(self.state, indent=2), encoding="utf-8")

    def _load_private_key(self) -> str:
        if not PRIVATE_KEY_FILE.exists():
            return ""
        return PRIVATE_KEY_FILE.read_text(encoding="utf-8").strip()

    def _save_private_key(self, key: str) -> None:
        PRIVATE_KEY_FILE.write_text(key.strip() + "\n", encoding="utf-8")
        self.private_key = key.strip()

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
        item.setdefault("subnet", subnet)
        item.setdefault("current_x", x)
        item.setdefault("low_x", 0)
        item.setdefault("high_x", 0)
        item.setdefault("last_known_good_x", x)
        item.setdefault("endpoint_port", loc.endpoint_port)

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
        ACCENT   = "#7c3aed"
        BTN_FG   = "#ffffff"
        BTN_BG   = "#3b3b52"
        LBL_FG   = "#cdd6f4"
        HDR_FG   = "#cba6f7"
        ENTRY_BG = "#313244"
        ENTRY_FG = "#cdd6f4"
        SEP_BG   = "#45475a"
        STATUS_BG = "#181825"

        self.default_button_bg = BTN_BG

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

            btn = Button(
                row, text=name.upper(), width=14,
                font=("Helvetica", 9, "bold"),
                bg=BTN_BG, fg=BTN_FG, activebackground=ACCENT,
                activeforeground=BTN_FG, relief="flat", cursor="hand2",
                command=lambda n=name: self._toggle_connection(n),
            )
            btn.pack(side=LEFT)
            self.location_buttons[name] = btn

            lbl = Label(row, text="", width=52, anchor=W,
                        font=("Helvetica", 9), bg=PANEL, fg=LBL_FG)
            lbl.pack(side=LEFT, padx=(10, 0))
            self.location_labels[name] = lbl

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
        Button(key_row, text="Save", command=self._save_key_action,
               bg=BTN_BG, fg=BTN_FG, activebackground=ACCENT,
               activeforeground=BTN_FG, relief="flat", font=("Helvetica", 9),
               cursor="hand2", padx=8).pack(side=LEFT, padx=(6, 0))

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

        # IP mode
        mode_row = Frame(right, bg=PANEL)
        mode_row.pack(fill=X, pady=(0, 6))
        Label(mode_row, text="IP mode:", width=10, anchor=W,
              font=("Helvetica", 9), bg=PANEL, fg=LBL_FG).pack(side=LEFT)
        for txt, val in (("Low (x)", False), ("High (x+127)", True)):
            Radiobutton(
                mode_row, text=txt, variable=self.use_high_ip, value=val,
                command=self._toggle_ip_mode,
                bg=PANEL, fg=LBL_FG, selectcolor=PANEL,
                activebackground=PANEL, activeforeground=HDR_FG,
                font=("Helvetica", 9),
            ).pack(side=LEFT, padx=(0, 12))

        # Action buttons
        action_row = Frame(right, bg=PANEL)
        action_row.pack(fill=X, pady=(0, 4))
        for txt, cmd in (
            ("Save Subnets",    self._save_subnets_action),
            ("Reload Confs",    self._reload_confs_action),
            ("Scan Active IP",  self._scan_active_now),
            ("Rescan All",       self._scan_all_from_scratch),
        ):
            Button(action_row, text=txt, command=cmd,
                   bg=BTN_BG, fg=BTN_FG, activebackground=ACCENT,
                   activeforeground=BTN_FG, relief="flat",
                   font=("Helvetica", 9), cursor="hand2", padx=10, pady=4,
                   ).pack(side=LEFT, padx=(0, 6))

        # Status bar
        status_bar = Label(self.root, textvariable=self.status_var, anchor=W,
                           bg=STATUS_BG, fg="#a6e3a1",
                           font=("Helvetica", 9), padx=10, pady=5)
        status_bar.pack(side=TOP, fill=X)

    def _refresh_ui(self) -> None:
        CONNECTED_BG   = "#1e6b3c"   # dark green
        DISCONNECTED_BG = "#3b3b52"  # default button
        SCANNING_BG    = "#4a4a60"   # muted
        NOTFOUND_BG    = "#5a2a2a"   # dark red
        BTN_FG         = "#ffffff"

        active = self.active_location
        for name in self._ordered_names():
            loc = self.locations[name]
            st = self.state["locations"].get(name, {})
            scanning = name in self.scanning_locations

            if scanning:
                endpoint = f"{st.get('subnet', '?.?.?')}.?:{loc.endpoint_port}"
                self.location_labels[name].configure(text=f"  SCANNING...  {endpoint}")
                self.location_buttons[name].configure(bg=SCANNING_BG, fg=BTN_FG, state="disabled")
            elif not self._has_valid_x(st):
                self.location_labels[name].configure(text=f"  IP NOT FOUND  {st.get('subnet', '?.?.?')}.?")
                self.location_buttons[name].configure(bg=NOTFOUND_BG, fg=BTN_FG, state="disabled")
            else:
                chosen_x = self._get_chosen_x(st)
                endpoint = f"{st.get('subnet', '0.0.0')}.{chosen_x}:{loc.endpoint_port}"
                low_x = st.get('low_x', '?')
                high_x = st.get('high_x', '?')
                mode = "H" if self.use_high_ip.get() else "L"
                if active == name:
                    status_txt = "\u25cf CONNECTED"
                    btn_bg = CONNECTED_BG
                else:
                    status_txt = "\u25cb disconnected"
                    btn_bg = DISCONNECTED_BG
                self.location_labels[name].configure(
                    text=f"  {status_txt}  {endpoint} [{mode}]  (L:{low_x} H:{high_x})"
                )
                self.location_buttons[name].configure(bg=btn_bg, fg=BTN_FG, state="normal")

    def _save_key_action(self) -> None:
        key = self.key_var.get().strip()
        if not key:
            messagebox.showerror("Invalid Key", "Private key cannot be empty")
            return
        self._save_private_key(key)
        self._set_status("Private key saved")

    def _toggle_ip_mode(self) -> None:
        use_high = self.use_high_ip.get()
        self.state["use_high_ip"] = use_high
        for name, st in self.state["locations"].items():
            st["current_x"] = self._get_chosen_x(st)
        self._save_state()
        self._refresh_ui()
        self._set_status(f"IP mode: {'High (x+127)' if use_high else 'Low (x)'}")

    def _save_subnets_action(self) -> None:
        pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}$")
        for name, entry in self.subnet_entries.items():
            subnet = entry.get().strip()
            if not pattern.match(subnet):
                messagebox.showerror("Invalid subnet", f"{name}: expected a.b.c")
                return
            self.state["locations"][name]["subnet"] = subnet

        self._save_state()
        self._refresh_ui()
        self._set_status("Subnets saved")

    def _reload_confs_action(self) -> None:
        self.locations = self._load_locations()
        self._set_status("Confs reloaded")
        self._refresh_ui()

    def _scan_active_now(self) -> None:
        if not self.active_location:
            messagebox.showinfo("No active VPN", "Connect a location first")
            return

        name = self.active_location
        def _run():
            self._recover_endpoint_full(name, reconnect=True)
        threading.Thread(target=_run, daemon=True).start()

    def _scan_all_from_scratch(self) -> None:
        """Full rescan all locations from current_x through the whole range."""
        def _run():
            self._pre_scan_disconnect_if_needed()
            for name in self._ordered_names():
                self.scanning_locations.add(name)
            self._refresh_ui()
            self._set_status("Rescan all locations...")
            for name in self._ordered_names():
                if self.stop_event.is_set():
                    break
                try:
                    st = self.state["locations"][name]
                    subnet = st["subnet"]
                    current_x = int(st.get("current_x", 2))
                    self._set_status(f"Rescan: {name} ({subnet}.x from {current_x})...")
                    best_x = self._find_best_x(subnet, current_x)
                    self._apply_scan_result(name, best_x, reconnect=(self.active_location == name))
                except Exception as exc:
                    logging.exception("Rescan error for %s: %s", name, exc)
                finally:
                    self.scanning_locations.discard(name)
                    self._refresh_ui()
            self._set_status("Rescan all complete.")
        threading.Thread(target=_run, daemon=True).start()

    def _is_root(self) -> bool:
        if IS_WINDOWS:
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                return False
        return hasattr(os, "geteuid") and os.geteuid() == 0

    def _run_cmd(self, cmd: list[str], timeout: int = 20) -> subprocess.CompletedProcess:
        return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)

    def _list_wg_interfaces(self) -> list[str]:
        result = self._run_cmd(["wg", "show", "interfaces"], timeout=10)
        if result.returncode != 0:
            return []
        return [x for x in result.stdout.strip().split() if x]

    def _teardown_interface(self, iface: str) -> tuple[bool, str]:
        if IS_WINDOWS:
            return self._teardown_interface_windows(iface)

        attempts: list[tuple[list[str], str]] = []
        generated_conf = GEN_DIR / f"{iface}.conf"
        if generated_conf.exists():
            attempts.append((["wg-quick", "down", str(generated_conf)], f"config {generated_conf}"))

        attempts.append((["wg-quick", "down", iface], f"interface {iface}"))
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

        return False, " | ".join(outputs)

    def _teardown_interface_windows(self, iface: str) -> tuple[bool, str]:
        wg_exe = str(_WG_EXE) if (_WG_EXE and _WG_EXE.exists()) else "wireguard"
        result = self._run_cmd([wg_exe, "/uninstalltunnelservice", iface], timeout=30)
        if result.returncode == 0:
            return True, f"wireguard /uninstalltunnelservice {iface}"
        out = (result.stdout + "\n" + result.stderr).strip()
        return False, f"wireguard /uninstalltunnelservice {iface}: {out}"

    def _startup_sync_vpn_state(self) -> None:
        # Requirement: launch with VPN disconnected, so tear down all WG interfaces when possible.
        interfaces = self._list_wg_interfaces()
        if not interfaces:
            self.active_location = None
            return

        if not self._is_root():
            self.active_location = None
            if IS_WINDOWS:
                self.startup_notice = (
                    "Detected active WireGuard tunnel(s) but cannot disconnect without admin rights. "
                    "Run as Administrator to auto-disconnect on startup."
                )
            else:
                self.startup_notice = (
                    "Detected active WireGuard interface(s) but cannot disconnect without root. "
                    "Run with sudo to auto-disconnect on startup."
                )
            return

        failed: list[str] = []
        for iface in interfaces:
            ok, detail = self._teardown_interface(iface)
            if not ok:
                failed.append(f"{iface} ({detail})")

        self.active_location = None
        if failed:
            self.startup_notice = f"Startup disconnect incomplete. Failed: {', '.join(failed)}"
        else:
            self.startup_notice = "Startup: disconnected all active WireGuard interfaces."
        self._save_state()

    def _startup_scan_all(self) -> None:
        """Scan all locations for the correct x on startup, one at a time."""
        self._set_status("Startup: scanning all locations for current endpoints...")
        for name in self._ordered_names():
            if self.stop_event.is_set():
                break
            try:
                st = self.state["locations"][name]
                subnet = st["subnet"]
                current_x = int(st["current_x"])
                self._set_status(f"Startup scan: {name} ({subnet}.x)...")
                best_x = self._find_best_x(subnet, current_x)
                self._apply_scan_result(name, best_x, reconnect=False)
            except Exception as exc:
                logging.exception("Startup scan error for %s: %s", name, exc)
            finally:
                self.scanning_locations.discard(name)
                self._refresh_ui()
        self._set_status("Startup scan complete.")

    def _generate_runtime_conf(self, name: str) -> Path:
        if name not in self.locations:
            raise ValueError(f"Unknown location: {name}")

        loc = self.locations[name]
        st = self.state["locations"][name]
        endpoint_ip = f"{st['subnet']}.{self._get_chosen_x(st)}"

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
            f"AllowedIPs = {loc.allowed_ips}\n"
            f"Endpoint = {endpoint_ip}:{loc.endpoint_port}\n"
        )

        out = GEN_DIR / f"{name}.conf"
        out.write_text(content, encoding="utf-8")
        if not IS_WINDOWS:
            os.chmod(out, 0o600)
        return out

    def _wg_quick_up(self, conf_path: Path) -> tuple[bool, str]:
        if IS_WINDOWS:
            # wireguard.exe /installtunnelservice <conf_path>
            wg_exe = str(_WG_EXE) if (_WG_EXE and _WG_EXE.exists()) else "wireguard"
            result = self._run_cmd([wg_exe, "/installtunnelservice", str(conf_path)], timeout=30)
        else:
            result = self._run_cmd(["wg-quick", "up", str(conf_path)], timeout=30)
        ok = result.returncode == 0
        out = (result.stdout + "\n" + result.stderr).strip()
        return ok, out

    def _wg_quick_down(self, conf_path: Path) -> tuple[bool, str]:
        if IS_WINDOWS:
            # Tunnel is identified by name (conf stem), not path
            wg_exe = str(_WG_EXE) if (_WG_EXE and _WG_EXE.exists()) else "wireguard"
            result = self._run_cmd([wg_exe, "/uninstalltunnelservice", conf_path.stem], timeout=30)
        else:
            result = self._run_cmd(["wg-quick", "down", str(conf_path)], timeout=30)
        ok = result.returncode == 0
        out = (result.stdout + "\n" + result.stderr).strip()
        return ok, out

    def _disconnect_active(self) -> None:
        if not self.active_location:
            return

        ok, out = self._teardown_interface(self.active_location)
        if not ok:
            self._set_status(f"Disconnect failed for {self.active_location}: {out}")
        else:
            self._set_status(f"Disconnected {self.active_location}")
            self.active_location = None

    def _toggle_connection(self, name: str) -> None:
        if not self.private_key:
            messagebox.showerror("Missing key", "private_key.txt is empty")
            return

        if not self._is_root():
            if IS_WINDOWS:
                messagebox.showwarning(
                    "Admin required",
                    "WireGuard commands require Administrator rights.\n"
                    "Right-click the launcher and choose 'Run as administrator'.",
                )
            else:
                messagebox.showwarning(
                    "Root required",
                    "WireGuard commands require root. Run app with sudo.\nExample: sudo python3 surfguard.py",
                )
            return

        if self.active_location == name:
            self._disconnect_active()
            self._refresh_ui()
            self._save_state()
            return

        if self.active_location:
            self._disconnect_active()

        conf = self._generate_runtime_conf(name)
        ok, out = self._wg_quick_up(conf)
        if ok:
            self.active_location = name
            self._set_status(f"Connected {name}")
            self.state["locations"][name]["last_connect_ok"] = int(time.time())
        else:
            self._set_status(f"Connect failed for {name}: {out}")

        self._refresh_ui()
        self._save_state()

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
        return iface in self._list_wg_interfaces()

    def _latest_handshake_age(self, iface: str, peer_public_key: str) -> int | None:
        result = self._run_cmd(["wg", "show", iface, "latest-handshakes"], timeout=10)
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

    def _vpn_healthy(self, name: str) -> tuple[bool, str]:
        if name not in self.locations:
            return False, "unknown location"

        iface_ok = self._wg_interface_exists(name)
        if not iface_ok:
            return False, "interface missing"

        # Internet working means VPN is healthy — don't disconnect for stale handshake alone
        if self._internet_ok_confirmed():
            return True, "ok"

        return False, "internet ping failed"

    def _ping_ip_edge_failed(self, ip: str) -> bool:
        """Confirm that ip is truly unreachable: 3 attempts with 0.3s gaps.
        Returns True only if ALL 3 attempts fail."""
        for attempt in range(3):
            if self._ping_ip(ip, timeout_s=0.5):
                return False  # it responded — not a real edge
            if attempt < 2:
                time.sleep(0.3)
        return True  # all 3 failed — confirmed edge

    def _find_best_x(self, subnet: str, current_x: int) -> tuple[int, int] | None:
        """Scan a.b.c.x (x=2..127) to find low_x where low_x responds, low_x+1 fails,
        and high_x = low_x+127 responds.

        Starts from current_x (last known position) and scans to 127,
        then wraps back to 2 if needed.  If high verification fails,
        resume coarse +5 search for the next cluster.
        Returns (low_x, high_x) or None if no verified pair found.
        """
        start = current_x if 2 <= current_x <= 127 else 2
        # Build scan order: [start..127] then [2..start-1]
        scan_range = list(range(start, 128)) + list(range(2, start))
        # Index of x=127 in scan_range (last stop before the wrap-around begins)
        boundary_idx = 127 - start  # index of value 127 in the first portion

        i = 0
        while i < len(scan_range):
            x = scan_range[i]
            # Coarse: jump by 5 to find any live x
            self._set_status(f"Scanning {subnet}.{x}...")
            if not self._ping_ip_confirmed(f"{subnet}.{x}"):
                next_i = i + 5
                # Always land on x=127 before crossing into the wrapped portion.
                # Without this a +5 jump from e.g. x=125 skips 126-127 and
                # lands directly in [2..start-1], missing a cluster near 127.
                if i < boundary_idx < next_i:
                    next_i = boundary_idx
                i = next_i
                continue

            # Fine: walk +1 to find the edge where x responds and x+1 fails
            low_x = x
            i += 1
            cluster_wraps = False
            while i < len(scan_range):
                nx = scan_range[i]
                # Only fine-walk consecutive values (no wrap boundary in the middle)
                if nx != low_x + 1:
                    # If we walked to 127, check whether 128 also responds
                    if low_x == 127 and self._ping_ip_confirmed(f"{subnet}.128"):
                        self._set_status(
                            f"Cluster extends past 127 ({subnet}.128 responds), resuming coarse from x=2..."
                        )
                        cluster_wraps = True
                    break
                if self._ping_ip_confirmed(f"{subnet}.{nx}"):
                    low_x = nx
                    i += 1
                else:
                    # Edge candidate: confirm with 3x retry, 1s gaps
                    if self._ping_ip_edge_failed(f"{subnet}.{nx}"):
                        break
                    # Retry said it actually responded — keep walking
                    low_x = nx
                    i += 1

            if cluster_wraps:
                continue  # skip verification, resume coarse scan from x=2

            # Verify: check low_x + 127 responds
            high_x = low_x + 127
            self._set_status(f"Verifying {subnet}.{high_x}...")
            if high_x <= 255 and self._ping_ip_confirmed(f"{subnet}.{high_x}"):
                self._set_status(f"Verified: low={low_x}, high={high_x}")
                return (low_x, high_x)

            # High verification failed — resume coarse from current position
            self._set_status(f"High verify failed at {subnet}.{high_x}, continuing search...")
            i += 5

        return None

    def _find_next_x(self, subnet: str, current_low_x: int) -> tuple[int, int] | None:
        """Quick runtime scan: walk +1 from current low_x to find the edge, verify high."""
        if not self._ping_ip_confirmed(f"{subnet}.{current_low_x}"):
            return None

        low_x = current_low_x
        x = current_low_x + 1
        while x <= 127:
            if self._ping_ip_confirmed(f"{subnet}.{x}"):
                low_x = x
                x += 1
            else:
                # Edge candidate: confirm with 3x retry, 1s gaps
                if self._ping_ip_edge_failed(f"{subnet}.{x}"):
                    break
                # Retry said it actually responded — keep walking
                low_x = x
                x += 1

        # If fine walk reached 127 and 128 also responds, cluster extends past scan range
        if low_x == 127 and self._ping_ip_confirmed(f"{subnet}.128"):
            return None  # need full rescan from x=2

        high_x = low_x + 127
        if high_x <= 255 and self._ping_ip_confirmed(f"{subnet}.{high_x}"):
            return (low_x, high_x)
        return None

    def _get_chosen_x(self, st: dict) -> int:
        """Return low_x or high_x based on the current IP mode toggle."""
        if self.use_high_ip.get():
            return int(st.get("high_x", st.get("current_x", 0)))
        return int(st.get("low_x", st.get("current_x", 0)))

    def _has_valid_x(self, st: dict) -> bool:
        """True if the scan has found a valid low_x (> 1)."""
        low = int(st.get("low_x", 0))
        return low > 1

    def _apply_scan_result(self, name: str, result: tuple[int, int] | None, reconnect: bool) -> bool:
        if name not in self.locations:
            return False

        st = self.state["locations"][name]
        old_x = self._get_chosen_x(st)

        if result is None:
            st["low_x"] = 0
            st["high_x"] = 0
            st["current_x"] = 0
            self._save_state()
            self._refresh_ui()
            self._set_status(f"No reachable endpoint found for {name}")
            return False

        low_x, high_x = result
        st["low_x"] = low_x
        st["high_x"] = high_x
        st["current_x"] = self._get_chosen_x(st)
        st["last_known_good_x"] = st["current_x"]
        st["last_scan_at"] = int(time.time())
        self._save_state()
        self._refresh_ui()

        new_x = st["current_x"]
        if new_x != old_x:
            self._set_status(f"Updated {name}: low={low_x} high={high_x} (using {new_x})")
        else:
            self._set_status(f"{name}: low={low_x} high={high_x} (unchanged at {new_x})")

        if reconnect and self._is_root():
            if new_x != old_x or self.active_location != name:
                conf = self._generate_runtime_conf(name)
                self._teardown_interface(name)
                ok, out = self._wg_quick_up(conf)
                if ok:
                    self.active_location = name
                    self._set_status(f"Reconnected {name} after endpoint refresh ({old_x}->{new_x})")
                else:
                    self._set_status(f"Reconnect failed for {name}: {out}")
            else:
                self._set_status(f"{name}: endpoint unchanged ({new_x}), no reconnect needed")

        return True

    def _pre_scan_disconnect_if_needed(self) -> None:
        """If internet is down while VPN is active, disconnect VPN before scanning."""
        if not self.active_location:
            return
        if not self._internet_ok():
            self._set_status("Internet unreachable — disconnecting VPN before scan...")
            self._disconnect_active()
            self._refresh_ui()
            self._save_state()

    def _recover_endpoint_quick(self, name: str, reconnect: bool = False) -> bool:
        """Runtime recovery: fast +1 walk from current low_x."""
        if name not in self.locations:
            return False
        self._pre_scan_disconnect_if_needed()
        self.scanning_locations.add(name)
        self._refresh_ui()
        try:
            st = self.state["locations"][name]
            subnet = st["subnet"]
            low_x = int(st.get("low_x", st.get("current_x", 2)))
            self._set_status(f"Quick scan for {name} ({subnet}.{low_x}+)...")
            result = self._find_next_x(subnet, low_x)
            if result is None:
                self._set_status(f"Quick scan failed for {name}, falling back to full scan...")
                result = self._find_best_x(subnet, low_x)
            return self._apply_scan_result(name, result, reconnect)
        finally:
            self.scanning_locations.discard(name)
            self._refresh_ui()

    def _recover_endpoint_full(self, name: str, reconnect: bool = False) -> bool:
        """Full scan: coarse+fine search with +127 verification."""
        if name not in self.locations:
            return False
        self.scanning_locations.add(name)
        self._refresh_ui()
        try:
            st = self.state["locations"][name]
            subnet = st["subnet"]
            current_x = int(st["current_x"])
            self._set_status(f"Full scan for {name} ({subnet}.x)...")
            best_x = self._find_best_x(subnet, current_x)
            return self._apply_scan_result(name, best_x, reconnect)
        finally:
            self.scanning_locations.discard(name)
            self._refresh_ui()

    def _health_monitor_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                if self.active_location:
                    healthy, reason = self._vpn_healthy(self.active_location)
                    if healthy:
                        self._set_status(f"{self.active_location}: VPN healthy")
                    else:
                        self._set_status(
                            f"{self.active_location}: VPN unhealthy ({reason}), trying recovery"
                        )
                        self._recover_endpoint_quick(self.active_location, reconnect=True)
            except Exception as exc:  # pragma: no cover - background loop guard
                logging.exception("Health monitor error: %s", exc)
            finally:
                self.stop_event.wait(CHECK_INTERVAL_SECONDS)

    def _periodic_refresh_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                for name in self._ordered_names():
                    st = self.state["locations"].get(name, {})
                    subnet = st.get("subnet", "")
                    low_x = int(st.get("low_x", 0))
                    if not subnet or low_x <= 0:
                        continue

                    # Check if low_x is still alive
                    if not self._ping_ip_confirmed(f"{subnet}.{low_x}"):
                        continue

                    # Check if low_x+1 now responds (IP incremented)
                    next_low = low_x + 1
                    if next_low > 127:
                        continue

                    if self._ping_ip_confirmed(f"{subnet}.{next_low}"):
                        next_high = next_low + 127
                        st["low_x"] = next_low
                        if next_high <= 255 and self._ping_ip_confirmed(f"{subnet}.{next_high}"):
                            st["high_x"] = next_high
                        else:
                            st["high_x"] = next_low
                        st["current_x"] = self._get_chosen_x(st)
                        st["last_known_good_x"] = st["current_x"]
                        st["last_scan_at"] = int(time.time())
                        self._save_state()
                        self._refresh_ui()
                        self._set_status(
                            f"Periodic: {name} bumped low:{low_x}->{next_low} high:{st['high_x']}"
                        )

                self._set_status("Periodic refresh complete")
            except Exception as exc:  # pragma: no cover
                logging.exception("Periodic refresh error: %s", exc)
            finally:
                self.stop_event.wait(PERIODIC_REFRESH_SECONDS)

    def _on_close(self) -> None:
        self.stop_event.set()
        self._save_state()
        self.root.destroy()


def main() -> None:
    if not CONFS_DIR.exists():
        raise SystemExit(f"Missing conf directory: {CONFS_DIR}")

    root = Tk()
    app = SurfGuardApp(root)
    app._refresh_ui()
    root.mainloop()


if __name__ == "__main__":
    main()
