================================================================================
  SurfGuard — WireGuard VPN Manager with Auto-Endpoint Recovery
================================================================================

OVERVIEW
--------
SurfGuard is a cross-platform desktop GUI (Linux, macOS, Windows) for managing
WireGuard VPN connections.
It automatically discovers working endpoint IPs, monitors connection health,
and reconnects when the VPN drops — without any manual intervention.

Key features:
  - One-click connect/disconnect per location
  - Startup IP scan: finds the live endpoint for every location on launch
  - Connection supervisor: checks the tunnel every 5 s. A drop is brought back
    on the same endpoint immediately; only a dead endpoint is re-scanned, and
    the scan continues where it left off instead of retrying the same addresses
  - Periodic refresh: re-verifies endpoints every 30 min in the background
  - Skip-and-retry scanning: a stuck location is deferred and retried at the
    end so it never blocks the other locations
  - Per-location download speed test (auto-reconnects to the fastest)
  - Quick "Check Speed" of the current connection (no VPN changes)
  - Persistent state: remembers last known good IPs and measured speeds
  - Dark themed UI sized for 8 locations


REQUIREMENTS
------------
  All platforms:
    - Python 3.10+  (https://www.python.org/downloads/)
    - tkinter (bundled with the official Windows/macOS Python installer)

  Linux (Ubuntu/Debian):
    - sudo apt install wireguard wireguard-tools
    - sudo apt install python3-tk        # if not already present
    - Root / sudo access (wg-quick requires it)

  macOS:
    - brew install wireguard-tools
    - Root / sudo access (wg-quick requires it)

  Windows:
    - WireGuard for Windows (https://www.wireguard.com/install/)
      Installs wireguard.exe to C:\Program Files\WireGuard\
    - Run as Administrator (required for tunnel management)


DIRECTORY LAYOUT
----------------
  surfguard/
  ├── surfguard.py          Main application
  ├── launch_surfguard.sh   Launcher (handles sudo + venv + reset)
  ├── reset_wireguard.sh    Tears down all active WG interfaces on startup
  ├── requirements.txt      Python dependencies (PyInstaller only)
  ├── readme.txt            This file
  ├── confs/                WireGuard .conf files + private_key.txt
  │   ├── private_key.txt   Your WireGuard private key (one line)
  │   ├── jp-tok.conf
  │   ├── hk-hkg.conf
  │   └── ...
  ├── data/                 Runtime data (auto-created)
  │   ├── state.json        Persisted scan results and settings
  │   └── surfguard.log     Application log
  └── generated/            Runtime-generated .conf files (auto-created)


INSTALLATION
------------
Easy install (recommended)
~~~~~~~~~~~~~~~~~~~~~~~~~~
macOS — double-click dist/SurfGuard.pkg. That one file contains the app,
  Python, and WireGuard. It does not need this folder, Homebrew, or pip.
  Build it on a Mac that already has the tools with:  ./build-macos-pkg.sh
  Opening the installed app asks for your password in Terminal, because
  WireGuard needs it to create the tunnel.

  install-macos.command is the older installer. It still works, but it
  builds a copy out of this folder and downloads Python packages.

Linux — install dist/surfguard_2.0.0_amd64.deb. That one file contains the
  app. WireGuard and the password prompt are installed with it. It does not
  need this folder or pip.
  Build it on Linux with:  ./build-linux-deb.sh
  Install it with:  sudo apt install ./dist/surfguard_2.0.0_amd64.deb
  Opening SurfGuard from the application menu asks for your password, because
  WireGuard needs it to create the tunnel. "sudo surfguard" from a terminal
  also works.

  install-linux.sh is the older installer. It still works, but it copies this
  folder and downloads Python packages.

Windows — double-click dist\SurfGuard-Setup.exe. That one file contains
  the app and Python, and it installs WireGuard for Windows when it is not
  already there. It does not need this folder or pip.
  Build it on Windows with:
      powershell -NoProfile -ExecutionPolicy Bypass -File .\build-windows.ps1
  Opening the installed app asks for Administrator permission, because
  WireGuard needs it to create the tunnel. Settings and the private key are
  kept in %LOCALAPPDATA%\SurfGuard, so installing a newer build does not
  erase them.

  setup.bat is the older installer. It still works, but it uses this folder
  and downloads Python packages. WireGuard for Windows must already be
  installed for that path.

A location you leave connected is restored the next time the app starts.
Disconnect (or Disconnect All) before quitting if you want it to stay down.

Developer / in-place run
~~~~~~~~~~~~~~~~~~~~~~~~
1. Clone or copy this folder to any location on your machine.

2. Create the Python virtual environment and install dependencies:

  Linux / macOS:
      cd /path/to/surfwireguard
      python3 -m venv .venv
      source .venv/bin/activate
      pip install -r requirements.txt

  Windows (Command Prompt or PowerShell, run as Administrator):
      cd C:\path\to\surfwireguard
      python -m venv .venv
      .venv\Scripts\activate
      pip install -r requirements.txt

   Note: requirements.txt installs the two runtime Python packages the app
   actually imports — ping3 (single-host ping checks) and icmplib (batch ping
   scanning on Linux/macOS). On Windows the batch scan uses the system `ping`
   command instead, so no raw sockets or Administrator rights are needed for
   Step 1. PyInstaller is optional and only needed to build a standalone
   binary. You MUST run `pip install -r requirements.txt` after creating the
   venv; skipping it makes the app crash on startup with
   "ModuleNotFoundError: No module named 'ping3'". The system dependencies
   (WireGuard, wireguard-tools on Linux/macOS, and python3-tk) still have to be
   installed via the system package manager — they cannot be managed by pip.

3. Make the launch scripts executable (Linux / macOS only):

      chmod +x launch_surfguard.sh reset_wireguard.sh

4. Place your WireGuard private key in confs/private_key.txt (one line, no
   spaces):

  Linux / macOS:
      echo "YOUR_PRIVATE_KEY_HERE" > confs/private_key.txt
      chmod 600 confs/private_key.txt

  Windows (PowerShell):
      "YOUR_PRIVATE_KEY_HERE" | Out-File -Encoding ascii confs\private_key.txt

5. Ensure confs/ contains a .conf file for each VPN location. Each file must
   follow standard WireGuard syntax and include an [Interface] and [Peer]
   section with an Endpoint line. Example (jp-tok.conf):

      [Interface]
      Address = 10.8.0.2/32
      PrivateKey = <filled at runtime from private_key.txt>
      DNS = 1.1.1.1

      [Peer]
      PublicKey = <server_public_key>
      AllowedIPs = 0.0.0.0/0
      Endpoint = 203.0.113.50:51820

   The PrivateKey value in the .conf files is ignored — it is always injected
   from confs/private_key.txt at connect time.

6. (Optional) If you want to add or remove locations, edit LOCATION_ORDER near
   the top of surfguard.py:

      LOCATION_ORDER = [
          "jp-tok", "hk-hkg", "uk-man", "sg-sng",
          "tw-tai", "de-ber", "ca-tor", "us-lax",
      ]

   Only locations listed here are shown in the UI. Names must match .conf
   filenames without the .conf extension.


RUNNING THE APP
---------------
Linux / macOS:
  Always launch via the provided shell script — it handles sudo escalation,
  activates the venv, resets stale WG interfaces, then starts the app:

      ./launch_surfguard.sh

  To run directly (if already root):

      source .venv/bin/activate
      python3 surfguard.py

Windows (installed app):
  Double-click SurfGuard. It asks for Administrator permission, then opens.
  The program files live under "C:\Program Files\SurfGuard". Your key, scan
  results, and log stay in %LOCALAPPDATA%\SurfGuard.

Windows (this folder):
  Double-click surfguard.bat (it self-elevates to Administrator, activates
  the .venv, and launches surfguard.py). Or manually, from an Administrator
  Command Prompt / PowerShell:

      cd C:\path\to\surfwireguard
      .venv\Scripts\activate
      python surfguard.py

  The app manages tunnels with wireguard.exe. It looks in
  "C:\Program Files\WireGuard\" and then on PATH.

On launch, the app will:
  1. Tear down any active WireGuard interfaces / tunnels.
  2. Scan every listed location to find a live endpoint IP (stuck locations
     are skipped and retried at the end).
  3. Display the discovered IPs in the location list.


USING THE UI
------------
Left panel — LOCATIONS:
  Each row shows:
    [LOCATION BUTTON]  [status]  [endpoint IP:port]  [download speed]

  Button colors:
    Dark green   — currently connected
    Default grey — disconnected, IP found
    Dark red     — IP not found (scan failed)
    Muted purple — scanning in progress (button disabled)

  Click a button to connect. Click again to disconnect.
  Connecting to a different location automatically disconnects the current one.

Right panel — SETTINGS:
  Private key:   Update and save your WireGuard private key.
                 Changes take effect on the next connect.

  Endpoint subnets (a.b.c):
                 The first three octets of each server's IP. Normally set
                 automatically from the .conf files. Edit and click
                 "Save Subnets" only if you need to override them.

  Action buttons:
    Save Subnets    — apply edits made to the subnet fields.
    Reload Confs    — re-read all .conf files from disk without restarting.
    Speed Test      — disconnect the VPN, connect to each location one by one
                      to measure download speed, then reconnect to the fastest.
    Check Speed     — measure the current connection's download speed without
                      changing the VPN (result shown in the status bar).
    Disconnect All  — tear down all active WireGuard interfaces.

Status bar (bottom):
  Shows the current operation — "VPN healthy", scan progress, errors, etc.


HOW THE IP SCAN WORKS
----------------------
WireGuard servers in a cluster share a subnet block and the live endpoint IP
shifts over time. SurfGuard finds the current live IP automatically:

  1. Ping sweep — batch-pings every address in the subnet (x=2..255) and
     ranks the responding hosts by round-trip time. On Linux/macOS this uses
     icmplib (with an OS-ping fallback if icmplib is unavailable); on Windows
     it uses the system `ping` command in parallel — no raw sockets or
     Administrator rights are required, and results match a manual ping.
  2. WG handshake probe — each responding candidate is verified by bringing
     up an isolated WireGuard probe interface (Table=off, PersistentKeepalive=1)
     and waiting for a real handshake (up to HANDSHAKE_PROBE_WAIT_SECONDS).
     Only addresses that complete a handshake are considered working. On
     Windows the handshake is read with wg.exe (shipped next to wireguard.exe).
  3. Selection — candidates are probed in round-trip-time order, so the first
     successful handshake is already the lowest-RTT working endpoint.

Each location is scanned within a fixed per-pass budget
(SCAN_LOCATION_BUDGET_SECONDS). If a location has not resolved within that
budget it is skipped, the remaining locations are scanned, and the stuck one
is retried at the end (up to SCAN_MAX_ROUNDS passes). This guarantees one slow
or stuck location can never block the rest of the list. If a location still
has no result after all rounds, its last-known-good endpoint is kept so it
stays usable.


STATE FILE (data/state.json)
-----------------------------
Stores per-location:
  subnet            — a.b.c prefix
  current_x         — current endpoint octet
  last_known_good_x — last x that completed a successful handshake
  last_scan_at      — Unix timestamp of last scan
  last_connect_ok   — Unix timestamp of last successful connection
  endpoint_port     — UDP port from the .conf file
  download_mbps     — last measured download speed (absent/null = not measured)

Top-level keys:
  active_location   — last connected location name

Delete or edit this file to reset all scan results.


CONNECTION SUPERVISOR
---------------------
While a location is selected, SurfGuard keeps trying to hold that tunnel open
until you disconnect or quit. Checks run every 5 seconds (CHECK_INTERVAL_SECONDS).

A tunnel is healthy only when its WireGuard interface exists, its handshake is
younger than HANDSHAKE_STALE_SECONDS (75 s), and a TCP connection to one of
1.1.1.1:443, 8.8.8.8:53, or 9.9.9.9:443 succeeds. Open-internet access with no
tunnel is not treated as healthy. ICMP is not used for this check, because a
dropped ping used to tear down a tunnel that was still passing traffic.

Recovery order, every time the link is not healthy:
  1. If the handshake is only stale, send traffic and wait 2 s. A living
     tunnel usually handshakes again without a restart.
  2. Bring the same endpoint back up (wg-quick down/up, or the Windows
     service equivalent) and wait for a handshake. This is the common case
     after sleep, a Wi-Fi change, or a crashed wireguard-go, and it finishes
     in a few seconds.
  3. If that endpoint will not handshake, probe a few other addresses in the
     subnet (ICMP responders first). The probe cursor is saved, so the next
     attempt continues through the subnet instead of starting over at the
     same octet. Retries back off from 2 s to at most 15 s.

The real tunnel config sets PersistentKeepalive = 25 so NAT mappings and
handshakes stay warm. Background scans never probe the location you are
holding open: a second session with the same key would kick the live tunnel
off the server. They also wait while a reconnect is in progress.

The banner shows PROTECTED, CONNECTING / RECONNECTING, or UNPROTECTED.
Click the location that is reconnecting to cancel and stay disconnected.


CONSTANTS (top of surfguard.py)
---------------------------------
  CHECK_INTERVAL_SECONDS       = 5     Connection supervisor interval
  HANDSHAKE_STALE_SECONDS      = 75    Handshake older than this is dead
  PERIODIC_REFRESH_SECONDS     = 1800  Background IP refresh interval (30 min)
  PING_TARGET                  = "1.1.1.1"
  HANDSHAKE_PROBE_WAIT_SECONDS = 4     Max wait for a WG handshake per probe
  SCAN_LOCATION_BUDGET_SECONDS = 60    Per-location per-pass scan budget
  SCAN_MAX_ROUNDS              = 3     Retry passes for deferred locations
  RECOVERY_PROBES_PER_PASS     = 6     New addresses tried per reconnect pass
  SPEED_TEST_BYTES             = 3145728  Download payload size (3 MB, adjustable)
  SPEED_TEST_MAX_SECONDS       = 15    Cap on a single speed measurement


WINDOWS NOTES
-------------
How connect/disconnect works on Windows:
  SurfGuard uses wireguard.exe to install and uninstall WireGuard tunnel
  services:
    Connect:    wireguard.exe /installtunnelservice   <generated_conf.conf>
    Disconnect: wireguard.exe /uninstalltunnelservice <tunnel_name>

  This is equivalent to wg-quick up/down on Linux. The tunnel name matches the
  .conf filename stem (e.g. jp-tok for jp-tok.conf).

  Disconnect is synchronous: the app stops the tunnel service first
  (`sc stop WireGuardTunnel$<name>`) and then waits for it to be fully removed
  before reinstalling the same name. wireguard.exe's /uninstalltunnelservice is
  asynchronous on its own, so without this wait a rapid reinstall could fail
  with "Tunnel already installed and running".

  Handshake verification uses wg.exe (resolved next to wireguard.exe) rather
  than a bare `wg` command, so `wg show latest-handshakes` works on Windows
  even when PATH is trimmed in an elevated shell.

Generated conf files on Windows:
  Stored in the generated\ subfolder. File permissions (chmod 600) are not set
  on Windows — ensure the folder is not accessible to other users if security
  is a concern.

Non-admin mode:
  On Windows, if the app is launched without Administrator rights, WireGuard
  commands will fail. A warning dialog will prompt you to relaunch as admin.

Ping behaviour on Windows:
  The batch IP scan (Step 1) uses the system `ping` command in parallel —
  no raw sockets or Administrator rights are required, and the results match
  what a manual `ping` would show. Single-host health checks (e.g. pinging
  1.1.1.1) use the ping3 Python library, which requires elevation (the .bat
  launcher self-elevates, so this is handled automatically).

Windows launcher:
  The installed app asks for Administrator permission itself. From a source
  checkout, use surfguard.bat (self-elevating). The launch_surfguard.sh and
  reset_wireguard.sh scripts are Linux/macOS only.


TROUBLESHOOTING
---------------
App won't start / "Missing conf directory":
  Ensure confs/ exists in the same directory as surfguard.py.

Buttons show "IP NOT FOUND" for all locations:
  The subnets in confs/ may be wrong. Edit them in the Subnets panel, click
  "Save Subnets", then restart the app (or wait for the periodic refresh) so
  the endpoints are re-scanned.

Connect fails — "Root required" (Linux/macOS):
  Open the installed app. It asks for your password (the application menu on
  Linux, Terminal on macOS). From a source checkout, use ./launch_surfguard.sh.

Connect fails — "Admin required" (Windows):
  Start SurfGuard again and choose Yes when Windows asks for permission.
  From a source checkout, right-click surfguard.bat and choose
  "Run as administrator".

Connect fails — wg-quick / wireguard.exe error in status bar:
  Check confs/private_key.txt contains a valid base64 WireGuard private key.
  Check the .conf PublicKey and Endpoint lines are correct.
  Windows: SurfGuard looks for C:\Program Files\WireGuard\wireguard.exe
  and for wireguard.exe on PATH.

Windows: "The system cannot find the file specified" on connect:
  WireGuard for Windows is not installed. Run SurfGuard-Setup.exe again,
  or install WireGuard from https://www.wireguard.com/install/.

Windows: tunnel stays active after closing the app:
  Open Task Manager → Services and stop the WireGuard tunnel service manually,
  or run: wireguard.exe /uninstalltunnelservice <name>  (as Administrator).

Windows: "tunnel already installed and running" during a scan:
  Older builds could hit this when a leftover probe tunnel (WireGuardTunnel$*
  services named <location>-probe) was still stopping and got reinstalled too
  quickly. Current builds wait for full removal first. If you still see it
  after upgrading, clear the leftover probe tunnel manually (as Administrator):
      sc stop WireGuardTunnel$<location>-probe
      wireguard.exe /uninstalltunnelservice <location>-probe

Stale interface on relaunch (Linux/macOS):
  reset_wireguard.sh handles this automatically. Run it manually if needed:
      sudo ./reset_wireguard.sh

View logs:
  Linux/macOS:  tail -f data/surfguard.log
  Windows:      type data\surfguard.log  (or open in any text editor)


================================================================================
