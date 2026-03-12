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
  - Health monitor: checks VPN every 60 s and auto-recovers if it drops
  - Periodic refresh: silently tracks IP shifts every 30 min in the background
  - Low/High IP mode: toggle between the low edge (x) or high edge (x+127) of
    a server cluster
  - Persistent state: remembers last known good IPs across restarts
  - "Rescan All (x=2)": force a fresh full scan bypassing saved state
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

   Note: requirements.txt only contains PyInstaller (optional — needed only to
   build a standalone binary). The app itself uses only the Python standard
   library, so pip install has nothing to install for normal use. The two
   runtime system dependencies (wireguard-tools and python3-tk) must be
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

Windows:
  Right-click Command Prompt or PowerShell and choose "Run as administrator",
  then:

      cd C:\path\to\surfwireguard
      .venv\Scripts\activate
      python surfguard.py

  Or create a shortcut to surfguard.py, open its Properties, click
  "Advanced...", and tick "Run as administrator".

  Note: There is no .sh launcher on Windows. The app manages WireGuard
  tunnels directly via wireguard.exe, which must be in:
      C:\Program Files\WireGuard\wireguard.exe
  If you installed WireGuard to a different path, edit the _WG_EXE constant
  near the top of surfguard.py.

On launch, the app will:
  1. Tear down any active WireGuard interfaces / tunnels.
  2. Scan every listed location to find a live endpoint IP.
  3. Display the discovered IPs in the location list.


USING THE UI
------------
Left panel — LOCATIONS:
  Each row shows:
    [LOCATION BUTTON]  [status]  [endpoint IP:port]  [L/H mode]  (L:low H:high)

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

  IP mode:
    Low (x)      Connect to the low edge of the server cluster (default).
    High (x+127) Connect to the high edge of the cluster.
                 Switching mode updates current_x for all locations immediately.

  Action buttons:
    Save Subnets    — apply edits made to the subnet fields.
    Reload Confs    — re-read all .conf files from disk without restarting.
    Scan Active IP  — force an immediate re-scan of the connected location.
    Rescan All (x=2)— force a full re-scan of every location starting from
                      x=2, ignoring any saved state.

Status bar (bottom):
  Shows the current operation — "VPN healthy", scan progress, errors, etc.


HOW THE IP SCAN WORKS
----------------------
WireGuard servers in a cluster share a /25 subnet block. The server IP shifts
over time. SurfGuard finds the current live IP automatically:

  1. Coarse scan — pings every 5th address (x=2,7,12,...,127) until one
     responds.
  2. Fine walk — steps +1 from that address to find the cluster's low edge
     (where x responds but x+1 does not after 3 confirmation pings).
  3. Verification — pings low_x + 127 to confirm the high edge also responds.
     If it doesn't, the coarse scan resumes further along.
  4. Wrap-around — if no cluster is found between current_x and 127, the scan
     wraps back to x=2 and covers the remainder.
  5. x=128 check — if the fine walk reaches 127 and .128 also responds, the
     cluster straddles the 127 boundary. SurfGuard flags this and restarts the
     coarse scan from x=2 to find the true low edge.

All ping decisions use multiple confirmation attempts to avoid acting on
transient packet loss.


STATE FILE (data/state.json)
-----------------------------
Stores per-location:
  subnet          — a.b.c prefix
  current_x       — last used x octet
  low_x           — discovered low edge of the cluster
  high_x          — discovered high edge (low_x + 127)
  last_known_good_x — last x that resulted in a successful connection
  last_scan_at    — Unix timestamp of last scan
  endpoint_port   — UDP port from the .conf file

Top-level keys:
  active_location — last connected location name
  use_high_ip     — IP mode toggle (true = High/x+127)

Delete or edit this file to reset all scan results.


HEALTH MONITOR
--------------
Every 60 seconds (CHECK_INTERVAL_SECONDS), when a VPN is active, SurfGuard:
  1. Checks whether the WireGuard interface exists.
  2. Pings 1.1.1.1 three times with 2 s gaps. If any ping succeeds, the VPN
     is considered healthy.
  3. If all three pings fail, SurfGuard runs a quick +1 walk from the current
     low_x to find the next live IP, then reconnects if the IP has changed.

This avoids false reconnects caused by brief internet blips.


CONSTANTS (top of surfguard.py)
---------------------------------
  CHECK_INTERVAL_SECONDS   = 60     Health monitor interval
  PERIODIC_REFRESH_SECONDS = 1800   Background IP refresh interval (30 min)
  PING_TARGET              = "1.1.1.1"
  HANDSHAKE_MAX_AGE_SECONDS= 180    (defined but not used for disconnect)


WINDOWS NOTES
-------------
How connect/disconnect works on Windows:
  SurfGuard uses wireguard.exe to install and uninstall WireGuard tunnel
  services:
    Connect:    wireguard.exe /installtunnelservice   <generated_conf.conf>
    Disconnect: wireguard.exe /uninstalltunnelservice <tunnel_name>

  This is equivalent to wg-quick up/down on Linux. The tunnel name matches the
  .conf filename stem (e.g. jp-tok for jp-tok.conf).

Generated conf files on Windows:
  Stored in the generated\ subfolder. File permissions (chmod 600) are not set
  on Windows — ensure the folder is not accessible to other users if security
  is a concern.

Non-admin mode:
  On Windows, if the app is launched without Administrator rights, WireGuard
  commands will fail. A warning dialog will prompt you to relaunch as admin.

Ping behaviour on Windows:
  The Windows ping command uses -n (count) and -w (milliseconds). SurfGuard
  automatically uses the correct flags per platform — no configuration needed.

No shell launcher on Windows:
  launch_surfguard.sh and reset_wireguard.sh are Linux/macOS scripts. On
  Windows, launch surfguard.py directly from an Administrator terminal.


TROUBLESHOOTING
---------------
App won't start / "Missing conf directory":
  Ensure confs/ exists in the same directory as surfguard.py.

Buttons show "IP NOT FOUND" for all locations:
  The subnets in confs/ may be wrong. Edit them in the Subnets panel and click
  "Save Subnets", then "Rescan All (x=2)".

Connect fails — "Root required" (Linux/macOS):
  Launch via ./launch_surfguard.sh (it escalates to sudo automatically).

Connect fails — "Admin required" (Windows):
  Right-click your terminal or the app shortcut and choose
  "Run as administrator".

Connect fails — wg-quick / wireguard.exe error in status bar:
  Check confs/private_key.txt contains a valid base64 WireGuard private key.
  Check the .conf PublicKey and Endpoint lines are correct.
  Windows: confirm wireguard.exe is at C:\Program Files\WireGuard\wireguard.exe
  or update _WG_EXE in surfguard.py.

Windows: "The system cannot find the file specified" on connect:
  WireGuard for Windows is not installed, or wireguard.exe is not in the
  expected path. Download from https://www.wireguard.com/install/ and
  reinstall, or update _WG_EXE near the top of surfguard.py.

Windows: tunnel stays active after closing the app:
  Open Task Manager → Services and stop the WireGuard tunnel service manually,
  or run: wireguard.exe /uninstalltunnelservice <name>  (as Administrator).

Stale interface on relaunch (Linux/macOS):
  reset_wireguard.sh handles this automatically. Run it manually if needed:
      sudo ./reset_wireguard.sh

View logs:
  Linux/macOS:  tail -f data/surfguard.log
  Windows:      type data\surfguard.log  (or open in any text editor)


================================================================================
