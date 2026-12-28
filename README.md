# Open IP Address Scanner

A fast asynchronous scanner: it takes a list of IP ranges, checks the addresses over TCP ports and saves only those IPs where a service actually responded.

Running without arguments opens a GUI window with progress by IP, counters for open/closed addresses and a choice of output format (`IP` only or `IP:port`).

## Screenshots

| Dark theme | Light theme |
|---|---|
| ![Dark theme](screenshots/dark.png) | ![Light theme](screenshots/light.png) |

A finished scan of a demo range: the counters and the **Open / Closed** chart show how many IPs and ports are open and closed, the table lists the addresses with confirmed ports, and the log shows the summary.

## Installation

### Option 1 — Download a ready build (Releases)

Open the [Releases](https://github.com/247778754688/dvf-scanner/releases/latest) page and download whichever format is more convenient:

| File | What is inside |
|---|---|
| `ips_scanner.exe` | Standalone 64-bit Windows program (Python is not required) |
| `dvf-scanner-v1.2.0.zip` | ZIP archive: the exe, Python source files, `ip_ranges.txt` and `README.md` |

Unpack the ZIP/RAR archive into any folder and double-click `ips_scanner.exe`.

### Option 2 — Install from source using `git clone`

You need [Git](https://git-scm.com/downloads) and, to run the `.py` files, Python 3.11 or newer.

1. Clone the repository:
   ```bash
   git clone https://github.com/247778754688/dvf-scanner.git
   ```
2. Go to the project folder:
   ```bash
   cd dvf-scanner
   ```
3. Run the program:
   - double-click `ips_scanner.exe` in the folder (Windows, no build step), or
   - run the script directly (any OS):
     ```bash
     python ips_scanner.py --input ip_ranges.txt --output out.txt --format ip
     ```
4. To get future updates later, pull the latest changes:
   ```bash
   git pull
   ```

### Option 3 — Build the standalone exe yourself (optional, PyInstaller 6.22)

```powershell
python -m pip install pyinstaller
python -m PyInstaller --onefile --windowed --name ips_scanner --icon ips_scanner.ico --add-data "ips_scanner.ico;." --hidden-import ips_gui --hidden-import scan_worker --clean ips_scanner.py
Copy-Item dist\ips_scanner.exe .
```

### Linux / macOS

The program runs on any platform where Python ≥3.11 and a graphical UI library exists. macOS needs Tkinter/Tk (e.g., `brew install tk`). Linux requires the `tk-dev` package and a pyinstaller target such as `x86_64-linux-musl`. The pure‑Python source makes building for these platforms trivial.

## Files in the folder

| File | Purpose |
|---|---|
| `ips_scanner.exe` | Ready-to-run Windows program (Python not required) |
| `ips_scanner.py` | Scanner source code (Python 3.11+ standard library only) |
| `ips_gui.py` | GUI source code (tkinter) |
| `scan_worker.py` | Scan worker process started by the GUI (keeps the window responsive) |
| `ips_scanner.ico` | Application icon (window and exe) |
| `ip_ranges.txt` | **Your list of IP ranges** — edit it before running |
| `open_ips.txt` | **Result:** open IPs (or `IP:port` if that format is selected). Cleared on every run |
| `open_ips_ports.txt` | Open `IP:port` pairs (in "both files" mode). Cleared on every run |
| `scanner_ui.json` | Created automatically: the window remembers the latest settings |
| `README.md` | This guide |
| `.gitignore` | Service files for Git (results, window settings, build output) |

## Quick start

1. Open `ip_ranges.txt` (with Notepad) and enter your ranges, for example:

   ```
   192.168.1.0/24
   10.0.0.10-10.0.0.50
   203.0.113.10, 203.0.113.20-30
   ```

   You can also do this directly from the program window with the "Edit" button.
2. Run `ips_scanner.exe` by double-clicking it — a window with settings, progress and the list of found IPs will open.
3. Choose the result format (`IP` or `IP:port`) and click "Start scan". When finished, a summary appears and the result files are next to the exe.

Running the exe with command-line arguments (for example, `ips_scanner.exe --preset web`) works as before — in console mode, without a window.

Result files are cleared at the start of **every** scan and filled again from scratch. Found entries are appended immediately as they are checked, so if you press "Stop", Ctrl+C or the process crashes, already found IPs remain in the files.

## GUI window

- **Theme toggle** — the button in the top-right corner switches the interface between the black (dark) and white (light) theme; the chosen theme is saved to `scanner_ui.json` and restored on the next launch. The window icon and the exe icon use the monochrome reticle from `ips_scanner.ico`.
- **Language toggle** — the **Русский / English** button next to the theme toggle switches all GUI labels, progress, statuses and messages between English and Russian; the choice is saved to `scanner_ui.json` and restored on the next launch.
- **IP range file** — path to the txt file (default: `ip_ranges.txt` next to the exe). Buttons "Browse..." and "Edit" (opens the file in Notepad).
- **Ports** — preset `common`, `web`, `db`, `remote`, `all` or "custom port list" (for example, `22,80,443,8000-8010`).
- **Verification** — "Reliable: verify service response" (default) or "Fast: TCP handshake only".
- **Output format**:
  - `IP (open_ips.txt)` — only addresses are written to `open_ips.txt`, one per line; `open_ips_ports.txt` stays empty;
  - `IP:port (open_ips_ports.txt)` — `open_ips_ports.txt` receives lines like `1.1.1.1:443` (IPv6 — `[2001:db8::1]:443`), `open_ips.txt` stays empty;
  - `Both files` — `open_ips.txt` with addresses and `open_ips_ports.txt` with `IP:port` pairs.
- **TCP timeout, s**, **Verification timeout, s**, **Threads** — the same parameters as `-t`, `--verify-timeout`, `-c` in the console. Threads can be any integer ≥ 1 with no upper limit (very large values are limited only by the OS and network).
- **Probe all ports on every IP (slower)** — disables early exit (analog of `--all-ports`): all ports are checked on all addresses instead of stopping at the first open one.

During a scan the window shows:

- **a large progress line and progress bar** — how many IPs have already been processed out of the total number of addresses in the ranges (percentage is calculated by IP);
- **Open / Closed chart** — two segmented bars that fill in live: by **IPs** (addresses with at least one open port vs. addresses where nothing is open) and by **Ports** (open, closed with RST, and no answer); each bar shows the share of the largest segment, with a legend and exact counts underneath;
- **Total IPs in ranges** — the number of unique addresses after merging the ranges;
- **Processed IPs** — how many addresses have had all required ports checked (an open IP is counted once at least one port is confirmed and its remaining ports are skipped);
- **Open IPs** — addresses where at least one port is confirmed;
- **Closed IPs** — processed addresses where no checked port was confirmed;
- **Port probes** — how many port probes have been performed out of the total (IPs × ports);
- **Open IP:port pairs** — how many `IP:port` pairs are confirmed;
- **Ports closed (RST)** — ports that responded with connection refused;
- **Timeouts** — ports that did not respond within the allotted time;
- **Unverified** — TCP connection was established, but the service did not respond (a proxy/firewall may be present);
- **Errors**, **Skipped ports** (skipped because of early exit after an IP was confirmed open);
- **Speed (IP/s)** — how many IPs are fully processed per second (the CLI shows `IP/s` and `probes/s`), **Elapsed**, **Remaining** (estimated from the current IP processing rate).

At the bottom right there is an "Open IPs" table (address and its confirmed ports, updated live) and a message log. The "Stop" button interrupts the scan while keeping what has been found; starting a new scan clears the result files again. Settings are saved to `scanner_ui.json` next to the exe and restored on the next launch.

The scan itself runs in a separate worker process (`scan_worker.py` in source mode, the same `ips_scanner.exe --scan-worker` in the built version) with below-normal priority: the window is not affected by the scan load and stays responsive even when other programs are busy. The worker keeps transferring found ports and progress to the window in small batches, and "Stop" or closing the window saves everything found so far.

## `ip_ranges.txt` formats

| Entry | Meaning |
|---|---|
| `8.8.8.8` | single address |
| `192.168.1.0/24` | whole subnet (CIDR; `192.168.1.5/24` also works — it is normalized to the subnet boundaries) |
| `10.0.0.10-10.0.0.50` | range from address to address (IPv4 and IPv6) |
| `192.168.1.10-50` | range by the last octet: `192.168.1.10` … `192.168.1.50` |
| `10.0.0.1, 10.0.0.5-10` | several ranges on one line, separated by commas or spaces |
| `# text` | comment to the end of the line |

Overlapping ranges and duplicates are merged automatically. Invalid entries are skipped with a warning; the rest are checked.

## What counts as an "open IP"

An IP is included in the result if a working service is confirmed on **at least one** checked port. By default (`--verify auto`), a TCP handshake alone is not enough — the scanner makes sure that a service actually responded:

- **HTTP/HTTPS ports** (80, 81, 3000, 5000, 2375, 5985, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 9200) — a `HEAD` request is sent and any HTTP response is accepted;
- **CCTV/video ports** (8000, 37777, 6000, 9008, 1935) — checked with several probes: first waiting for a banner (for example, Hikvision SDK on 8000 sends a greeting itself), then the main probe and fallback probes on a new connection while the verification timeout allows:
  - 8000 — HTTP `HEAD`, fallback RTSP `OPTIONS`;
  - 37777 — Dahua DVRIP realm/random request, fallback HTTP `HEAD`;
  - 6000 — X11 connection setup request, fallback HTTP `HEAD`;
  - 9008 — HTTP `HEAD`, fallback RTSP `OPTIONS`;
  - 1935 — RTMP handshake (C0+C1), fallback HTTP `HEAD`;
- **TLS ports** (443, 465, 636, 853, 990, 993, 995, 5061, 5986, 8443, 8883, 9443) — a real TLS handshake is performed; if the port speaks HTTP instead of TLS, a fallback HTTP check is made;
- **banner services** (21 FTP, 22 SSH, 23 Telnet, 25/587 SMTP, 110 POP3, 143 IMAP, 3306 MySQL, 5900 VNC) — the server must send a greeting;
- **special probes**: 53 DNS, 1080 SOCKS5, 1433 MSSQL, 3389 RDP, 445 SMB2, 5432 PostgreSQL, 6379 Redis, 11211 Memcached, 27017 MongoDB;
- **other ports** — wait for a banner for 0.5 s, then send an HTTP `HEAD` request.

Why this matters: many firewalls, NATs and proxies "fake" TCP handshakes for unreachable addresses. Without verification such addresses would show up as open. Service-response verification filters them out. In the final summary, `unverified` means exactly those cases where "TCP connected, but the service did not respond".

Notes:

- TLS verification does not check the certificate and sends no SNI (an IP is scanned, not a domain name);
- for non-standard ports with an unknown protocol (not HTTP, not TLS and without a banner) verification may fail — use `--verify connect` in that case (TCP handshake only, faster, but false positives behind a proxy/firewall are possible);
- port 53 is not included in the `common` preset: DNS proxies in many networks answer requests to any IP:53. If you need it, check it explicitly (`-p 53`) and keep this in mind;
- TCP is checked only; UDP ports are not scanned.

## Ports

By default the `common` preset is used — 35 widespread ports, including typical camera/DVR/NVR and streaming ports (8000, 37777, 6000, 9008, 1935):

```
80, 443, 22, 445, 3389, 8080, 8443, 21, 25, 110, 143, 993, 995,
3306, 5432, 6379, 27017, 23, 81, 587, 465, 1433, 2375, 5900, 5985,
5986, 8000, 37777, 1935, 6000, 9008, 8888, 9000, 9200, 11211
```

The ports in the preset are ordered by likelihood of being open: after the first confirmed port the scanner marks the IP as open and skips its remaining ports (faster). If you need all open ports of every IP, add `--all-ports`.

Other presets (`--preset`):

| Preset | Ports |
|---|---|
| `common` | the 35 ports above (default) |
| `web` | 80, 443, 8080, 8443, 8000, 8008, 8081, 8888 |
| `db` | 1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017 |
| `remote` | 22, 23, 3389, 5900, 5985, 5986 |
| `all` | all 1–65535 (very slow; use with `--all-ports` consciously) |

Custom list: `-p 22,80,443,8000-8010`.

## Command-line options

Run from `cmd`/PowerShell:

```powershell
.\ips_scanner.exe --preset web
```

```powershell
.\ips_scanner.exe --ports 22,80,443,8000-8010
```

```powershell
.\ips_scanner.exe -i other_ranges.txt -o result.txt --all-ports -t 2 -c 1000
```

```powershell
.\ips_scanner.exe --format ip-port -o open_ips_ports.txt
```

| Option | Default | Description |
|---|---|---|
| `-i, --input FILE` | `ip_ranges.txt` next to the exe | file with ranges |
| `-o, --output FILE` | `open_ips.txt` | result file: IPs, or `IP:port` with `--format ip-port` |
| `--details FILE` | `open_ips_ports.txt` | `IP:port` pairs file (with `--format both`) |
| `--format both\|ip\|ip-port` | `both` | `both` — IPs in `-o` and `IP:port` in `--details`; `ip` — only IPs in `-o`; `ip-port` — `IP:port` lines in `-o` |
| `--gui` | — | open the GUI window (same as running without arguments) |
| `--preset NAME` | `common` | `common`, `web`, `db`, `remote`, `all` |
| `-p, --ports LIST` | — | custom port list: `22,80,443,8000-8010` (incompatible with `--preset`) |
| `-t, --timeout SEC` | `1.2` | TCP connection timeout |
| `--verify-timeout SEC` | `1.5` | how long to wait for the service response |
| `-c, --concurrency N` | `800` | number of simultaneous connections (any integer ≥ 1, no upper limit) |
| `-r, --retries N` | `1` | retries on TCP connection timeout (0–10) |
| `--verify auto\|connect` | `auto` | verify the service response or trust TCP only |
| `--all-ports` | off | do not stop at the first open port: check every port on every IP (slower) |
| `--no-details` | off | do not create or touch the ports file |
| `--pause` / `--no-pause` | auto | wait / do not wait for Enter at the end (double-click waits, terminal launch does not) |

The `--input`, `--output` and `--details` paths must be different. Relative paths from the command line are resolved against the current directory; running without arguments opens the GUI window. With `--format ip` or `--format ip-port` both result files are still cleared at the start of the run, but only the selected one is filled.

## Speed and accuracy

- Asynchronous `asyncio` on Windows (Proactor), 800 simultaneous connections by default; addresses are iterated lazily, so memory usage does not depend on the range size.
- Closed ports that answer with RST are filtered out in milliseconds. TCP timeouts are retried (`--retries`) so a slow host is not lost because of a random packet drop.
- After the first port is confirmed, the remaining ports of that IP are skipped (`--all-ports` / the "Probe all ports on every IP (slower)" checkbox disables this).
- The time estimate at the start of a scan is the worst case when nobody responds; actual time is usually shorter.
- On a network with a "faking" TCP proxy (as in some virtual environments), every unconfirmed candidate waits for `--verify-timeout`, so the actual time is closer to the estimate; lowering `--verify-timeout` below 1 s should be done carefully — slow remote servers may not respond in time.
- For large ranges (hundreds of thousands of addresses), use a reasonable port preset (`web`, a custom list): `all` on large subnets takes days.

## Rebuilding the exe

```powershell
python -m pip install pyinstaller
python -m PyInstaller --onefile --windowed --name ips_scanner --icon ips_scanner.ico --add-data "ips_scanner.ico;." --hidden-import ips_gui --hidden-import scan_worker --clean ips_scanner.py
Copy-Item dist\ips_scanner.exe . -Force
```

The build is windowed (`--windowed`): launching without arguments opens the window without a black console, while launching with arguments from cmd/PowerShell attaches the exe to the console and works as a regular console program. `ips_scanner.exe` is a standalone 64-bit Windows executable built with PyInstaller 6.22 (Python 3.14). On the first launch, antivirus/SmartScreen may check it, as with any unsigned exe.

## Scope of use

Scan only your own networks or networks you have permission to test.


