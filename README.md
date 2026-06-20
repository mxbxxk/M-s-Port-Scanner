# Macauly's Advanced Port Scanner v2.0

A professional-grade, multithreaded port scanner with a sleek black & purple
themed GUI. Built in pure Python with the standard library only — **no `pip
install` required**. Runs out of the box on **Windows 11**, macOS, and Linux.

> For **authorised security testing only**. You are responsible for ensuring
> you have explicit permission to scan any target.

---

## Quick Start (Windows 11)

1. Make sure **Python 3.8+** is installed → <https://www.python.org/downloads/windows/>
   (Tick *"Add Python to PATH"* during installation.)
2. Download `macauly_port_scanner.py` to any folder.
3. Double-click the file — or open a terminal and run:
   ```powershell
   python macauly_port_scanner.py
   ```
4. The GUI launches with a black & purple themed window.

No external dependencies. Everything uses the Python standard library
(`socket`, `threading`, `tkinter`, `ipaddress`, `subprocess`, `json`, `csv`).

---

## Features

### Scanning
- **TCP Connect Scan** — reliable, no admin rights required (works for any user).
- **UDP Probe Scan** — sends protocol-aware probes (DNS / NTP / SNMP / etc.)
  and reports `open` or `open|filtered`.
- **Multithreaded** — up to 1000 concurrent workers (configurable).
- **Configurable timeout** and **nmap-style timing templates** (T0–T5).

### Targeting
- Single IP, hostname, or domain.
- **CIDR ranges** — e.g. `192.168.1.0/24`.
- **IP ranges** — e.g. `192.168.1.1-50`.
- Comma-separated lists — e.g. `10.0.0.1, 10.0.0.5, scanme.example.com`.

### Port Profiles (presets)
- Quick (Top 50) / Standard (Top 100)
- Web Apps / Database / Remote Access / Windows-SMB / Mail / DNS-DHCP /
  Cloud-Containers
- All Ports (1–65535)
- **Custom** — e.g. `22,80,443,1000-2000`

### Service Detection
- Built-in **service database** covering 150+ common ports.
- **Banner grabbing** for HTTP, HTTPS, FTP, SSH, SMTP, POP3, IMAP, MySQL,
  Redis, Elasticsearch, Memcached, and more.
- **TTL-based OS fingerprinting** (Windows / Linux / Cisco / Solaris).

### Host Discovery
- ICMP ping sweep before scanning (toggleable).
- Skip unresponsive hosts automatically.

### GUI
- Black & purple themed Tkinter UI (no external widgets needed).
- Three tabs: **Results** (sortable table), **Live Log** (colour-coded),
  **Statistics** (real-time metrics).
- Progress bar, scan-rate counter, duration, open/closed/filtered tallies.
- Sort any column by clicking the header.
- Keyboard shortcuts: `Ctrl+Enter` to start, `Esc` to stop.

### Export
- **TXT** — human-readable per-port summary.
- **CSV** — for spreadsheets / SIEM ingestion.
- **JSON** — structured output with full scan metadata.

---

## Usage Example

1. **Target:** `192.168.1.0/24`
2. **Port Profile:** `Quick (Top 50)`
3. **Scan Type:** `TCP Connect Scan`
4. **Timing:** `T3 - Normal (default)`
5. **Threads:** `100`
6. Tick **Host discovery**, **Banner grabbing**, **OS detection**.
7. Click **▶ START SCAN**.
8. Watch the **Results** tab populate in real time.
9. Click **Export JSON** to save the findings.

---

## Tips for Best Results

| Goal                              | Recommended Setting                          |
|-----------------------------------|----------------------------------------------|
| Fast sweep of common ports        | Quick (Top 50), T4 Aggressive, 200 threads   |
| Thorough audit                    | Standard (Top 100), T3 Normal, 100 threads   |
| Stealthy / low noise              | Quick (Top 50), T1 Sneaky, 10 threads        |
| Scan host that blocks ICMP        | Untick "Host discovery"                      |
| Identify service versions         | Tick "Banner grabbing"                       |
| UDP services (DNS, NTP, SNMP)     | Use "UDP Probe Scan", T3 Normal, 32 threads  |

---

## Keyboard Shortcuts

| Shortcut       | Action         |
|----------------|----------------|
| `Ctrl + Enter` | Start scan     |
| `Esc`          | Stop scan      |
| `Alt + F4`     | Exit           |

---

## Limitations & Notes

- **SYN / half-open scanning** is not included because raw-socket access on
  Windows requires Npcap/WinPcap drivers and administrator rights. TCP
  Connect scanning is fully functional for any user.
- **UDP scanning** is inherently slower and less reliable than TCP — it
  reports `open|filtered` when no response is received (nmap convention).
- **OS detection** is TTL-based and provides a best-effort guess, not a
  definitive fingerprint.
- **Ping** uses the OS `ping` utility. On Windows it uses `-n 1 -w <ms>`.

---

## Legal & Ethical Use

This software is provided for **authorised security testing, education,
and network administration only**. You must have explicit written permission
to scan any system you do not own. Unauthorised port scanning may be illegal
under computer fraud and abuse laws in many jurisdictions.

**The author disclaims all liability for misuse of this software.**

---

*Crafted by **Macauly** · v2.0 · Black & Purple Edition*
