#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════════════════╗
║                                                                            ║
║          M A C A U L Y ' S   A D V A N C E D   P O R T   S C A N N E R     ║
║                                                                            ║
║   Version : 2.0                                                            ║
║   Author  : Macauly                                                        ║
║                                                                            ║
║   A professional-grade port scanner featuring:                             ║
║     • TCP Connect and UDP probe scanning                                   ║
║     • Multithreaded high-performance probing                               ║
║     • Service detection with banner grabbing                               ║
║     • Host discovery via ICMP ping                                         ║
║     • TTL-based OS fingerprinting                                          ║
║     • CIDR / IP-range / hostname target parsing                            ║
║     • Configurable timing templates                                        ║
║     • Real-time results with color-coded states                            ║
║     • Export to TXT / CSV / JSON                                           ║
║     • Sleek black & purple themed GUI                                      ║
║                                                                            ║
║   IMPORTANT: For AUTHORIZED security testing only.                         ║
║   The author disclaims all liability for misuse of this software.          ║
║                                                                            ║
╚══════════════════════════════════════════════════════════════════════════╝
"""

import os
import sys
import re
import socket
import threading
import queue
import time
import json
import csv
import ipaddress
import subprocess
import platform
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from tkinter import (
    Tk, ttk, filedialog, messagebox, scrolledtext, Menu, Toplevel,
    BOTH, X, Y, LEFT, RIGHT, TOP, BOTTOM, END, NONE, W, E, N, S,
    DISABLED, NORMAL, StringVar, IntVar, BooleanVar, DoubleVar,
)

# ============================================================================
#  CONFIGURATION
# ============================================================================

VERSION = "2.0"
AUTHOR  = "Macauly"
APP_NAME = "Macauly's Advanced Port Scanner"

# --- Black & Purple Theme Palette ---------------------------------------------
COLOR_BG          = "#0a0a0f"   # Deep void black
COLOR_BG_ALT      = "#15151f"   # Slightly lifted black
COLOR_BG_ENTRY    = "#1f1f2e"   # Input fields
COLOR_FG          = "#e0d4ff"   # Soft purple-white text
COLOR_FG_DIM      = "#9d8fbf"   # Dimmed text
COLOR_ACCENT      = "#9d4edd"   # Primary purple
COLOR_ACCENT_DARK = "#5a189a"   # Dark purple
COLOR_ACCENT_LITE = "#c77dff"   # Light purple
COLOR_SUCCESS     = "#c77dff"   # Open ports
COLOR_DANGER      = "#ff006e"   # Errors / Stop
COLOR_WARNING     = "#ffbe0b"   # Filtered / Warnings
COLOR_INFO        = "#00b4d8"   # Info / Hosts
COLOR_BORDER      = "#3c1361"   # Borders

# --- Common Port Services Database --------------------------------------------
PORT_SERVICES = {
    7:    ("echo",         "tcp"),
    9:    ("discard",      "tcp"),
    13:   ("daytime",      "tcp"),
    17:   ("qotd",         "tcp"),
    19:   ("chargen",      "tcp"),
    20:   ("ftp-data",     "tcp"),
    21:   ("ftp",          "tcp"),
    22:   ("ssh",          "tcp"),
    23:   ("telnet",       "tcp"),
    25:   ("smtp",         "tcp"),
    37:   ("time",         "tcp"),
    42:   ("nameserver",   "tcp"),
    43:   ("whois",        "tcp"),
    49:   ("tacacs",       "tcp"),
    53:   ("dns",          "udp"),
    67:   ("dhcp-server",  "udp"),
    68:   ("dhcp-client",  "udp"),
    69:   ("tftp",         "udp"),
    70:   ("gopher",       "tcp"),
    79:   ("finger",       "tcp"),
    80:   ("http",         "tcp"),
    88:   ("kerberos",     "tcp"),
    102:  ("iso-tsap",     "tcp"),
    110:  ("pop3",         "tcp"),
    111:  ("rpcbind",      "tcp"),
    113:  ("ident",        "tcp"),
    119:  ("nntp",         "tcp"),
    123:  ("ntp",          "udp"),
    135:  ("msrpc",        "tcp"),
    137:  ("netbios-ns",   "udp"),
    138:  ("netbios-dgm",  "udp"),
    139:  ("netbios-ssn",  "tcp"),
    143:  ("imap",         "tcp"),
    161:  ("snmp",         "udp"),
    162:  ("snmptrap",     "udp"),
    179:  ("bgp",          "tcp"),
    194:  ("irc",          "tcp"),
    389:  ("ldap",         "tcp"),
    443:  ("https",        "tcp"),
    445:  ("microsoft-ds", "tcp"),
    465:  ("smtps",        "tcp"),
    500:  ("isakmp",       "udp"),
    514:  ("syslog",       "udp"),
    515:  ("printer",      "tcp"),
    520:  ("router",       "udp"),
    587:  ("submission",   "tcp"),
    591:  ("filemaker",    "tcp"),
    593:  ("http-rpc",     "tcp"),
    623:  ("ipmi",         "udp"),
    631:  ("ipp",          "tcp"),
    636:  ("ldaps",        "tcp"),
    646:  ("ldp",          "tcp"),
    873:  ("rsync",        "tcp"),
    990:  ("ftps",         "tcp"),
    992:  ("telnets",      "tcp"),
    993:  ("imaps",        "tcp"),
    995:  ("pop3s",        "tcp"),
    1080: ("socks",        "tcp"),
    1099: ("rmiregistry",  "tcp"),
    1194: ("openvpn",      "udp"),
    1433: ("mssql",        "tcp"),
    1434: ("mssql-m",      "udp"),
    1521: ("oracle",       "tcp"),
    1723: ("pptp",         "tcp"),
    1725: ("stream-ntsys", "tcp"),
    1812: ("radius",       "udp"),
    1900: ("upnp",         "udp"),
    2049: ("nfs",          "tcp"),
    2375: ("docker",       "tcp"),
    2376: ("docker-tls",   "tcp"),
    2483: ("oracle-tls",   "tcp"),
    2484: ("oracle-ssl",   "tcp"),
    3000: ("node-http",    "tcp"),
    3128: ("squid",        "tcp"),
    3268: ("ldap-global",  "tcp"),
    3306: ("mysql",        "tcp"),
    3389: ("rdp",          "tcp"),
    3478: ("stun",         "udp"),
    4369: ("epmd",         "tcp"),
    5000: ("upnp-5000",    "tcp"),
    5060: ("sip",          "udp"),
    5432: ("postgresql",   "tcp"),
    5666: ("nrpe",         "tcp"),
    5672: ("amqp",         "tcp"),
    5800: ("vnc-http",     "tcp"),
    5900: ("vnc",          "tcp"),
    5901: ("vnc-1",        "tcp"),
    5984: ("couchdb",      "tcp"),
    5985: ("wsman",        "tcp"),
    5986: ("wsmans",       "tcp"),
    6000: ("x11",          "tcp"),
    6379: ("redis",        "tcp"),
    6443: ("k8s-api",      "tcp"),
    6660: ("irc-6660",     "tcp"),
    6667: ("irc-6667",     "tcp"),
    6697: ("ircs",         "tcp"),
    7000: ("cassandra",    "tcp"),
    7001: ("weblogic",     "tcp"),
    7474: ("neo4j",        "tcp"),
    7547: ("cwmp",         "tcp"),
    8000: ("http-alt",     "tcp"),
    8080: ("http-proxy",   "tcp"),
    8081: ("http-8081",    "tcp"),
    8086: ("influxdb",     "tcp"),
    8088: ("http-8088",    "tcp"),
    8161: ("activemq",     "tcp"),
    8443: ("https-alt",    "tcp"),
    8500: ("consul",       "tcp"),
    8616: ("asterix",      "tcp"),
    8888: ("http-8888",    "tcp"),
    9000: ("sonar",        "tcp"),
    9042: ("cassandra-cql","tcp"),
    9090: ("websm",        "tcp"),
    9092: ("kafka",        "tcp"),
    9100: ("jetdirect",    "tcp"),
    9200: ("elasticsearch","tcp"),
    9300: ("es-transport", "tcp"),
    9418: ("git",          "tcp"),
    9999: ("abyss",        "tcp"),
    10000:("webmin",       "tcp"),
    11211:("memcached",    "tcp"),
    15672:("rabbitmq-mgmt","tcp"),
    16992:("amt",          "tcp"),
    27017:("mongodb",      "tcp"),
    27018:("mongodb-web",  "tcp"),
    50070:("hadoop-nn",    "tcp"),
}

# --- Scan Presets -------------------------------------------------------------
PRESET_PORTS = {
    "Quick (Top 50)": [
        7, 20, 21, 22, 23, 25, 53, 69, 80, 88, 110, 111, 135, 139, 143, 161,
        389, 443, 445, 465, 514, 587, 631, 636, 873, 993, 995, 1080, 1433,
        1521, 1723, 2049, 2375, 3000, 3306, 3389, 4369, 5000, 5432, 5666,
        5900, 5985, 6379, 7001, 8000, 8080, 8443, 8888, 9090, 9200, 27017
    ],
    "Standard (Top 100)": [
        7, 9, 13, 20, 21, 22, 23, 25, 26, 37, 53, 69, 70, 79, 80, 81, 88, 110,
        111, 113, 119, 123, 135, 137, 138, 139, 143, 161, 162, 179, 194, 389,
        443, 445, 465, 500, 514, 515, 587, 631, 636, 646, 873, 990, 992, 993,
        995, 1080, 1099, 1194, 1433, 1434, 1521, 1723, 1900, 2049, 2375, 2376,
        3000, 3128, 3268, 3306, 3389, 3478, 4369, 5000, 5060, 5432, 5666, 5672,
        5800, 5900, 5901, 5984, 5985, 5986, 6000, 6379, 6443, 7000, 7001, 7474,
        8000, 8080, 8081, 8086, 8088, 8161, 8443, 8500, 8888, 9000, 9042, 9090,
        9092, 9100, 9200, 9300, 9418, 9999, 10000, 11211, 27017, 50070
    ],
    "Web Applications": [80, 81, 443, 3000, 4567, 5000, 5601, 7001, 8000, 8008,
                         8080, 8081, 8088, 8090, 8161, 8181, 8443, 8500, 8888,
                         9000, 9090, 9091, 10000],
    "Database Servers": [1433, 1434, 1521, 1830, 2375, 3306, 5432, 5984, 6379,
                         7000, 7474, 8086, 8161, 8529, 9042, 9080, 9200, 9300,
                         11211, 15672, 27017, 27018, 50070],
    "Remote Access":    [22, 23, 3389, 5800, 5900, 5901, 5902, 5985, 5986,
                         8888, 9999],
    "Windows / SMB":    [88, 135, 137, 138, 139, 389, 445, 464, 593, 636,
                         1433, 1434, 3268, 3269, 3389, 5985, 5986, 9389],
    "Mail Servers":     [25, 110, 143, 465, 587, 993, 995, 2525],
    "DNS / DHCP":       [53, 67, 68, 5353, 5355],
    "Cloud / Containers": [2375, 2376, 4243, 5000, 6443, 7000, 7001, 8080,
                            8443, 8500, 9090, 10250, 10255, 30000],
    "All Ports (1-65535)": "range:1-65535",
}

# --- Timing Templates (nmap-style) --------------------------------------------
TIMING_TEMPLATES = {
    "T0 - Paranoid (slow, stealthy)":   5.0,
    "T1 - Sneaky (15s between probes)": 15.0,
    "T2 - Polite (slower, less noisy)": 0.4,
    "T3 - Normal (default)":            1.0,
    "T4 - Aggressive (fast)":           0.5,
    "T5 - Insane (very fast)":          0.2,
}


# ============================================================================
#  SCANNER ENGINE
# ============================================================================

class ScanResult:
    """Single scan result for one (host, port) pair."""
    __slots__ = ("host", "port", "protocol", "state", "service", "banner",
                 "latency", "timestamp", "extra")

    def __init__(self, host, port, protocol="tcp", state="closed",
                 service="", banner="", latency=0.0, extra=None):
        self.host = host
        self.port = port
        self.protocol = protocol
        self.state = state      # open, closed, filtered, open|filtered, error
        self.service = service
        self.banner = banner
        self.latency = latency
        self.timestamp = datetime.now().isoformat()
        self.extra = extra or {}


class PortScannerEngine:
    """Thread-safe scanning engine.

    Designed to run in a background worker thread and emit results
    through a callback so the GUI thread never blocks on network I/O.
    """

    def __init__(self):
        self.stop_event = threading.Event()
        self.is_scanning = False
        self.stats = self._fresh_stats()

    # -- internal helpers ------------------------------------------------------
    @staticmethod
    def _fresh_stats():
        return {
            "scanned":   0,
            "open":      0,
            "closed":    0,
            "filtered":  0,
            "errors":    0,
            "hosts":     0,
            "start_time": 0.0,
            "end_time":   0.0,
        }

    def stop(self):
        self.stop_event.set()

    def reset(self):
        self.stop_event.clear()
        self.is_scanning = False
        self.stats = self._fresh_stats()

    # -- target / port parsing -------------------------------------------------
    def resolve_host(self, hostname):
        try:
            return socket.gethostbyname(hostname)
        except (socket.gaierror, socket.herror):
            return None

    def parse_ports(self, port_str):
        """Parse strings like '80,443,1000-2000' into a sorted unique list."""
        ports = set()
        for part in port_str.split(','):
            part = part.strip()
            if not part:
                continue
            if '-' in part:
                try:
                    a, b = part.split('-', 1)
                    a, b = int(a), int(b)
                    if a > b:
                        a, b = b, a
                    for p in range(max(1, a), min(65535, b) + 1):
                        ports.add(p)
                except ValueError:
                    continue
            else:
                try:
                    p = int(part)
                    if 1 <= p <= 65535:
                        ports.add(p)
                except ValueError:
                    continue
        return sorted(ports)

    def parse_targets(self, target_str):
        """Parse comma-separated list of: IP, hostname, CIDR, or IP range."""
        targets = []
        for raw in target_str.split(','):
            t = raw.strip()
            if not t:
                continue
            # CIDR
            if '/' in t:
                try:
                    net = ipaddress.ip_network(t, strict=False)
                    for ip in net.hosts():
                        targets.append(str(ip))
                    # Edge case: /32 or /31 networks have no hosts() entries
                    if not targets and net.num_addresses == 1:
                        targets.append(str(net.network_address))
                    elif not targets and net.num_addresses == 2:
                        targets.append(str(net.network_address))
                        targets.append(str(net.broadcast_address))
                    continue
                except ValueError:
                    pass
                # fall through if not valid CIDR
            # Range like 192.168.1.1-50 or 192.168.1.1-192.168.1.50
            if re.search(r'\d+-\d+', t) and '.' in t:
                try:
                    base, end = t.rsplit('.', 1)
                    if '-' in end:
                        a, b = end.split('-', 1)
                        a, b = int(a), int(b)
                        if a > b:
                            a, b = b, a
                        for i in range(a, b + 1):
                            ip_str = f"{base}.{i}"
                            # Validate the assembled IP
                            try:
                                ipaddress.ip_address(ip_str)
                                targets.append(ip_str)
                            except ValueError:
                                pass
                        continue
                except (ValueError, IndexError):
                    pass
            # Plain IP or hostname
            try:
                ipaddress.ip_address(t)
                targets.append(t)
                continue
            except ValueError:
                pass
            resolved = self.resolve_host(t)
            if resolved:
                targets.append(resolved)
            else:
                # Keep unresolved so the user sees the failure in the log
                targets.append(t)
        # Deduplicate while preserving order
        seen = set()
        out = []
        for t in targets:
            if t not in seen:
                seen.add(t)
                out.append(t)
        return out

    # -- probing primitives ----------------------------------------------------
    def _build_probe(self, port, host):
        """Return a protocol-specific probe payload (bytes) for known services."""
        host_b = host.encode('ascii', 'replace')
        probes = {
            80:   b"GET / HTTP/1.0\r\nHost: " + host_b + b"\r\nUser-Agent: MacaulyScan/2.0\r\n\r\n",
            443:  b"GET / HTTP/1.0\r\nHost: " + host_b + b"\r\nUser-Agent: MacaulyScan/2.0\r\n\r\n",
            8080: b"GET / HTTP/1.0\r\nHost: " + host_b + b"\r\nUser-Agent: MacaulyScan/2.0\r\n\r\n",
            8000: b"GET / HTTP/1.0\r\nHost: " + host_b + b"\r\nUser-Agent: MacaulyScan/2.0\r\n\r\n",
            8443: b"GET / HTTP/1.0\r\nHost: " + host_b + b"\r\nUser-Agent: MacaulyScan/2.0\r\n\r\n",
            8888: b"GET / HTTP/1.0\r\nHost: " + host_b + b"\r\nUser-Agent: MacaulyScan/2.0\r\n\r\n",
            25:   b"QUIT\r\n",
            21:   b"QUIT\r\n",
            22:   b"",   # SSH sends banner immediately on connect
            23:   b"",   # Telnet
            110:  b"QUIT\r\n",
            143:  b"A1 LOGOUT\r\n",
            3306: b"",   # MySQL sends handshake
            3389: b"",   # RDP
            6379: b"PING\r\n",
            27017: b"",
            11211: b"version\r\n",
            9200: b"GET / HTTP/1.0\r\n\r\n",
            5432: b"",
            139:  b"",
            445:  b"",
            161:  b"\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa5"
                  b"\x19\x02\x04\x71\x92\xc8\x1e\x02\x01\x00\x02\x01\x00\x30"
                  b"\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x01\x01\x00\x00",
        }
        return probes.get(port, b"\r\n")

    def grab_banner(self, sock, host, port, timeout=2.0):
        """Attempt to grab a service banner from an already-connected socket."""
        try:
            sock.settimeout(timeout)
            probe = self._build_probe(port, host)
            if probe:
                try:
                    sock.sendall(probe)
                except (OSError, socket.error):
                    pass
            # Wait briefly for response
            try:
                data = sock.recv(2048)
            except socket.timeout:
                data = b""
            except (OSError, socket.error):
                data = b""
            if data:
                # Strip non-printable, keep readable
                try:
                    text = data.decode('utf-8', errors='replace')
                except Exception:
                    text = data.decode('latin-1', errors='replace')
                # Collapse whitespace runs
                text = re.sub(r'[\r\n\t ]+', ' ', text).strip()
                return text[:200]
        except Exception:
            pass
        return ""

    def scan_tcp_connect(self, host, port, timeout=1.0, grab=True):
        """TCP Connect scan — no admin privileges required."""
        start = time.time()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            err = sock.connect_ex((host, port))
            latency = (time.time() - start) * 1000.0
            if err == 0:
                banner = ""
                if grab:
                    banner = self.grab_banner(sock, host, port, min(timeout, 2.0))
                try:
                    sock.close()
                except Exception:
                    pass
                service = PORT_SERVICES.get(port, ("unknown", "tcp"))[0]
                return ScanResult(host, port, "tcp", "open",
                                  service, banner, latency)
            else:
                try:
                    sock.close()
                except Exception:
                    pass
                # Windows: connect_ex returns 10061 (WSAECONNREFUSED) for closed
                # 10060 (WSAETIMEDOUT) for filtered. We can't reliably distinguish
                # here without platform-specific handling, so we mark as closed.
                return ScanResult(host, port, "tcp", "closed", "", "", latency)
        except socket.timeout:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
            return ScanResult(host, port, "tcp", "filtered", "", "",
                              (time.time() - start) * 1000.0)
        except OSError as e:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
            return ScanResult(host, port, "tcp", "error", "", str(e),
                              (time.time() - start) * 1000.0)

    def scan_udp_probe(self, host, port, timeout=2.0):
        """UDP probe scan — sends a service-appropriate probe and listens."""
        start = time.time()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            probe = self._build_probe(port, host)
            try:
                sock.sendto(probe, (host, port))
            except OSError as e:
                return ScanResult(host, port, "udp", "error", "", str(e),
                                  (time.time() - start) * 1000.0)
            try:
                data, _ = sock.recvfrom(2048)
                latency = (time.time() - start) * 1000.0
                try:
                    text = data.decode('utf-8', errors='replace')
                except Exception:
                    text = data.decode('latin-1', errors='replace')
                text = re.sub(r'[\r\n\t ]+', ' ', text).strip()[:200]
                service = PORT_SERVICES.get(port, ("unknown", "udp"))[0]
                try:
                    sock.close()
                except Exception:
                    pass
                return ScanResult(host, port, "udp", "open", service, text, latency)
            except socket.timeout:
                # ICMP port unreachable would normally arrive here. On most
                # systems we cannot easily detect it without raw sockets, so
                # we report as open|filtered (nmap convention).
                latency = (time.time() - start) * 1000.0
                try:
                    sock.close()
                except Exception:
                    pass
                service = PORT_SERVICES.get(port, ("unknown", "udp"))[0]
                return ScanResult(host, port, "udp", "open|filtered",
                                  service, "", latency)
        except OSError as e:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
            return ScanResult(host, port, "udp", "error", "", str(e),
                              (time.time() - start) * 1000.0)

    # -- host discovery --------------------------------------------------------
    def ping_host(self, host, timeout=2):
        """Single ICMP ping. Returns True if the host responded."""
        try:
            is_win = platform.system().lower().startswith('win')
            count_flag = '-n' if is_win else '-c'
            timeout_flag = '-w' if is_win else '-W'
            # Windows uses ms; Unix uses seconds.
            timeout_val = str(int(timeout * 1000)) if is_win else str(int(timeout))
            cmd = ['ping', count_flag, '1', timeout_flag, timeout_val, host]
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout + 3)
            return proc.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            return False

    def detect_os_ttl(self, host):
        """Best-effort OS fingerprint based on ping TTL."""
        try:
            is_win = platform.system().lower().startswith('win')
            count_flag = '-n' if is_win else '-c'
            cmd = ['ping', count_flag, '1', host]
            proc = subprocess.run(cmd, capture_output=True, timeout=5,
                                  text=True, encoding='utf-8', errors='replace')
            output = (proc.stdout or "") + (proc.stderr or "")
            m = re.search(r'[Tt][Tt][Ll][=\s:]+(\d+)', output)
            if not m:
                return "Unknown (no TTL)"
            ttl = int(m.group(1))
            if ttl >= 240:
                return f"Network device / Cisco (TTL={ttl})"
            elif ttl >= 120:
                return f"Windows (TTL={ttl})"
            elif ttl >= 60:
                return f"Linux / Unix (TTL={ttl})"
            elif ttl >= 30:
                return f"Solaris / AIX (TTL={ttl})"
            else:
                return f"Unknown (TTL={ttl})"
        except Exception:
            return "Unknown"

    # -- main scan routine -----------------------------------------------------
    def scan(self, targets, ports, scan_type="tcp_connect", timeout=1.0,
             max_threads=100, ping_check=True, banner_grab=True,
             os_detect=False, callback=None, progress_callback=None):
        """Run a full scan across all targets and ports."""
        self.reset()
        self.is_scanning = True
        self.stats["start_time"] = time.time()

        try:
            total = max(1, len(targets) * len(ports))
            done = 0

            for target in targets:
                if self.stop_event.is_set():
                    break

                # Host discovery
                if ping_check:
                    if callback:
                        callback(ScanResult(target, 0, "host", "pinging",
                                            "", "", 0.0))
                    alive = self.ping_host(target, timeout=2)
                    if not alive:
                        if callback:
                            callback(ScanResult(target, 0, "host", "down",
                                                "", "", 0.0))
                        done += len(ports)
                        if progress_callback:
                            progress_callback(min(99.0, done / total * 100.0))
                        continue

                if callback:
                    callback(ScanResult(target, 0, "host", "scanning",
                                        "", "", 0.0))
                self.stats["hosts"] += 1

                # OS detection
                if os_detect:
                    os_guess = self.detect_os_ttl(target)
                    if callback:
                        callback(ScanResult(target, 0, "host", "os",
                                            os_guess, "", 0.0,
                                            {"os": os_guess}))

                # Port scanning
                if scan_type == "udp":
                    scan_fn = self.scan_udp_probe
                    # UDP requires lower thread counts to avoid socket exhaustion
                    effective_threads = min(max_threads, 64)
                else:
                    scan_fn = self.scan_tcp_connect
                    effective_threads = max(1, max_threads)

                with ThreadPoolExecutor(max_workers=effective_threads) as pool:
                    futures = {}
                    for port in ports:
                        if self.stop_event.is_set():
                            break
                        if scan_type == "udp":
                            fut = pool.submit(self.scan_udp_probe,
                                              target, port, timeout)
                        else:
                            fut = pool.submit(self.scan_tcp_connect,
                                              target, port, timeout,
                                              banner_grab)
                        futures[fut] = port

                    for fut in as_completed(futures):
                        if self.stop_event.is_set():
                            break
                        try:
                            res = fut.result()
                        except Exception as e:
                            port = futures[fut]
                            res = ScanResult(target, port,
                                             "udp" if scan_type == "udp" else "tcp",
                                             "error", "", str(e), 0.0)
                        self._tally(res)
                        if callback:
                            callback(res)
                        done += 1
                        if progress_callback and (done % 5 == 0 or done == total):
                            progress_callback(min(99.0, done / total * 100.0))
        finally:
            self.stats["end_time"] = time.time()
            self.is_scanning = False
            if progress_callback:
                progress_callback(100.0)

    def _tally(self, result):
        self.stats["scanned"] += 1
        if result.state == "open":
            self.stats["open"] += 1
        elif result.state == "closed":
            self.stats["closed"] += 1
        elif result.state in ("filtered", "open|filtered"):
            self.stats["filtered"] += 1
        elif result.state == "error":
            self.stats["errors"] += 1


# ============================================================================
#  GUI
# ============================================================================

class ScannerGUI:
    """Black & purple themed Tkinter GUI for the scanner engine."""

    def __init__(self, root):
        self.root = root
        self.root.title(f"{APP_NAME} v{VERSION} — by {AUTHOR}")
        self.root.geometry("1200x800")
        self.root.minsize(950, 650)
        self.root.configure(bg=COLOR_BG)

        self.engine = PortScannerEngine()
        self.scan_thread = None
        self.results = []
        self.ui_queue = queue.Queue()
        self._hosts_seen = 0

        self._setup_style()
        self._build_menubar()
        self._build_header()
        self._build_main()
        self._build_statusbar()

        # Initial log
        self.log(f"{APP_NAME} v{VERSION} initialised", 'info')
        self.log(f"Crafted by {AUTHOR}", 'info')
        self.log("For authorised security testing only.", 'warning')
        self.log("Enter a target and click 'Start Scan' to begin.", 'info')

        # Start UI pump
        self.root.after(50, self._drain_ui_queue)

        # Graceful shutdown
        self.root.protocol("WM_DELETE_WINDOW", self.on_exit)

    # ------------------------------------------------------------------
    #  Style
    # ------------------------------------------------------------------
    def _setup_style(self):
        style = ttk.Style()
        try:
            style.theme_use('clam')
        except Exception:
            pass

        # Global
        style.configure('.', background=COLOR_BG, foreground=COLOR_FG,
                        bordercolor=COLOR_BORDER, lightcolor=COLOR_BORDER,
                        darkcolor=COLOR_BORDER, troughcolor=COLOR_BG_ALT,
                        fieldbackground=COLOR_BG_ENTRY,
                        focuscolor=COLOR_ACCENT,
                        font=('Segoe UI', 10))

        # Frames
        style.configure('TFrame', background=COLOR_BG)
        style.configure('Card.TFrame', background=COLOR_BG_ALT,
                        relief='solid', borderwidth=1,
                        bordercolor=COLOR_BORDER)

        # Labels
        style.configure('TLabel', background=COLOR_BG, foreground=COLOR_FG,
                        font=('Segoe UI', 10))
        style.configure('Title.TLabel', background=COLOR_BG,
                        foreground=COLOR_ACCENT_LITE,
                        font=('Segoe UI', 15, 'bold'))
        style.configure('Header.TLabel', background=COLOR_BG_ALT,
                        foreground=COLOR_ACCENT_LITE,
                        font=('Segoe UI', 11, 'bold'))
        style.configure('Dim.TLabel', background=COLOR_BG,
                        foreground=COLOR_FG_DIM, font=('Segoe UI', 9))
        style.configure('CardDim.TLabel', background=COLOR_BG_ALT,
                        foreground=COLOR_FG_DIM, font=('Segoe UI', 9))

        # Buttons
        style.configure('TButton', background=COLOR_ACCENT_DARK,
                        foreground=COLOR_FG, bordercolor=COLOR_ACCENT,
                        lightcolor=COLOR_ACCENT, darkcolor=COLOR_ACCENT_DARK,
                        focuscolor=COLOR_ACCENT,
                        font=('Segoe UI', 10, 'bold'), padding=8)
        style.map('TButton',
                  background=[('active', COLOR_ACCENT),
                              ('pressed', COLOR_ACCENT_DARK),
                              ('disabled', COLOR_BG_ALT)],
                  foreground=[('disabled', COLOR_FG_DIM)])

        style.configure('Accent.TButton', background=COLOR_ACCENT,
                        foreground='white',
                        font=('Segoe UI', 11, 'bold'), padding=12)
        style.map('Accent.TButton',
                  background=[('active', COLOR_ACCENT_LITE),
                              ('pressed', COLOR_ACCENT_DARK),
                              ('disabled', COLOR_BG_ALT)],
                  foreground=[('disabled', COLOR_FG_DIM)])

        style.configure('Danger.TButton', background=COLOR_DANGER,
                        foreground='white',
                        font=('Segoe UI', 11, 'bold'), padding=12)
        style.map('Danger.TButton',
                  background=[('active', '#d4005a'),
                              ('pressed', '#b0004a'),
                              ('disabled', COLOR_BG_ALT)],
                  foreground=[('disabled', COLOR_FG_DIM)])

        # Entry
        style.configure('TEntry', fieldbackground=COLOR_BG_ENTRY,
                        foreground=COLOR_FG, bordercolor=COLOR_BORDER,
                        lightcolor=COLOR_ACCENT, darkcolor=COLOR_BORDER,
                        insertcolor=COLOR_FG, padding=6)
        style.map('TEntry', bordercolor=[('focus', COLOR_ACCENT)])

        # Combobox
        style.configure('TCombobox', fieldbackground=COLOR_BG_ENTRY,
                        foreground=COLOR_FG, background=COLOR_BG_ALT,
                        bordercolor=COLOR_BORDER, arrowcolor=COLOR_ACCENT,
                        padding=6)
        style.map('TCombobox',
                  fieldbackground=[('readonly', COLOR_BG_ENTRY)],
                  foreground=[('readonly', COLOR_FG)],
                  bordercolor=[('focus', COLOR_ACCENT)])

        # Notebook (tabs)
        style.configure('TNotebook', background=COLOR_BG,
                        bordercolor=COLOR_BORDER, tabmargins=(5, 5, 5, 0))
        style.configure('TNotebook.Tab', background=COLOR_BG_ALT,
                        foreground=COLOR_FG_DIM, bordercolor=COLOR_BORDER,
                        padding=(18, 8), font=('Segoe UI', 10))
        style.map('TNotebook.Tab',
                  background=[('selected', COLOR_ACCENT_DARK),
                              ('active', COLOR_BG_ALT)],
                  foreground=[('selected', COLOR_FG)])

        # Treeview
        style.configure('Treeview', background=COLOR_BG_ALT,
                        foreground=COLOR_FG, fieldbackground=COLOR_BG_ALT,
                        bordercolor=COLOR_BORDER, rowheight=26,
                        font=('Consolas', 9))
        style.configure('Treeview.Heading', background=COLOR_ACCENT_DARK,
                        foreground=COLOR_FG,
                        font=('Segoe UI', 10, 'bold'), padding=6,
                        relief='flat')
        style.map('Treeview',
                  background=[('selected', COLOR_ACCENT)],
                  foreground=[('selected', 'white')])
        style.map('Treeview.Heading',
                  background=[('active', COLOR_ACCENT)])

        # Progressbar
        style.configure('Horizontal.TProgressbar',
                        background=COLOR_ACCENT,
                        troughcolor=COLOR_BG_ALT,
                        bordercolor=COLOR_BORDER,
                        lightcolor=COLOR_ACCENT_LITE,
                        darkcolor=COLOR_ACCENT_DARK)

        # Checkbutton / Radiobutton
        style.configure('TCheckbutton', background=COLOR_BG,
                        foreground=COLOR_FG, focuscolor=COLOR_ACCENT,
                        font=('Segoe UI', 10))
        style.map('TCheckbutton',
                  background=[('active', COLOR_BG)],
                  foreground=[('active', COLOR_ACCENT_LITE)])
        style.configure('TRadiobutton', background=COLOR_BG,
                        foreground=COLOR_FG, focuscolor=COLOR_ACCENT,
                        font=('Segoe UI', 10))
        style.map('TRadiobutton',
                  background=[('active', COLOR_BG)],
                  foreground=[('active', COLOR_ACCENT_LITE)])

        # Spinbox
        style.configure('TSpinbox', fieldbackground=COLOR_BG_ENTRY,
                        foreground=COLOR_FG, background=COLOR_BG_ALT,
                        bordercolor=COLOR_BORDER, arrowcolor=COLOR_ACCENT,
                        padding=4)

        # Scrollbar
        style.configure('TScrollbar', background=COLOR_BG_ALT,
                        troughcolor=COLOR_BG, bordercolor=COLOR_BORDER,
                        arrowcolor=COLOR_ACCENT)
        style.map('TScrollbar',
                  background=[('active', COLOR_ACCENT_DARK)])

    # ------------------------------------------------------------------
    #  Menu bar
    # ------------------------------------------------------------------
    def _build_menubar(self):
        menubar = Menu(self.root, bg=COLOR_BG_ALT, fg=COLOR_FG,
                       activebackground=COLOR_ACCENT, activeforeground='white',
                       borderwidth=0, relief='flat', font=('Segoe UI', 10))

        file_menu = Menu(menubar, tearoff=0, bg=COLOR_BG_ALT, fg=COLOR_FG,
                         activebackground=COLOR_ACCENT, activeforeground='white',
                         font=('Segoe UI', 10))
        file_menu.add_command(label="Export Results (TXT)…",
                              command=lambda: self.export_results('txt'))
        file_menu.add_command(label="Export Results (CSV)…",
                              command=lambda: self.export_results('csv'))
        file_menu.add_command(label="Export Results (JSON)…",
                              command=lambda: self.export_results('json'))
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.on_exit,
                              accelerator="Alt+F4")
        menubar.add_cascade(label="File", menu=file_menu)

        scan_menu = Menu(menubar, tearoff=0, bg=COLOR_BG_ALT, fg=COLOR_FG,
                         activebackground=COLOR_ACCENT, activeforeground='white',
                         font=('Segoe UI', 10))
        scan_menu.add_command(label="Start Scan",
                              command=self.start_scan, accelerator="Ctrl+Enter")
        scan_menu.add_command(label="Stop Scan",
                              command=self.stop_scan, accelerator="Esc")
        scan_menu.add_separator()
        scan_menu.add_command(label="Clear Results",
                              command=self.clear_results)
        menubar.add_cascade(label="Scan", menu=scan_menu)

        help_menu = Menu(menubar, tearoff=0, bg=COLOR_BG_ALT, fg=COLOR_FG,
                         activebackground=COLOR_ACCENT, activeforeground='white',
                         font=('Segoe UI', 10))
        help_menu.add_command(label="About", command=self.show_about)
        help_menu.add_command(label="Legal Disclaimer",
                              command=self.show_disclaimer)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.config(menu=menubar)

        # Accelerators
        self.root.bind('<Control-Return>', lambda e: self.start_scan())
        self.root.bind('<Escape>', lambda e: self.stop_scan())

    # ------------------------------------------------------------------
    #  Header
    # ------------------------------------------------------------------
    def _build_header(self):
        header = ttk.Frame(self.root, style='Card.TFrame', padding=(18, 12))
        header.pack(fill=X, padx=10, pady=(10, 6))

        title_frame = ttk.Frame(header)
        title_frame.pack(fill=X)

        icon = ttk.Label(title_frame, text="◈",
                         style='Title.TLabel',
                         font=('Segoe UI', 20, 'bold'))
        icon.pack(side=LEFT, padx=(0, 10))

        title = ttk.Label(title_frame, text=APP_NAME, style='Title.TLabel')
        title.pack(side=LEFT)

        ver = ttk.Label(title_frame, text=f"  v{VERSION}  ",
                        background=COLOR_ACCENT, foreground='white',
                        font=('Segoe UI', 9, 'bold'), padding=(8, 3))
        ver.pack(side=LEFT, padx=12, pady=10)

        credit = ttk.Label(title_frame,
                           text=f"crafted by {AUTHOR}",
                           style='Dim.TLabel',
                           font=('Segoe UI', 10, 'italic'))
        credit.pack(side=RIGHT)

    # ------------------------------------------------------------------
    #  Main content
    # ------------------------------------------------------------------
    def _build_main(self):
        paned = ttk.PanedWindow(self.root, orient='horizontal')
        paned.pack(fill=BOTH, expand=True, padx=10, pady=6)

        left = ttk.Frame(paned, style='Card.TFrame', padding=18)
        paned.add(left, weight=1)
        self._build_config_panel(left)

        right = ttk.Frame(paned)
        paned.add(right, weight=3)
        self._build_results_tabs(right)

    # -- left: configuration ---------------------------------------------------
    def _build_config_panel(self, parent):
        # TARGET
        ttk.Label(parent, text="TARGET", style='Header.TLabel').pack(anchor=W)
        self.target_var = StringVar(value="127.0.0.1")
        ttk.Entry(parent, textvariable=self.target_var,
                  font=('Consolas', 10)).pack(fill=X, pady=(4, 2))
        ttk.Label(parent,
                  text="IP, hostname, CIDR (192.168.1.0/24), or range (10.0.0.1-50)",
                  style='Dim.TLabel').pack(anchor=W, pady=(0, 14))

        # PORT PROFILE
        ttk.Label(parent, text="PORT PROFILE", style='Header.TLabel').pack(anchor=W)
        self.profile_var = StringVar(value="Quick (Top 50)")
        prof = ttk.Combobox(parent, textvariable=self.profile_var,
                            values=list(PRESET_PORTS.keys()),
                            state='readonly')
        prof.pack(fill=X, pady=(4, 6))
        prof.bind('<<ComboboxSelected>>', self.on_profile_change)

        ttk.Label(parent, text="Custom Ports:", style='Dim.TLabel').pack(anchor=W)
        self.ports_var = StringVar()
        ttk.Entry(parent, textvariable=self.ports_var,
                  font=('Consolas', 10)).pack(fill=X, pady=(2, 2))
        ttk.Label(parent, text="e.g. 22,80,443,1000-2000",
                  style='Dim.TLabel').pack(anchor=W, pady=(0, 14))

        # SCAN TYPE
        ttk.Label(parent, text="SCAN TYPE", style='Header.TLabel').pack(anchor=W)
        self.scan_type_var = StringVar(value="tcp_connect")
        ttk.Radiobutton(parent, text="TCP Connect Scan  (no admin needed)",
                        variable=self.scan_type_var,
                        value="tcp_connect").pack(anchor=W, pady=(2, 0))
        ttk.Radiobutton(parent, text="UDP Probe Scan",
                        variable=self.scan_type_var,
                        value="udp").pack(anchor=W, pady=(2, 0))

        # TIMING
        ttk.Label(parent, text="TIMING", style='Header.TLabel').pack(anchor=W,
                                                                     pady=(14, 0))
        self.timing_var = StringVar(value="T3 - Normal (default)")
        ttk.Combobox(parent, textvariable=self.timing_var,
                     values=list(TIMING_TEMPLATES.keys()),
                     state='readonly').pack(fill=X, pady=(4, 14))

        # ADVANCED
        ttk.Label(parent, text="ADVANCED", style='Header.TLabel').pack(anchor=W)

        adv = ttk.Frame(parent)
        adv.pack(fill=X, pady=4)
        ttk.Label(adv, text="Threads:").grid(row=0, column=0, sticky=W,
                                             padx=(0, 6))
        self.threads_var = IntVar(value=100)
        ttk.Spinbox(adv, from_=1, to=1000, textvariable=self.threads_var,
                    width=10).grid(row=0, column=1, sticky=W)

        adv2 = ttk.Frame(parent)
        adv2.pack(fill=X, pady=4)
        ttk.Label(adv2, text="Timeout (s):").grid(row=0, column=0, sticky=W,
                                                  padx=(0, 6))
        self.timeout_var = DoubleVar(value=1.0)
        ttk.Spinbox(adv2, from_=0.1, to=30, increment=0.1,
                    textvariable=self.timeout_var,
                    width=10).grid(row=0, column=1, sticky=W)

        self.ping_var = BooleanVar(value=True)
        ttk.Checkbutton(parent, text="Host discovery (ping)",
                        variable=self.ping_var).pack(anchor=W, pady=(8, 2))

        self.banner_var = BooleanVar(value=True)
        ttk.Checkbutton(parent, text="Banner grabbing",
                        variable=self.banner_var).pack(anchor=W, pady=2)

        self.osdetect_var = BooleanVar(value=False)
        ttk.Checkbutton(parent, text="OS detection (TTL-based)",
                        variable=self.osdetect_var).pack(anchor=W, pady=2)

        # ACTION BUTTONS
        btns = ttk.Frame(parent)
        btns.pack(fill=X, pady=(20, 0))
        self.scan_btn = ttk.Button(btns, text="▶  START SCAN",
                                   style='Accent.TButton',
                                   command=self.start_scan)
        self.scan_btn.pack(fill=X, pady=(0, 6))
        self.stop_btn = ttk.Button(btns, text="■  STOP",
                                   style='Danger.TButton',
                                   command=self.stop_scan, state=DISABLED)
        self.stop_btn.pack(fill=X)

    # -- right: results / log / stats -----------------------------------------
    def _build_results_tabs(self, parent):
        self.notebook = ttk.Notebook(parent)
        self.notebook.pack(fill=BOTH, expand=True)

        results_tab = ttk.Frame(self.notebook)
        self.notebook.add(results_tab, text="  Results  ")
        self._build_results_tab(results_tab)

        log_tab = ttk.Frame(self.notebook)
        self.notebook.add(log_tab, text="  Live Log  ")
        self._build_log_tab(log_tab)

        stats_tab = ttk.Frame(self.notebook)
        self.notebook.add(stats_tab, text="  Statistics  ")
        self._build_stats_tab(stats_tab)

    def _build_results_tab(self, parent):
        # Progress bar at top
        prog = ttk.Frame(parent)
        prog.pack(fill=X, padx=10, pady=(10, 5))
        self.progress_var = DoubleVar(value=0)
        self.progress_bar = ttk.Progressbar(prog,
                                            variable=self.progress_var,
                                            maximum=100,
                                            mode='determinate')
        self.progress_bar.pack(fill=X, side=LEFT, expand=True)
        self.progress_label = ttk.Label(prog, text="0%",
                                        style='Dim.TLabel', width=7)
        self.progress_label.pack(side=LEFT, padx=(10, 0))

        # Treeview
        tree_frame = ttk.Frame(parent)
        tree_frame.pack(fill=BOTH, expand=True, padx=10, pady=5)

        columns = ("host", "port", "proto", "state", "service",
                   "banner", "latency")
        self.results_tree = ttk.Treeview(tree_frame, columns=columns,
                                         show='headings',
                                         selectmode='browse')

        self.results_tree.heading('host', text='HOST',
                                  command=lambda: self._sort_tree('host', False))
        self.results_tree.heading('port', text='PORT',
                                  command=lambda: self._sort_tree('port', True))
        self.results_tree.heading('proto', text='PROTO')
        self.results_tree.heading('state', text='STATE',
                                  command=lambda: self._sort_tree('state', False))
        self.results_tree.heading('service', text='SERVICE',
                                  command=lambda: self._sort_tree('service', False))
        self.results_tree.heading('banner', text='BANNER')
        self.results_tree.heading('latency', text='LATENCY (ms)',
                                  command=lambda: self._sort_tree('latency', True))

        self.results_tree.column('host', width=140, anchor=W)
        self.results_tree.column('port', width=70, anchor=W)
        self.results_tree.column('proto', width=60, anchor=W)
        self.results_tree.column('state', width=110, anchor=W)
        self.results_tree.column('service', width=120, anchor=W)
        self.results_tree.column('banner', width=320, anchor=W)
        self.results_tree.column('latency', width=100, anchor=E)

        # State colour tags
        self.results_tree.tag_configure('open',         foreground=COLOR_ACCENT_LITE)
        self.results_tree.tag_configure('closed',       foreground=COLOR_FG_DIM)
        self.results_tree.tag_configure('filtered',     foreground=COLOR_WARNING)
        self.results_tree.tag_configure('open|filtered',foreground=COLOR_WARNING)
        self.results_tree.tag_configure('error',        foreground=COLOR_DANGER)

        vsb = ttk.Scrollbar(tree_frame, orient='vertical',
                            command=self.results_tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient='horizontal',
                            command=self.results_tree.xview)
        self.results_tree.configure(yscrollcommand=vsb.set,
                                    xscrollcommand=hsb.set)
        self.results_tree.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        tree_frame.rowconfigure(0, weight=1)
        tree_frame.columnconfigure(0, weight=1)

        # Export buttons
        btns = ttk.Frame(parent)
        btns.pack(fill=X, padx=10, pady=(0, 10))
        ttk.Button(btns, text="Export TXT",
                   command=lambda: self.export_results('txt')).pack(side=LEFT,
                                                                     padx=(0, 5))
        ttk.Button(btns, text="Export CSV",
                   command=lambda: self.export_results('csv')).pack(side=LEFT,
                                                                     padx=(0, 5))
        ttk.Button(btns, text="Export JSON",
                   command=lambda: self.export_results('json')).pack(side=LEFT,
                                                                     padx=(0, 5))
        ttk.Button(btns, text="Clear Results",
                   command=self.clear_results).pack(side=RIGHT)

    def _build_log_tab(self, parent):
        self.log_text = scrolledtext.ScrolledText(
            parent, bg=COLOR_BG_ALT, fg=COLOR_FG,
            insertbackground=COLOR_FG, font=('Consolas', 10),
            wrap='word', state=DISABLED, relief='flat',
            padx=12, pady=10, borderwidth=0)
        self.log_text.pack(fill=BOTH, expand=True, padx=10, pady=10)

        self.log_text.tag_configure('info',     foreground=COLOR_INFO)
        self.log_text.tag_configure('success',  foreground=COLOR_ACCENT_LITE)
        self.log_text.tag_configure('warning',  foreground=COLOR_WARNING)
        self.log_text.tag_configure('error',    foreground=COLOR_DANGER)
        self.log_text.tag_configure('host',     foreground=COLOR_ACCENT,
                                    font=('Consolas', 10, 'bold'))
        self.log_text.tag_configure('timestamp',foreground=COLOR_FG_DIM)

    def _build_stats_tab(self, parent):
        outer = ttk.Frame(parent, style='Card.TFrame', padding=24)
        outer.pack(fill=BOTH, expand=True, padx=10, pady=10)

        ttk.Label(outer, text="SCAN STATISTICS",
                  style='Header.TLabel').pack(anchor=W, pady=(0, 18))

        self.stat_vars = {}
        rows = [
            ("status",   "Status:"),
            ("scanned",  "Ports Scanned:"),
            ("open",     "Open Ports:"),
            ("closed",   "Closed Ports:"),
            ("filtered", "Filtered / Open|Filtered:"),
            ("errors",   "Errors:"),
            ("hosts",    "Hosts Scanned:"),
            ("duration", "Duration:"),
            ("rate",     "Scan Rate:"),
            ("os",       "Last OS Guess:"),
        ]
        for key, label in rows:
            row = ttk.Frame(outer)
            row.pack(fill=X, pady=4)
            ttk.Label(row, text=label, style='Dim.TLabel',
                      width=28).pack(side=LEFT)
            var = StringVar(value="—")
            ttk.Label(row, textvariable=var,
                      font=('Consolas', 11, 'bold'),
                      foreground=COLOR_ACCENT_LITE).pack(side=LEFT)
            self.stat_vars[key] = var

    # ------------------------------------------------------------------
    #  Status bar
    # ------------------------------------------------------------------
    def _build_statusbar(self):
        sb = ttk.Frame(self.root, style='Card.TFrame', padding=(12, 6))
        sb.pack(fill=X, padx=10, pady=(0, 10))
        self.status_var = StringVar(value="Ready")
        ttk.Label(sb, textvariable=self.status_var,
                  style='Dim.TLabel').pack(side=LEFT)
        ttk.Label(sb, text=f"{APP_NAME} v{VERSION} — by {AUTHOR}",
                  style='Dim.TLabel').pack(side=RIGHT)

    # ------------------------------------------------------------------
    #  Event handlers / UI logic
    # ------------------------------------------------------------------
    def on_profile_change(self, event=None):
        prof = self.profile_var.get()
        if prof == "All Ports (1-65535)":
            self.ports_var.set("1-65535")
        elif prof in PRESET_PORTS and isinstance(PRESET_PORTS[prof], list):
            self.ports_var.set(",".join(str(p) for p in PRESET_PORTS[prof]))

    def _sort_tree(self, col, numeric):
        data = [(self.results_tree.set(k, col), k)
                for k in self.results_tree.get_children('')]
        if numeric:
            def _num(x):
                try:
                    return float(x[0]) if x[0] not in ('', '—') else 0.0
                except ValueError:
                    return 0.0
            data.sort(key=_num)
        else:
            data.sort(key=lambda x: x[0].lower())
        for i, (_, k) in enumerate(data):
            self.results_tree.move(k, '', i)

    def log(self, message, tag='info'):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.config(state=NORMAL)
        self.log_text.insert(END, f"[{ts}] ", 'timestamp')
        self.log_text.insert(END, message + "\n", tag)
        self.log_text.see(END)
        self.log_text.config(state=DISABLED)

    # -- scan control ----------------------------------------------------------
    def start_scan(self):
        target_str = self.target_var.get().strip()
        ports_str = self.ports_var.get().strip()

        if not target_str:
            messagebox.showwarning("Input Required",
                                   "Please specify a target host, IP, or CIDR.")
            return

        if not ports_str:
            prof = self.profile_var.get()
            if prof == "All Ports (1-65535)":
                ports_str = "1-65535"
            elif prof in PRESET_PORTS and isinstance(PRESET_PORTS[prof], list):
                ports_str = ",".join(str(p) for p in PRESET_PORTS[prof])

        if not ports_str:
            messagebox.showwarning("Input Required",
                                   "Please specify ports to scan.")
            return

        targets = self.engine.parse_targets(target_str)
        ports = self.engine.parse_ports(ports_str)

        if not targets:
            messagebox.showerror("Error", "Could not resolve any targets.")
            return
        if not ports:
            messagebox.showerror("Error", "Invalid port specification.")
            return

        # Warn on huge scans
        total_probes = len(targets) * len(ports)
        if total_probes > 50000:
            if not messagebox.askyesno(
                    "Large Scan",
                    f"You are about to perform {total_probes:,} probes "
                    f"({len(targets)} host(s) x {len(ports)} port(s)).\n\n"
                    "This may take a long time. Continue?"):
                return

        self.clear_results()
        scan_type = self.scan_type_var.get()
        timeout = float(TIMING_TEMPLATES.get(self.timing_var.get(), 1.0))
        threads = self.threads_var.get()
        ping_check = self.ping_var.get()
        banner = self.banner_var.get()
        os_detect = self.osdetect_var.get()

        self.scan_btn.config(state=DISABLED)
        self.stop_btn.config(state=NORMAL)
        self.status_var.set(
            f"Scanning {len(targets)} host(s) × {len(ports)} port(s) "
            f"({scan_type.upper()}, {threads} threads)…")
        self.stat_vars['status'].set("Running")
        self.log("━" * 60, 'host')
        self.log(f"SCAN STARTED — {len(targets)} host(s), {len(ports)} port(s)",
                 'info')
        self.log(f"Scan type: {scan_type} | Timeout: {timeout}s | "
                 f"Threads: {threads}", 'info')
        preview = ", ".join(targets[:5]) + ("…" if len(targets) > 5 else "")
        self.log(f"Targets: {preview}", 'info')

        self.scan_thread = threading.Thread(
            target=self._run_scan,
            args=(targets, ports, scan_type, timeout, threads,
                  ping_check, banner, os_detect),
            daemon=True)
        self.scan_thread.start()

    def _run_scan(self, targets, ports, scan_type, timeout, threads,
                  ping_check, banner, os_detect):
        try:
            self.engine.scan(
                targets=targets, ports=ports, scan_type=scan_type,
                timeout=timeout, max_threads=threads, ping_check=ping_check,
                banner_grab=banner, os_detect=os_detect,
                callback=self._enqueue_result,
                progress_callback=self._enqueue_progress)
        except Exception as e:
            self.ui_queue.put(('error', str(e)))
        self.ui_queue.put(('done', None))

    def _enqueue_result(self, result):
        self.ui_queue.put(('result', result))

    def _enqueue_progress(self, percent):
        self.ui_queue.put(('progress', percent))

    def _drain_ui_queue(self):
        try:
            while True:
                kind, data = self.ui_queue.get_nowait()
                if kind == 'result':
                    self._handle_result(data)
                elif kind == 'progress':
                    self.progress_var.set(data)
                    self.progress_label.config(text=f"{int(data)}%")
                elif kind == 'done':
                    self._on_scan_done()
                elif kind == 'error':
                    self.log(f"Error: {data}", 'error')
                    messagebox.showerror("Scan Error", data)
                    self._on_scan_done()
        except queue.Empty:
            pass
        self.root.after(50, self._drain_ui_queue)

    def _handle_result(self, r):
        # Host-level events go to the log only
        if r.protocol == "host":
            if r.state == "pinging":
                self.log(f"› Pinging {r.host} …", 'info')
            elif r.state == "down":
                self.log(f"  Host {r.host} appears to be down "
                         f"(no ping response) — skipping", 'warning')
            elif r.state == "scanning":
                self._hosts_seen += 1
                self.stat_vars['hosts'].set(str(self._hosts_seen))
                self.log(f"━━━ Scanning {r.host} ━━━", 'host')
            elif r.state == "os":
                os_guess = r.extra.get('os', 'Unknown')
                self.stat_vars['os'].set(os_guess)
                self.log(f"  OS guess for {r.host}: {os_guess}", 'info')
            return

        # Port-level event → store + table + log
        self.results.append(r)
        latency_str = f"{r.latency:.1f}" if r.latency > 0 else "—"
        banner = r.banner if len(r.banner) <= 80 else r.banner[:77] + "…"

        self.results_tree.insert(
            '', END,
            values=(r.host, r.port, r.protocol.upper(),
                    r.state.upper(), r.service, banner, latency_str),
            tags=(r.state,))

        if r.state == "open":
            self.log(
                f"  [OPEN] {r.host}:{r.port}/{r.protocol} — {r.service}"
                + (f"  |  {r.banner[:60]}" if r.banner else ""),
                'success')
        elif r.state == "error":
            self.log(f"  [ERR ] {r.host}:{r.port} — {r.banner}", 'error')

        # Live stat updates
        self.stat_vars['scanned'].set(str(self.engine.stats['scanned']))
        self.stat_vars['open'].set(str(self.engine.stats['open']))
        self.stat_vars['closed'].set(str(self.engine.stats['closed']))
        self.stat_vars['filtered'].set(str(self.engine.stats['filtered']))
        self.stat_vars['errors'].set(str(self.engine.stats['errors']))

    def _on_scan_done(self):
        self.scan_btn.config(state=NORMAL)
        self.stop_btn.config(state=DISABLED)
        self.progress_var.set(100)
        self.progress_label.config(text="100%")

        dur = self.engine.stats['end_time'] - self.engine.stats['start_time']
        if dur <= 0:
            dur = 0.001
        rate = self.engine.stats['scanned'] / dur

        self.stat_vars['status'].set("Complete")
        self.stat_vars['duration'].set(f"{dur:.2f}s")
        self.stat_vars['rate'].set(f"{rate:.1f} ports/s")

        self.status_var.set(
            f"Scan complete — {self.engine.stats['open']} open, "
            f"{self.engine.stats['closed']} closed, "
            f"{self.engine.stats['filtered']} filtered, "
            f"{self.engine.stats['errors']} errors in {dur:.2f}s")

        self.log("━" * 60, 'host')
        self.log(f"SCAN COMPLETE", 'host')
        self.log(f"  Open: {self.engine.stats['open']} | "
                 f"Closed: {self.engine.stats['closed']} | "
                 f"Filtered: {self.engine.stats['filtered']} | "
                 f"Errors: {self.engine.stats['errors']}", 'info')
        self.log(f"  Duration: {dur:.2f}s  |  Rate: {rate:.1f} ports/s", 'info')

    def stop_scan(self):
        if self.engine.is_scanning:
            self.engine.stop()
            self.status_var.set("Stopping scan…")
            self.log("Stop requested — finishing in-flight probes…", 'warning')

    def clear_results(self):
        self.results = []
        self.results_tree.delete(*self.results_tree.get_children())
        self.progress_var.set(0)
        self.progress_label.config(text="0%")
        for k in self.stat_vars:
            self.stat_vars[k].set("—")
        self._hosts_seen = 0
        self.status_var.set("Ready")

    # -- export ----------------------------------------------------------------
    def export_results(self, fmt='txt'):
        if not self.results:
            messagebox.showinfo("No Results", "No scan results to export.")
            return

        ext = {'txt': 'txt', 'csv': 'csv', 'json': 'json'}[fmt]
        filename = filedialog.asksaveasfilename(
            defaultextension=f".{ext}",
            filetypes=[(f"{fmt.upper()} files", f"*.{ext}"),
                       ("All files", "*.*")],
            initialfile=f"macauly_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{ext}")
        if not filename:
            return

        try:
            if fmt == 'txt':
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write(f"{APP_NAME} v{VERSION} — Scan Results\n")
                    f.write(f"Author: {AUTHOR}\n")
                    f.write(f"Generated: {datetime.now().isoformat()}\n")
                    f.write("=" * 78 + "\n\n")
                    for r in self.results:
                        f.write(f"Host:    {r.host}\n")
                        f.write(f"Port:    {r.port}/{r.protocol}\n")
                        f.write(f"State:   {r.state}\n")
                        f.write(f"Service: {r.service}\n")
                        if r.banner:
                            f.write(f"Banner:  {r.banner}\n")
                        f.write(f"Latency: {r.latency:.2f} ms\n")
                        f.write(f"Time:    {r.timestamp}\n")
                        f.write("-" * 40 + "\n")
                    f.write("\n")
                    f.write(f"Total: {len(self.results)} results\n")
                    f.write(f"Open: {self.engine.stats['open']}  |  "
                            f"Closed: {self.engine.stats['closed']}  |  "
                            f"Filtered: {self.engine.stats['filtered']}\n")

            elif fmt == 'csv':
                with open(filename, 'w', newline='', encoding='utf-8') as f:
                    w = csv.writer(f)
                    w.writerow(['Host', 'Port', 'Protocol', 'State', 'Service',
                                'Banner', 'Latency(ms)', 'Timestamp'])
                    for r in self.results:
                        w.writerow([r.host, r.port, r.protocol, r.state,
                                    r.service, r.banner,
                                    f"{r.latency:.2f}", r.timestamp])

            elif fmt == 'json':
                with open(filename, 'w', encoding='utf-8') as f:
                    data = {
                        'scanner':  APP_NAME,
                        'version':  VERSION,
                        'author':   AUTHOR,
                        'generated':datetime.now().isoformat(),
                        'stats':    self.engine.stats,
                        'results': [{
                            'host':      r.host,
                            'port':      r.port,
                            'protocol':  r.protocol,
                            'state':     r.state,
                            'service':   r.service,
                            'banner':    r.banner,
                            'latency_ms':round(r.latency, 2),
                            'timestamp': r.timestamp,
                        } for r in self.results],
                    }
                    json.dump(data, f, indent=2)

            self.log(f"Results exported to {filename}", 'success')
            messagebox.showinfo("Export Complete",
                                f"Results exported to:\n{filename}")
        except Exception as e:
            messagebox.showerror("Export Error", str(e))

    # -- dialogs ---------------------------------------------------------------
    def show_about(self):
        win = Toplevel(self.root)
        win.title("About")
        win.geometry("480x400")
        win.configure(bg=COLOR_BG)
        win.resizable(False, False)
        win.transient(self.root)
        win.grab_set()
        # Center on parent
        win.update_idletasks()
        x = self.root.winfo_x() + (self.root.winfo_width() - 480) // 2
        y = self.root.winfo_y() + (self.root.winfo_height() - 400) // 2
        win.geometry(f"+{x}+{y}")

        body = ttk.Frame(win, style='Card.TFrame', padding=36)
        body.pack(fill=BOTH, expand=True)

        ttk.Label(body, text="◈", foreground=COLOR_ACCENT_LITE,
                  background=COLOR_BG_ALT,
                  font=('Segoe UI', 40, 'bold')).pack(pady=(0, 14))
        ttk.Label(body, text=APP_NAME, style='Title.TLabel',
                  font=('Segoe UI', 17, 'bold')).pack()
        ttk.Label(body, text=f"Version {VERSION}",
                  style='CardDim.TLabel',
                  font=('Segoe UI', 10)).pack(pady=(4, 22))
        ttk.Label(body, text=f"Crafted by {AUTHOR}",
                  foreground=COLOR_ACCENT_LITE, background=COLOR_BG_ALT,
                  font=('Segoe UI', 13, 'bold')).pack()
        ttk.Label(body,
                  text=("A professional-grade port scanner with TCP/UDP "
                        "scanning, service detection, banner grabbing, "
                        "OS fingerprinting, and a sleek black & purple "
                        "interface.\n\n"
                        "For authorised security testing only."),
                  style='CardDim.TLabel', justify='center').pack(pady=22)
        ttk.Button(body, text="Close",
                   command=win.destroy).pack(side=BOTTOM)

    def show_disclaimer(self):
        messagebox.showinfo(
            "Legal Disclaimer",
            f"{APP_NAME} v{VERSION} by {AUTHOR}\n\n"
            "This tool is intended for AUTHORISED SECURITY TESTING ONLY.\n\n"
            "You are responsible for ensuring you have explicit written "
            "permission to scan any target. Unauthorised port scanning may "
            "be illegal in your jurisdiction and may violate computer fraud "
            "and abuse laws.\n\n"
            "By using this tool, you acknowledge that you:\n"
            "  • Have authorisation to scan the target systems\n"
            "  • Are operating in a controlled lab / test environment\n"
            "  • Assume all responsibility for your use of this tool\n\n"
            "The author disclaims all liability for misuse of this software."
        )

    def on_exit(self):
        if self.engine.is_scanning:
            if not messagebox.askyesno("Confirm Exit",
                                       "A scan is in progress. Exit anyway?"):
                return
            self.engine.stop()
        self.root.destroy()


# ============================================================================
#  ENTRY POINT
# ============================================================================

def main():
    root = Tk()
    app = ScannerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(0)
