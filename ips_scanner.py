#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ips_scanner.py - a fast and accurate open IP address scanner.

How it works:
  1. Reads IP ranges from ip_ranges.txt (IPs, CIDRs, ranges, IPv4/IPv6).
  2. Asynchronously checks every address against a list of TCP ports (asyncio + 800
     concurrent connections, lazy address iteration - memory usage stays flat).
  3. In the default mode (--verify auto) a port is considered open only if,
     after the TCP connection, the service actually responds: an HTTP server -
     to HEAD, a TLS server - to a handshake, SSH/SMTP/MySQL etc. - with a banner,
     Redis, PostgreSQL, SMB, RDP, MongoDB, Memcached, MSSQL, SOCKS5 - to their own probe.
     This filters out false positives from proxies, NAT and firewalls
     that "answer" on behalf of unreachable addresses.
  4. After the first confirmed port the IP is considered open, and its remaining
     ports are skipped (unless --all-ports is specified).
  5. open_ips.txt and open_ips_ports.txt are cleared on every run and
     appended to as findings arrive, then sorted.
  6. Without command-line arguments, a GUI window opens
     (ips_gui.py): IP progress, open/closed counters, and a choice of result
     format (IP only or IP:port). With arguments, console mode is used;
     the result format is set by --format {both,ip,ip-port}.

ip_ranges.txt formats:
    192.168.1.10                  single address
    192.168.1.0/24                CIDR
    192.168.1.10-192.168.1.50     range
    192.168.1.10-50               range by last octet
    10.0.0.1-10.0.0.5, 10.0.1.0/24  several separated by commas
    # comment

No dependencies - Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import math
import os
import re
import ssl
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator

DEFAULT_INPUT = "ip_ranges.txt"
DEFAULT_OUTPUT = "open_ips.txt"
DEFAULT_DETAILS = "open_ips_ports.txt"

DEFAULT_PRESET = "common"
DEFAULT_TIMEOUT = 1.2      # seconds per TCP attempt
DEFAULT_CONCURRENCY = 800  # concurrent TCP connections
DEFAULT_RETRIES = 1        # timeout retries (0 = no retries)
DEFAULT_VERIFY = "auto"    # auto = confirm by service response, connect = TCP only
DEFAULT_VERIFY_TIMEOUT = 1.5  # seconds to confirm a service response

# Internal flag of the scan worker process launched by the GUI (see scan_worker.py).
WORKER_ARG = "--scan-worker"
# Ephemeral ports stay below this limit on Windows (49152-65535 by default).
WIN_EPHEMERAL_PORTS = 16384

# How an open port is confirmed in --verify auto mode:
#   * banner services send their greeting themselves (SSH, FTP, SMTP, MySQL...);
#   * HTTP services respond to a HEAD request;
#   * TLS services complete a real TLS handshake (OpenSSL);
#   * for other known ports a dedicated protocol probe is sent;
#   * camera/video surveillance ports (8000, 37777, 6000, 9008, 1935) are checked
#     with several probes: banner, HTTP, RTSP, RTMP, DVRIP (Dahua), X11.
BANNER_PORTS = {21, 22, 23, 25, 110, 143, 587, 3306, 5900}
TLS_PORTS = {443, 465, 636, 853, 990, 993, 995, 5061, 5986, 8443, 8883, 9443}
_TLS_CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_TLS_CONTEXT.check_hostname = False
_TLS_CONTEXT.verify_mode = ssl.CERT_NONE
HTTP_PORTS = {
    80, 81, 3000, 5000, 5985, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090,
    9200, 2375,
}

# Ports ordered by decreasing likelihood of being open: the earlier the port,
# the faster the scanner confirms an open IP and skips the remaining ports.
PORT_PRESETS: dict[str, list[int]] = {
    "common": [
        80, 443, 22, 445, 3389, 8080, 8443, 21, 25, 110, 143, 993, 995,
        3306, 5432, 6379, 27017, 23, 81, 587, 465, 1433, 2375, 5900, 5985,
        5986, 8000, 37777, 1935, 6000, 9008, 8888, 9000, 9200, 11211,
    ],
    "web": [80, 443, 8080, 8443, 8000, 8008, 8081, 8888],
    "db": [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017],
    "remote": [22, 23, 3389, 5900, 5985, 5986],
    "all": list(range(1, 65536)),
}


class ConfigError(Exception):
    """Invalid input data or launch parameters."""


@dataclass(frozen=True)
class Interval:
    version: int
    start: int
    end: int

    @property
    def count(self) -> int:
        return self.end - self.start + 1


@dataclass
class ParsedRanges:
    intervals: list[Interval]
    entries: int
    warnings: list[str]


def app_dir() -> Path:
    """Directory next to the exe (in a built version) or next to the script."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def parse_ports(spec: str) -> list[int]:
    """'80,443,8000-8010' -> [80, 443, 8000, ... 8010] without duplicates."""
    ports: list[int] = []
    seen: set[int] = set()
    if not spec or not spec.strip():
        raise ConfigError("empty port list")
    for raw in re.split(r"[,\s]+", spec.strip()):
        if not raw:
            continue
        try:
            if "-" in raw:
                parts = raw.split("-")
                if len(parts) != 2:
                    raise ValueError
                lo, hi = int(parts[0]), int(parts[1])
                if lo > hi:
                    raise ValueError
                chunk = range(lo, hi + 1)
            else:
                chunk = (int(raw),)
        except ValueError:
            raise ConfigError(f"invalid port or range: \"{raw}\"") from None
        for port in chunk:
            if not 1 <= port <= 65535:
                raise ConfigError(f"port out of range 1-65535: {port}")
            if port not in seen:
                seen.add(port)
                ports.append(port)
    if not ports:
        raise ConfigError("empty port list")
    return ports


def resolve_ports(preset: str | None, custom: str | None) -> tuple[list[int], str]:
    """Return the port list and its human-readable description."""
    if custom:
        ports = parse_ports(custom)
        return ports, f"custom list ({len(ports)})"
    name = (preset or DEFAULT_PRESET).strip().lower()
    if name not in PORT_PRESETS:
        names = ", ".join(PORT_PRESETS)
        raise ConfigError(f"unknown port preset \"{name}\". Available: {names}")
    return list(PORT_PRESETS[name]), f"preset \"{name}\" ({len(PORT_PRESETS[name])})"


_SHORT_RANGE_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")


def _parse_token(token: str) -> Interval:
    """Parse a single item: IP, CIDR, full range or a.b.c.d-e."""
    if "/" in token:
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            raise ValueError("invalid IP/CIDR") from None
        return Interval(network.version, int(network.network_address), int(network.broadcast_address))

    if "-" in token:
        short = _SHORT_RANGE_RE.match(token)
        if short:
            prefix, lo_text, hi_text = short.groups()
            lo, hi = int(lo_text), int(hi_text)
            try:
                first = ipaddress.IPv4Address(prefix + lo_text)  # validates prefix and lo
                ipaddress.IPv4Address(prefix + hi_text)
            except ValueError:
                raise ValueError("invalid IPv4 address in range") from None
            if lo > hi:
                raise ValueError("range start is greater than range end")
            return Interval(4, int(first), int(first) + (hi - lo))
        left, sep, right = token.partition("-")
        if not sep or "-" in right:
            raise ValueError("unrecognized range")
        try:
            first_ip = ipaddress.ip_address(left)
            last_ip = ipaddress.ip_address(right)
        except ValueError:
            raise ValueError("invalid IP address in range") from None
        if first_ip.version != last_ip.version:
            raise ValueError("addresses of different IP versions")
        if int(first_ip) > int(last_ip):
            raise ValueError("range start is greater than range end")
        return Interval(first_ip.version, int(first_ip), int(last_ip))

    try:
        address = ipaddress.ip_address(token)
    except ValueError:
        raise ValueError("invalid IP address") from None
    return Interval(address.version, int(address), int(address))


def _merge_intervals(intervals: list[Interval]) -> list[Interval]:
    """Merge overlapping and adjacent intervals, remove duplicates."""
    result: list[Interval] = []
    for version in (4, 6):
        items = sorted(
            (item for item in intervals if item.version == version),
            key=lambda item: (item.start, item.end),
        )
        merged: list[Interval] = []
        for item in items:
            if merged and item.start <= merged[-1].end + 1:
                if item.end > merged[-1].end:
                    merged[-1] = Interval(version, merged[-1].start, item.end)
            else:
                merged.append(item)
        result.extend(merged)
    return result


def parse_ranges_text(text: str) -> ParsedRanges:
    """Parse the contents of the ranges file. Invalid lines are skipped."""
    intervals: list[Interval] = []
    warnings: list[str] = []
    entries = 0

    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        line = re.sub(r"\s*-\s*", "-", line)  # "1.1.1.1 - 1.1.1.5" -> "1.1.1.1-1.1.1.5"
        for token in (part for part in re.split(r"[,\s]+", line) if part):
            try:
                intervals.append(_parse_token(token))
            except ValueError as exc:
                warnings.append(f"line {line_no}: \"{token}\" skipped - {exc}")
                continue
            entries += 1

    return ParsedRanges(_merge_intervals(intervals), entries, warnings)


def format_ipv4(value: int) -> str:
    return f"{value >> 24}.{(value >> 16) & 255}.{(value >> 8) & 255}.{value & 255}"


def iter_hosts(intervals: list[Interval]) -> Iterator[str]:
    """Lazy address iteration: millions of IPs don't consume memory."""
    for item in intervals:
        if item.version == 4:
            for value in range(item.start, item.end + 1):
                yield format_ipv4(value)
        else:
            for value in range(item.start, item.end + 1):
                yield str(ipaddress.IPv6Address(value))


def ip_sort_key(ip: str) -> tuple[int, int]:
    if ":" not in ip:
        a, b, c, d = ip.split(".")
        return 4, (int(a) << 24) | (int(b) << 16) | (int(c) << 8) | int(d)
    return 6, int(ipaddress.IPv6Address(ip))


def format_endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def effective_connections(requested: int, configured: int | None = None) -> int:
    """Simultaneous connections that can really be open on this machine.

    Every connection needs its own local ephemeral port; asking for more sockets
    than the OS provides only produces bind errors (10055/10048) and retries.
    """
    limit = configured
    if limit is None:
        limit = WIN_EPHEMERAL_PORTS if os.name == "nt" else 60000
        setting = os.environ.get("IPS_SCANNER_MAX_CONNECTIONS")
        if setting:
            try:
                limit = int(setting)
            except ValueError:
                pass
    return max(1, min(requested, max(1, limit)))


# --------------------------------------------------------- verification probes

def _http_probe(ip: str) -> bytes:
    host = f"[{ip}]" if ":" in ip else ip
    request = (
        "HEAD / HTTP/1.0\r\n"
        f"Host: {host}\r\n"
        "User-Agent: ips-scanner/2.0\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    )
    return request.encode("ascii")


def _dns_probe() -> bytes:
    qname = b"\x07example\x03com\x00"
    message = (
        struct.pack("!HHHHHH", 0x1A2B, 0x0100, 1, 0, 0, 0)
        + qname
        + struct.pack("!HH", 1, 1)
    )
    return struct.pack("!H", len(message)) + message


def _smb2_negotiate() -> bytes:
    header = bytes.fromhex(
        "fe534d42" "4000" "0000" "0000" "0000" "0000" "0100"
        "00000000" "00000000" "0000000000000000"
        "00000000" "00000000" "0000000000000000"
        "00000000000000000000000000000000"
    )
    body = bytes.fromhex(
        "2400" "0400" "0100" "0000" "00000000"
        + "00" * 16
        + "00000000" "0000" "0000"
        + "0202" "1002" "0003" "0203"
    )
    packet = header + body
    return b"\x00" + len(packet).to_bytes(3, "big") + packet


def _mongodb_probe() -> bytes:
    element1 = b"\x10isMaster\x00" + struct.pack("<i", 1)
    element2 = b"\x02$db\x00" + struct.pack("<i", 6) + b"admin\x00"
    body = element1 + element2 + b"\x00"
    bson = struct.pack("<i", len(body) + 4) + body
    payload = struct.pack("<I", 0) + b"\x00" + bson
    return struct.pack("<iiii", 16 + len(payload), 1, 0, 2013) + payload


SPECIAL_PROBES: dict[int, bytes] = {
    53: _dns_probe(),
    1080: b"\x05\x01\x00",  # SOCKS5: greeting without authentication
    1433: bytes.fromhex(  # TDS PreLogin (MSSQL)
        "1201001a00000100" "00000b0006" "0100110001" "ff" "00000000000000"
    ),
    3389: bytes.fromhex("030000130ee00000000000010008000b000000"),  # RDP X.224
    445: _smb2_negotiate(),
    5432: struct.pack("!II", 8, 80877103),  # PostgreSQL SSLRequest
    6379: b"*1\r\n$4\r\nPING\r\n",  # Redis
    11211: b"version\r\n",  # Memcached
    27017: _mongodb_probe(),
}


def _rtsp_probe(ip: str, port: int) -> bytes:
    host = f"[{ip}]" if ":" in ip else ip
    request = (
        f"OPTIONS rtsp://{host}:{port}/ RTSP/1.0\r\n"
        "CSeq: 1\r\n"
        "User-Agent: ips-scanner/2.0\r\n\r\n"
    )
    return request.encode("ascii")


def _rtmp_probe() -> bytes:
    """RTMP: C0 (version 3) + C1 (1536 zero bytes) - start of the handshake."""
    return b"\x03" + b"\x00" * 1536


def _x11_probe() -> bytes:
    """X11: connection setup request (little-endian, protocol 11.0)."""
    return b"l\x00\x0b\x00" + b"\x00" * 8


def _dahua_probe() -> bytes:
    """Dahua DVRIP: realm/random request (port 37777)."""
    return b"\xa0\x01\x00\x00" + b"\x00" * 20 + bytes.fromhex("050201010000a1aa")


# Probe order for camera/video surveillance ports: the first probe is sent
# over the already open connection, fallbacks go over new connections while time remains.
CAMERA_PROBE_KINDS: dict[int, tuple[str, ...]] = {
    8000: ("http", "rtsp"),     # Hikvision SDK (sends its own banner) or web/ISAPI
    37777: ("dahua", "http"),   # Dahua DVRIP
    6000: ("x11", "http"),      # X11 or camera web interface
    9008: ("http", "rtsp"),     # web interface or RTSP
    1935: ("rtmp", "http"),     # RTMP stream or web interface
}


def _camera_payloads(ip: str, port: int) -> list[bytes]:
    payloads: list[bytes] = []
    for kind in CAMERA_PROBE_KINDS.get(port, ()):
        if kind == "http":
            payloads.append(_http_probe(ip))
        elif kind == "rtsp":
            payloads.append(_rtsp_probe(ip, port))
        elif kind == "rtmp":
            payloads.append(_rtmp_probe())
        elif kind == "x11":
            payloads.append(_x11_probe())
        elif kind == "dahua":
            payloads.append(_dahua_probe())
    return payloads


# --------------------------------------------------------------- scanning

@dataclass
class ScanState:
    total_probes: int
    total_hosts: int = 0
    done: int = 0
    open_ports: int = 0
    refused: int = 0
    timeouts: int = 0
    unverified: int = 0
    errors: int = 0
    skipped: int = 0
    host_checked: int = 0          # IPs whose required ports have all been checked
    closed_hosts: int = 0          # IPs finished with no open port at all
    final_checked_hosts: set[str] = field(default_factory=set)
    ports_per_host: int = 0
    host_remaining: dict[str, int] = field(default_factory=dict)
    open_hosts: dict[str, set[int]] = field(default_factory=dict)


@dataclass
class ScanOptions:
    timeout: float
    retries: int
    verify_timeout: float
    verify_mode: str
    concurrency: int
    early_exit: bool

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> "ScanOptions":
        return cls(
            timeout=args.timeout,
            retries=args.retries,
            verify_timeout=args.verify_timeout,
            verify_mode=args.verify,
            concurrency=args.concurrency,
            early_exit=not args.all_ports,
        )

    @property
    def per_probe(self) -> float:
        """Worst-case duration of a single probe, sec."""
        value = self.timeout * (self.retries + 1)
        if self.verify_mode != "connect":
            value += self.verify_timeout
        return value


# Local resource exhaustion (ephemeral ports, buffers, descriptors) is a scanner
# failure, not a sign of a closed host, so such attempts are retried.
_LOCAL_RESOURCE_ERRNOS = {11, 23, 24, 98, 99, 105, 10024, 10048, 10049, 10055}


def _is_local_resource_error(exc: OSError) -> bool:
    winerror = getattr(exc, "winerror", None)
    return exc.errno in _LOCAL_RESOURCE_ERRNOS or winerror in _LOCAL_RESOURCE_ERRNOS


async def _read_some(reader: asyncio.StreamReader, timeout: float) -> bytes | None:
    """Read the first response bytes. None - timeout/error, b'' - close."""
    if timeout <= 0:
        return None
    try:
        # asyncio.timeout is cheaper than wait_for: no extra task and
        # cancellation on every timeout, which matters for thousands of probes.
        async with asyncio.timeout(timeout):
            return await reader.read(2048)
    except asyncio.CancelledError:
        raise
    except Exception:
        return None


async def _send_and_read(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    payload: bytes,
    timeout: float,
) -> bool:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    try:
        writer.write(payload)
        async with asyncio.timeout(max(0.05, deadline - loop.time())):
            await writer.drain()
    except asyncio.CancelledError:
        raise
    except Exception:
        return False
    data = await _read_some(reader, max(0.05, deadline - loop.time()))
    return bool(data)


async def _verify_tls(writer: asyncio.StreamWriter, timeout: float) -> bool:
    """A real TLS handshake over an already open connection."""
    loop = asyncio.get_running_loop()
    context = _TLS_CONTEXT
    protocol = getattr(writer, "_protocol", None)
    if protocol is None:
        return False
    upgraded = None
    try:
        async with asyncio.timeout(timeout):
            upgraded = await loop.start_tls(
                writer.transport, protocol, context, server_hostname=None
            )
        return upgraded.get_extra_info("ssl_object") is not None
    except asyncio.CancelledError:
        raise
    except Exception:
        return False
    finally:
        if upgraded is not None:
            try:
                upgraded.close()
            except Exception:
                pass


async def _verify_fresh(ip: str, port: int, payload: bytes, timeout: float) -> bool:
    """Fallback check over a new connection with an arbitrary probe."""
    loop = asyncio.get_running_loop()
    started = loop.time()
    try:
        async with asyncio.timeout(min(timeout, 1.0)):
            reader, writer = await asyncio.open_connection(ip, port)
    except asyncio.CancelledError:
        raise
    except Exception:
        return False
    try:
        remaining = max(0.1, timeout - (loop.time() - started))
        return await _send_and_read(reader, writer, payload, remaining)
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def _verify_http_fresh(ip: str, port: int, timeout: float) -> bool:
    """Fallback HTTP check over a new connection (e.g. HTTP on port 443)."""
    return await _verify_fresh(ip, port, _http_probe(ip), timeout)


async def _verify_camera(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ip: str,
    port: int,
    timeout: float,
) -> bool:
    """Confirm a service on camera ports: banner + several probes."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    payloads = _camera_payloads(ip, port)
    if not payloads:
        return False
    # 1. Some devices (e.g. Hikvision SDK on 8000) speak first.
    data = await _read_some(reader, min(0.3, timeout * 0.25))
    if data:
        return True
    closed = data == b""
    remaining = deadline - loop.time()
    if remaining <= 0.1:
        return False
    # 2. Main probe over the already open connection.
    if not closed:
        share = remaining * (0.6 if len(payloads) > 1 else 1.0)
        if await _send_and_read(reader, writer, payloads[0], max(0.1, share)):
            return True
    # 3. Fallback probes over new connections while time remains.
    for payload in payloads[1:]:
        remaining = deadline - loop.time()
        if remaining <= 0.15:
            break
        if await _verify_fresh(ip, port, payload, remaining):
            return True
    return False


async def _verify_generic(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ip: str,
    timeout: float,
) -> bool:
    """Unknown port: wait for a banner, then try HTTP HEAD."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    data = await _read_some(reader, min(0.5, timeout * 0.4))
    if data:
        return True
    if data == b"":
        return False
    remaining = deadline - loop.time()
    if remaining <= 0.05:
        return False
    return await _send_and_read(reader, writer, _http_probe(ip), remaining)


async def _verify_service(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ip: str,
    port: int,
    timeout: float,
) -> bool:
    """Confirm that a service is actually running behind the port."""
    loop = asyncio.get_running_loop()
    if port in TLS_PORTS:
        started = loop.time()
        if await _verify_tls(writer, timeout):
            return True
        remaining = timeout - (loop.time() - started)
        if remaining > 0.35:
            return await _verify_http_fresh(ip, port, remaining)
        return False
    if port in BANNER_PORTS:
        return bool(await _read_some(reader, timeout))
    if port in CAMERA_PROBE_KINDS:
        return await _verify_camera(reader, writer, ip, port, timeout)
    if port in HTTP_PORTS:
        return await _send_and_read(reader, writer, _http_probe(ip), timeout)
    special = SPECIAL_PROBES.get(port)
    if special is not None:
        return await _send_and_read(reader, writer, special, timeout)
    return await _verify_generic(reader, writer, ip, timeout)


async def _probe_once(
    ip: str, port: int, timeout: float, verify_timeout: float, verify_mode: str
) -> str:
    """One attempt. Outcome: open, unverified, refused, timeout or error."""
    for attempt in range(7):
        try:
            async with asyncio.timeout(timeout):
                reader, writer = await asyncio.open_connection(ip, port)
        except ConnectionRefusedError:
            return "refused"
        except (asyncio.TimeoutError, TimeoutError):
            return "timeout"
        except asyncio.CancelledError:
            raise
        except OSError as exc:
            if _is_local_resource_error(exc) and attempt < 6:
                # The wait grows while the scheduler is busy, so a burst of
                # failed attempts does not hammer the socket layer again.
                await asyncio.sleep(min(0.04 * (2 ** attempt), 0.8))
                continue
            return "error"
        except Exception:
            return "error"
        else:
            verified = True
            if verify_mode != "connect":
                try:
                    verified = await _verify_service(reader, writer, ip, port, verify_timeout)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    verified = False
            # Closing needs no round-trip; abort() also releases buffer memory
            # right away for unverified (possibly fake) connections.
            try:
                transport = getattr(writer, "transport", None)
                if verified and transport is not None:
                    writer.close()
                elif transport is not None:
                    transport.abort()
                else:
                    writer.close()
            except Exception:
                pass
            return "open" if verified else "unverified"
    return "error"


async def probe_port(
    ip: str,
    port: int,
    timeout: float,
    retries: int,
    verify_timeout: float,
    verify_mode: str,
) -> str:
    """Connection attempt with retries only on timeout."""
    outcome = "timeout"
    for _ in range(retries + 1):
        outcome = await _probe_once(ip, port, timeout, verify_timeout, verify_mode)
        if outcome != "timeout":
            return outcome
    return outcome


def iter_probes(hosts: Iterator[str], ports: list[int]) -> Iterator[tuple[str, int]]:
    """Lazy sequence of (IP, port): all ports of the first IP first."""
    for ip in hosts:
        for port in ports:
            yield ip, port


async def _worker(
    probe_iter: Iterator[tuple[str, int]],
    timeout: float,
    retries: int,
    verify_timeout: float,
    verify_mode: str,
    early_exit: bool,
    state: ScanState,
    on_open: Callable[[str, int, bool], None],
    on_closed: Callable[[], None] | None = None,
    track_hosts: bool = True,
) -> None:
    while True:
        try:
            ip, port = next(probe_iter)
        except StopIteration:
            return
        if track_hosts and ip not in state.host_remaining:
            state.host_remaining[ip] = state.ports_per_host

        # Host already confirmed on another port - remaining ports not needed.
        if early_exit and ip in state.open_hosts:
            state.skipped += 1
            state.done += 1
            if track_hosts and _release_probe(ip, state, early_exit) and on_closed:
                on_closed()
            continue

        outcome = "timeout"
        for _ in range(retries + 1):
            outcome = await _probe_once(ip, port, timeout, verify_timeout, verify_mode)
            if outcome != "timeout":
                break
        state.done += 1

        if outcome == "open":
            state.open_ports += 1
            known = state.open_hosts.get(ip)
            is_new_host = known is None
            if known is None:
                known = set()
                state.open_hosts[ip] = known
            known.add(port)
            on_open(ip, port, is_new_host)
        elif outcome == "refused":
            state.refused += 1
        elif outcome == "timeout":
            state.timeouts += 1
        elif outcome == "unverified":
            state.unverified += 1
        else:
            state.errors += 1

        if track_hosts and _release_probe(ip, state, early_exit) and on_closed:
            on_closed()


def _release_probe(ip: str, state: ScanState, early_exit: bool) -> bool:
    """Mark completion of another port of the IP. True - the IP has just been closed."""
    remaining = state.host_remaining.get(ip)
    if remaining is None:
        return False
    remaining -= 1
    if remaining > 0:
        state.host_remaining[ip] = remaining
        return False
    state.host_remaining.pop(ip, None)
    return _finish_host(ip, state, early_exit)


def _finish_host(ip: str, state: ScanState, early_exit: bool) -> bool:
    """Account for an IP whose ports have all been checked. True - the IP is closed."""
    if ip in state.final_checked_hosts:
        return False
    state.final_checked_hosts.add(ip)
    state.host_checked += 1
    if ip not in state.open_hosts:
        state.closed_hosts += 1
        return True
    return False


def format_duration(seconds: float) -> str:
    total = max(0, int(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def progress_snapshot(state: ScanState, started: float) -> dict:
    """Progress snapshot for the UI (plain values, no references to state)."""
    elapsed = max(time.monotonic() - started, 1e-9)
    total_hosts = state.total_hosts
    checked = state.host_checked
    percent = min(100.0, checked * 100.0 / total_hosts) if total_hosts else 0.0
    probe_rate = state.done / elapsed
    host_rate = checked / elapsed
    eta = (total_hosts - checked) / host_rate if host_rate > 0 else 0.0
    return {
        "elapsed": elapsed,
        "total_hosts": total_hosts,
        "hosts_checked": checked,
        "open_hosts": len(state.open_hosts),
        "closed_hosts": state.closed_hosts,
        "percent": percent,
        "total_probes": state.total_probes,
        "done": state.done,
        "open_ports": state.open_ports,
        "refused": state.refused,
        "timeouts": state.timeouts,
        "unverified": state.unverified,
        "errors": state.errors,
        "skipped": state.skipped,
        "probe_rate": probe_rate,
        "host_rate": host_rate,
        "eta": eta,
    }


async def _progress_reporter(
    state: ScanState, started: float, tty: bool, stop: asyncio.Event
) -> None:
    interval = 0.5 if tty else 5.0
    last_plain = time.monotonic()
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
            return
        except (asyncio.TimeoutError, TimeoutError):
            pass
        snap = progress_snapshot(state, started)
        line = (
            f"Progress: {snap['percent']:5.1f}% | IP {_fmt_int(snap['hosts_checked'])}/"
            f"{_fmt_int(snap['total_hosts'])} (open {_fmt_int(snap['open_hosts'])}, "
            f"closed {_fmt_int(snap['closed_hosts'])}) | probes {_fmt_int(snap['done'])}/"
            f"{_fmt_int(snap['total_probes'])} | {format_rate(snap['host_rate'])} IP/s | "
            f"elapsed {format_duration(snap['elapsed'])} | "
            f"left ~{format_duration(snap['eta'])}"
        )
        if tty:
            sys.stdout.write("\r" + line + " " * 6)
            sys.stdout.flush()
        elif time.monotonic() - last_plain >= 5.0:
            print(line, flush=True)
            last_plain = time.monotonic()


async def _callback_reporter(
    state: ScanState,
    started: float,
    interval: float,
    stop: asyncio.Event,
    on_tick: Callable[[dict], None],
) -> None:
    """Regularly emit progress snapshots to the outside (for the UI window)."""
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
            return
        except (asyncio.TimeoutError, TimeoutError):
            pass
        try:
            on_tick(progress_snapshot(state, started))
        except Exception:
            pass


def merge_ports(ports: list[int], extra: list[int]) -> list[int]:
    """Add ports to the list without duplicates (order of the originals preserved)."""
    result = list(ports)
    seen = set(result)
    for port in extra:
        if port not in seen:
            seen.add(port)
            result.append(port)
    return result


async def run_scan(
    hosts: Iterator[str],
    total_probes: int,
    ports: list[int],
    timeout: float,
    retries: int,
    verify_timeout: float,
    verify_mode: str,
    concurrency: int,
    early_exit: bool,
    state: ScanState,
    on_open: Callable[[str, int, bool], None],
    on_closed: Callable[[], None] | None = None,
    progress: bool = True,
    on_progress: Callable[[dict], None] | None = None,
    progress_interval: float = 0.2,
) -> float:
    state.ports_per_host = len(ports)
    stop = asyncio.Event()
    started = time.monotonic()
    reporter = None
    if on_progress is not None:
        reporter = asyncio.create_task(
            _callback_reporter(state, started, progress_interval, stop, on_progress)
        )
    elif progress:
        tty = sys.stdout.isatty()
        reporter = asyncio.create_task(_progress_reporter(state, started, tty, stop))
    probe_iter = iter_probes(hosts, ports)
    worker_count = max(1, min(concurrency, total_probes, effective_connections(concurrency)))
    workers = [
        asyncio.create_task(
            _worker(
                probe_iter, timeout, retries, verify_timeout, verify_mode,
                early_exit, state, on_open, on_closed,
            )
        )
        for _ in range(worker_count)
    ]
    try:
        await asyncio.gather(*workers)
    finally:
        stop.set()
        if reporter is not None:
            await reporter
    return time.monotonic() - started


# ---------------------------------------------------------------------- files

WRITE_EVERY = 25


def _resolve_cli_path(value: str | None, default_name: str, base: Path) -> Path:
    if not value:
        return (base / default_name).resolve()
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    return path.resolve()


def _norm_path(path: Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _clear_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n"):
        pass


class AppendSink:
    """Buffered line appending; the file has already been cleared at run start."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._buffer: list[str] = []
        self._last_flush = time.monotonic()

    def add(self, line: str) -> None:
        self._buffer.append(line)
        if len(self._buffer) >= WRITE_EVERY or time.monotonic() - self._last_flush >= 0.5:
            self.flush()

    def flush(self) -> None:
        if not self._buffer:
            return
        with self.path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(self._buffer) + "\n")
        self._buffer.clear()
        self._last_flush = time.monotonic()


def _rewrite_results(
    output_path: Path,
    details_path: Path | None,
    open_hosts: dict[str, set[int]],
    output_format: str = "both",
) -> None:
    """Write the result in a stable order: IPs ascending, ports ascending."""
    ips = sorted(open_hosts, key=ip_sort_key)
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        if output_format == "ip-port":
            for ip in ips:
                for port in sorted(open_hosts[ip]):
                    handle.write(format_endpoint(ip, port) + "\n")
        else:
            for ip in ips:
                handle.write(ip + "\n")
    if details_path is not None and output_format == "both":
        with details_path.open("w", encoding="utf-8", newline="\n") as handle:
            for ip in ips:
                for port in sorted(open_hosts[ip]):
                    handle.write(format_endpoint(ip, port) + "\n")


# --------------------------------------------------------------- CLI and launch

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ips_scanner",
        description="Fast asynchronous scanner for open IP addresses (TCP connect).",
        epilog=(
            "Examples:\n"
            "  ips_scanner.exe\n"
            "  ips_scanner.exe --preset web\n"
            "  ips_scanner.exe --ports 22,80,443,8000-8010\n"
            "  ips_scanner.exe -i other.txt -o result.txt --all-ports -t 2 -c 1000\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-i", "--input", help=f"file with ranges (default {DEFAULT_INPUT})")
    parser.add_argument("-o", "--output", help=f"file with open IPs (default {DEFAULT_OUTPUT})")
    parser.add_argument("--details", help=f"\"IP:port\" file (default {DEFAULT_DETAILS})")
    parser.add_argument(
        "--preset",
        choices=list(PORT_PRESETS),
        default=None,
        help=f"preset of ports to check (default {DEFAULT_PRESET})",
    )
    parser.add_argument(
        "-p", "--ports",
        default=None,
        help="custom list of ports, e.g. 22,80,443,8000-8010",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"timeout of one TCP attempt, sec (default {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "-c", "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help=f"concurrent connections, any integer >= 1 (default {DEFAULT_CONCURRENCY})",
    )
    parser.add_argument(
        "-r", "--retries",
        type=int,
        default=DEFAULT_RETRIES,
        help=f"retries after a timeout (default {DEFAULT_RETRIES})",
    )
    parser.add_argument(
        "--verify",
        choices=("auto", "connect"),
        default=DEFAULT_VERIFY,
        help=(
            "auto - confirm by service response (accurate, default); "
            "connect - trust only the TCP handshake (fast, but false "
            "positives are possible behind a proxy/firewall)"
        ),
    )
    parser.add_argument(
        "--verify-timeout",
        type=float,
        default=DEFAULT_VERIFY_TIMEOUT,
        help=f"timeout for confirming a service response, sec (default {DEFAULT_VERIFY_TIMEOUT})",
    )
    parser.add_argument(
        "--all-ports",
        action="store_true",
        help="check all ports of an open IP instead of stopping at the first one",
    )
    parser.add_argument(
        "--format",
        choices=("both", "ip", "ip-port"),
        default="both",
        help=(
            "result format: both - IPs in -o and IP:port in --details (default); "
            "ip - IPs only; ip-port - IP:port lines in the -o file"
        ),
    )
    parser.add_argument("--no-details", action="store_true", help="do not create the ports file")
    parser.add_argument(
        "--gui", action="store_true", help="open the GUI window (same as running without arguments)"
    )
    parser.add_argument("--pause", action="store_true", help="always wait for Enter at the end")
    parser.add_argument("--no-pause", action="store_true", help="never wait for Enter at the end")
    return parser


def _launched_by_double_click() -> bool:
    """True if the exe was launched by itself (double-click), not from a terminal."""
    if os.name != "nt" or not getattr(sys, "frozen", False):
        return False
    try:
        import ctypes

        pids = (ctypes.c_uint32 * 8)()
        count = ctypes.windll.kernel32.GetConsoleProcessList(pids, 8)
        return count == 1
    except Exception:
        return False


def _pause_at_end(args: argparse.Namespace) -> None:
    if args.no_pause or sys.stdin is None or not sys.stdin.isatty():
        return
    if not (args.pause or _launched_by_double_click()):
        return
    try:
        input("\nPress Enter to close this window...")
    except (EOFError, KeyboardInterrupt):
        pass


def _attach_parent_console() -> bool:
    """For windowed builds: attach to the cmd/PowerShell console the exe was launched from."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.kernel32.AttachConsole(-1))
    except Exception:
        return False


def _configure_console() -> None:
    attached = False
    for name, fd in (("stdout", 1), ("stderr", 2)):
        if getattr(sys, name) is not None:
            continue
        stream = None
        try:
            import msvcrt

            handle = msvcrt.get_osfhandle(fd)
            if handle not in (0, -1):
                stream = open(fd, "w", encoding="utf-8", errors="replace", closefd=False)
        except Exception:
            stream = None
        if stream is None and os.name == "nt":
            if not attached:
                attached = _attach_parent_console()
            if attached:
                try:
                    stream = open("CONOUT$", "w", encoding="utf-8", errors="replace")
                except Exception:
                    stream = None
        if stream is None:
            stream = open(os.devnull, "w", encoding="utf-8")
        setattr(sys, name, stream)
    if os.name == "nt" and sys.stdin is None and attached:
        try:
            sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass


def _read_ranges(path: Path) -> ParsedRanges:
    if not path.exists():
        raise ConfigError(f"ranges file not found: {path}")
    if not path.is_file():
        raise ConfigError(f"path is not a file: {path}")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        text = path.read_text(encoding="cp1251", errors="replace")
    except OSError as exc:
        raise ConfigError(f"failed to read {path}: {exc}") from None
    parsed = parse_ranges_text(text)
    if not parsed.intervals:
        raise ConfigError(f"file {path} contains no valid IP ranges")
    return parsed


def _fmt_int(value: int) -> str:
    return f"{value:,}".replace(",", " ")


def format_rate(rate: float) -> str:
    """Format a per-second rate: whole numbers when large, decimals when small."""
    if rate <= 0:
        return "0"
    if rate >= 100:
        return _fmt_int(int(round(rate)))
    if rate >= 1:
        return f"{rate:.1f}"
    return f"{rate:.2f}"


def _ports_preview(ports: list[int]) -> str:
    if len(ports) <= 12:
        return ", ".join(map(str, ports))
    return ", ".join(map(str, ports[:10])) + f", ... , {ports[-1]} (total {len(ports)})"


def _parse_and_validate(
    args: argparse.Namespace, input_path: Path
) -> tuple[ParsedRanges, list[int], str]:
    if args.preset and args.ports:
        raise ConfigError("specify only one of: --preset or --ports")
    ports, ports_label = resolve_ports(args.preset, args.ports)
    if not 0 < args.timeout <= 60:
        raise ConfigError("timeout must be within (0; 60] seconds")
    if args.concurrency < 1:
        raise ConfigError("concurrent connections must be at least 1")
    if not 0 <= args.retries <= 10:
        raise ConfigError("retries must be between 0 and 10")
    if not 0.2 <= args.verify_timeout <= 15:
        raise ConfigError("--verify-timeout must be within 0.2-15 seconds")
    parsed = _read_ranges(input_path)
    return parsed, ports, ports_label


def main(argv: list[str] | None = None) -> int:
    _configure_console()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if len(raw_argv) == 2 and raw_argv[0] == WORKER_ARG:
        from scan_worker import worker_main

        return worker_main(sys.modules[__name__], raw_argv[1], standalone=True)
    if not raw_argv:
        return run_gui()
    args = build_parser().parse_args(raw_argv)
    if args.gui:
        return run_gui()

    output_format = args.format
    base = app_dir()
    input_path = _resolve_cli_path(args.input, DEFAULT_INPUT, base)
    output_path = _resolve_cli_path(args.output, DEFAULT_OUTPUT, base)
    details_path = (
        None if args.no_details else _resolve_cli_path(args.details, DEFAULT_DETAILS, base)
    )
    output_details_path = details_path if output_format == "both" else None
    paths = [input_path, output_path] + ([details_path] if details_path else [])
    if len({_norm_path(path) for path in paths}) != len(paths):
        print("Error: --input, --output and --details files must be different.", file=sys.stderr)
        _pause_at_end(args)
        return 2

    # Result files are cleared on EVERY run, before the ranges are even read.
    try:
        _clear_file(output_path)
        if details_path is not None:
            _clear_file(details_path)
        parsed, ports, ports_label = _parse_and_validate(args, input_path)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        _pause_at_end(args)
        return 2
    except OSError as exc:
        print(f"File access error: {exc}", file=sys.stderr)
        _pause_at_end(args)
        return 2

    for warning in parsed.warnings:
        print(f"Warning: {warning}")

    if args.all_ports:
        ports = merge_ports(ports, list(range(1, 65536)))
        ports_label = ports_label + " + all other ports 1-65535"

    host_count = sum(item.count for item in parsed.intervals)
    probes_total = host_count * len(ports)
    state = ScanState(total_probes=probes_total, total_hosts=host_count)
    output_sink = AppendSink(output_path)
    details_sink = AppendSink(output_details_path) if output_details_path is not None else None

    workers = min(args.concurrency, probes_total, effective_connections(args.concurrency))
    per_probe = args.timeout * (args.retries + 1)
    if args.verify != "connect":
        per_probe += args.verify_timeout
    worst_seconds = math.ceil(probes_total / workers) * per_probe
    print("=" * 64)
    print("Open IP Address Scanner")
    print("=" * 64)
    print(f"Ranges: {input_path}")
    print(f"Unique IPs: {_fmt_int(host_count)} (intervals: {len(parsed.intervals)})")
    print(f"Ports: {ports_label} - {_ports_preview(ports)}")
    print(f"TCP timeout: {args.timeout:g} s | retries: {args.retries} | workers: {workers}")
    if args.verify == "connect":
        print("Verification: TCP handshake only (fast mode, false positives possible)")
    else:
        print(f"Verification: service response (HTTP/TLS/banner), timeout {args.verify_timeout:g} s")
    print(f"Total probes: {_fmt_int(probes_total)}")
    if probes_total > 2_000_000:
        print("Warning: the scan volume is very large - scanning may take a long time.")
    print(f"Worst-case estimate (if nobody responds): ~{format_duration(worst_seconds)}")
    if output_format == "ip-port":
        print(f"Result (IP:port): {output_path}")
    else:
        print(f"Open IPs: {output_path}")
    if details_sink is not None:
        print(f"Open ports: {details_path}")
    print("Scanning... (Ctrl+C to stop; findings are saved as they arrive)", flush=True)

    def on_open(ip: str, port: int, is_new_host: bool) -> None:
        if output_format == "ip-port":
            output_sink.add(format_endpoint(ip, port))
            return
        if is_new_host:
            output_sink.add(ip)
        if details_sink is not None:
            details_sink.add(format_endpoint(ip, port))

    interrupted = False
    elapsed = 0.0
    scan_started = time.monotonic()
    try:
        elapsed = asyncio.run(
            run_scan(
                iter_hosts(parsed.intervals),
                probes_total,
                ports,
                args.timeout,
                args.retries,
                args.verify_timeout,
                args.verify,
                args.concurrency,
                not args.all_ports,
                state,
                on_open,
            )
        )
    except KeyboardInterrupt:
        interrupted = True
        elapsed = time.monotonic() - scan_started
        print("\nInterrupted by user - saving findings...")
    finally:
        output_sink.flush()
        if details_sink is not None:
            details_sink.flush()

    exit_code = 0
    try:
        _rewrite_results(output_path, output_details_path, state.open_hosts, output_format)
    except OSError as exc:
        print(f"Error writing results: {exc}", file=sys.stderr)
        exit_code = 1

    open_hosts = sorted(state.open_hosts, key=ip_sort_key)
    print()
    if interrupted:
        print("Scan stopped early - results are incomplete.")
    print(
        f"IPs processed: {_fmt_int(state.host_checked)} of {_fmt_int(host_count)} | "
        f"open IPs: {_fmt_int(len(open_hosts))} | closed IPs: {_fmt_int(state.closed_hosts)}"
    )
    print(
        f"Probes completed: {_fmt_int(state.done)} of {_fmt_int(probes_total)} | "
        f"open IP:port pairs: {_fmt_int(state.open_ports)}"
    )
    print(
        f"Closed ports (RST): {_fmt_int(state.refused)} | "
        f"timeouts: {_fmt_int(state.timeouts)} | "
        f"unverified (no service response): {_fmt_int(state.unverified)} | "
        f"errors: {_fmt_int(state.errors)} | skipped: {_fmt_int(state.skipped)}"
    )
    if elapsed > 0:
        host_speed = state.host_checked / elapsed
        probe_speed = int(round(state.done / elapsed))
        print(
            f"Time: {format_duration(elapsed)} "
            f"({format_rate(host_speed)} IP/s, {_fmt_int(probe_speed)} probes/s)"
        )
    if state.unverified and args.verify == "auto":
        print(
            "Tip: \"unverified\" means the TCP handshake succeeded, but the service did not respond. "
            "This may be a firewall/proxy; for a slow service increase --verify-timeout."
        )
    if state.errors:
        print("Tip: there were connection errors - decrease --concurrency or increase --timeout.")

    if open_hosts:
        print("\nOpen IPs (detected ports):")
        limit = 50
        for ip in open_hosts[:limit]:
            ports_text = ", ".join(str(port) for port in sorted(state.open_hosts[ip]))
            print(f"  {ip}  [{ports_text}]")
        if len(open_hosts) > limit:
            print(f"  ... and {_fmt_int(len(open_hosts) - limit)} more (full list is in the file)")
    else:
        print("\nNo open IPs found.")

    if output_format == "ip-port":
        print(f"\nDone. Result (IP:port): {output_path}")
    else:
        print(f"\nDone. Result: {output_path}")
    if details_sink is not None:
        print(f"Ports: {details_path}")
    _pause_at_end(args)
    if interrupted:
        exit_code = 130
    return exit_code


def run_gui() -> int:
    """Launch the GUI window (implemented in ips_gui.py)."""
    try:
        from ips_gui import gui_main
    except Exception as exc:
        print(f"Error: failed to load the GUI: {exc}", file=sys.stderr)
        return 1
    return gui_main(sys.modules[__name__])


if __name__ == "__main__":
    raise SystemExit(main())



