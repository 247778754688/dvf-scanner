#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ips_scanner.py — быстрый и точный сканер открытых IP-адресов.

Как работает:
  1. Читает IP-диапазоны из ip_ranges.txt (IP, CIDR, диапазоны, IPv4/IPv6).
  2. Асинхронно проверяет каждый адрес по списку TCP-портов (asyncio + 800
     одновременных подключений, ленивый перебор адресов — память не растёт).
  3. В режиме по умолчанию (--verify auto) открытым считается только тот порт,
     где после TCP-соединения сервис реально ответил: HTTP-сервер — на HEAD,
     TLS-сервер — на рукопожатие, SSH/SMTP/MySQL и др. — баннером, Redis,
     PostgreSQL, SMB, RDP, MongoDB, Memcached, MSSQL, SOCKS5 — на свою пробу.
     Это отсекает ложные срабатывания прокси, NAT и межсетевых экранов,
     которые «отвечают» за недоступные адреса.
  4. После первого подтверждённого порта IP считается открытым, остальные его
     порты пропускаются (если не указан --all-ports).
  5. open_ips.txt и open_ips_ports.txt очищаются при каждом запуске и
     дополняются сразу по мере находок, затем сортируются.
  6. Без параметров командной строки открывается окно с интерфейсом
     (ips_gui.py): прогресс по IP, счётчики открытых/закрытых, выбор формата
     результата (только IP или IP:порт). С параметрами — консольный режим;
     формат результата задаёт --format {both,ip,ip-port}.

Форматы ip_ranges.txt:
    192.168.1.10                  один адрес
    192.168.1.0/24                CIDR
    192.168.1.10-192.168.1.50     диапазон
    192.168.1.10-50               диапазон по последнему октету
    10.0.0.1-10.0.0.5, 10.0.1.0/24  несколько через запятую
    # комментарий

Зависимостей нет — только стандартная библиотека Python 3.11+.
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
DEFAULT_TIMEOUT = 1.2      # секунд на одну TCP-попытку
DEFAULT_CONCURRENCY = 800  # одновременных TCP-подключений
DEFAULT_RETRIES = 1        # повтор таймаута (0 = без повторов)
DEFAULT_VERIFY = "auto"    # auto = подтверждать ответом сервиса, connect = только TCP
DEFAULT_VERIFY_TIMEOUT = 1.5  # секунд на подтверждение ответа сервиса

# Как подтверждается открытый порт в режиме --verify auto:
#   * баннерные сервисы сами присылают приветствие (SSH, FTP, SMTP, MySQL...);
#   * HTTP-сервисы отвечают на HEAD-запрос;
#   * TLS-сервисы проходят настоящее TLS-рукопожатие (OpenSSL);
#   * для остальных известных портов отправляется своя протокольная проба;
#   * порты камер/видеонаблюдения (8000, 37777, 6000, 9008, 1935) проверяются
#     несколькими пробами: баннер, HTTP, RTSP, RTMP, DVRIP (Dahua), X11.
BANNER_PORTS = {21, 22, 23, 25, 110, 143, 587, 3306, 5900}
TLS_PORTS = {443, 465, 636, 853, 990, 993, 995, 5061, 5986, 8443, 8883, 9443}
HTTP_PORTS = {
    80, 81, 3000, 5000, 5985, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090,
    9200, 2375,
}

# Порты в порядке убывания вероятности открытия: чем раньше порт,
# тем быстрее сканер подтвердит открытый IP и пропустит остальные порты.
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
    """Ошибка входных данных или параметров запуска."""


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
    """Папка рядом с exe (в собранной версии) или со скриптом."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def parse_ports(spec: str) -> list[int]:
    """'80,443,8000-8010' -> [80, 443, 8000, ... 8010] без повторов."""
    ports: list[int] = []
    seen: set[int] = set()
    if not spec or not spec.strip():
        raise ConfigError("пустой список портов")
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
            raise ConfigError(f"некорректный порт или диапазон: «{raw}»") from None
        for port in chunk:
            if not 1 <= port <= 65535:
                raise ConfigError(f"порт вне диапазона 1-65535: {port}")
            if port not in seen:
                seen.add(port)
                ports.append(port)
    if not ports:
        raise ConfigError("пустой список портов")
    return ports


def resolve_ports(preset: str | None, custom: str | None) -> tuple[list[int], str]:
    """Вернуть список портов и его человекочитаемое описание."""
    if custom:
        ports = parse_ports(custom)
        return ports, f"свой список ({len(ports)})"
    name = (preset or DEFAULT_PRESET).strip().lower()
    if name not in PORT_PRESETS:
        names = ", ".join(PORT_PRESETS)
        raise ConfigError(f"неизвестный набор портов «{name}». Доступны: {names}")
    return list(PORT_PRESETS[name]), f"набор «{name}» ({len(PORT_PRESETS[name])})"


_SHORT_RANGE_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")


def _parse_token(token: str) -> Interval:
    """Разобрать один элемент: IP, CIDR, полный диапазон или a.b.c.d-e."""
    if "/" in token:
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            raise ValueError("некорректный IP/CIDR") from None
        return Interval(network.version, int(network.network_address), int(network.broadcast_address))

    if "-" in token:
        short = _SHORT_RANGE_RE.match(token)
        if short:
            prefix, lo_text, hi_text = short.groups()
            lo, hi = int(lo_text), int(hi_text)
            try:
                first = ipaddress.IPv4Address(prefix + lo_text)  # проверяет префикс и lo
                ipaddress.IPv4Address(prefix + hi_text)
            except ValueError:
                raise ValueError("некорректный IPv4-адрес в диапазоне") from None
            if lo > hi:
                raise ValueError("начало диапазона больше конца")
            return Interval(4, int(first), int(first) + (hi - lo))
        left, sep, right = token.partition("-")
        if not sep or "-" in right:
            raise ValueError("непонятный диапазон")
        try:
            first_ip = ipaddress.ip_address(left)
            last_ip = ipaddress.ip_address(right)
        except ValueError:
            raise ValueError("некорректный IP-адрес в диапазоне") from None
        if first_ip.version != last_ip.version:
            raise ValueError("адреса разных версий IP")
        if int(first_ip) > int(last_ip):
            raise ValueError("начало диапазона больше конца")
        return Interval(first_ip.version, int(first_ip), int(last_ip))

    try:
        address = ipaddress.ip_address(token)
    except ValueError:
        raise ValueError("некорректный IP-адрес") from None
    return Interval(address.version, int(address), int(address))


def _merge_intervals(intervals: list[Interval]) -> list[Interval]:
    """Объединить пересекающиеся и соседние интервалы, убрать дубли."""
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
    """Разобрать содержимое файла диапазонов. Ошибочные строки пропускаются."""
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
                warnings.append(f"строка {line_no}: «{token}» пропущено — {exc}")
                continue
            entries += 1

    return ParsedRanges(_merge_intervals(intervals), entries, warnings)


def format_ipv4(value: int) -> str:
    return f"{value >> 24}.{(value >> 16) & 255}.{(value >> 8) & 255}.{value & 255}"


def iter_hosts(intervals: list[Interval]) -> Iterator[str]:
    """Ленивый перебор адресов: миллионы IP не занимают память."""
    for item in intervals:
        if item.version == 4:
            for value in range(item.start, item.end + 1):
                yield format_ipv4(value)
        else:
            for value in range(item.start, item.end + 1):
                yield str(ipaddress.IPv6Address(value))


def ip_sort_key(ip: str) -> tuple[int, int]:
    address = ipaddress.ip_address(ip)
    return address.version, int(address)


def format_endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


# --------------------------------------------------------- пробы подтверждения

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
    1080: b"\x05\x01\x00",  # SOCKS5: приветствие без аутентификации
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
    """RTMP: C0 (версия 3) + C1 (1536 нулевых байт) — начало рукопожатия."""
    return b"\x03" + b"\x00" * 1536


def _x11_probe() -> bytes:
    """X11: запрос установки соединения (little-endian, протокол 11.0)."""
    return b"l\x00\x0b\x00" + b"\x00" * 8


def _dahua_probe() -> bytes:
    """Dahua DVRIP: запрос realm/random (порт 37777)."""
    return b"\xa0\x01\x00\x00" + b"\x00" * 20 + bytes.fromhex("050201010000a1aa")


# Порядок проб для портов камер/видеонаблюдения: первая проба отправляется
# в уже открытом соединении, запасные — новыми соединениями, пока есть время.
CAMERA_PROBE_KINDS: dict[int, tuple[str, ...]] = {
    8000: ("http", "rtsp"),     # Hikvision SDK (сам шлёт баннер) или веб/ISAPI
    37777: ("dahua", "http"),   # Dahua DVRIP
    6000: ("x11", "http"),      # X11 или веб-интерфейс камеры
    9008: ("http", "rtsp"),     # веб-интерфейс или RTSP
    1935: ("rtmp", "http"),     # RTMP-поток или веб-интерфейс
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


# --------------------------------------------------------------- сканирование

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
    host_checked: int = 0          # IP, у которых проверены все нужные порты
    closed_hosts: int = 0          # IP завершены без единого открытого порта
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
        """Худшая длительность одной проверки, сек."""
        value = self.timeout * (self.retries + 1)
        if self.verify_mode != "connect":
            value += self.verify_timeout
        return value


# Нехватка локальных ресурсов (эфемерные порты, буферы, дескрипторы) — это сбой
# сканера, а не признак закрытого хоста, поэтому такие попытки повторяются.
_LOCAL_RESOURCE_ERRNOS = {11, 23, 24, 98, 99, 105, 10024, 10048, 10049, 10055}


def _is_local_resource_error(exc: OSError) -> bool:
    winerror = getattr(exc, "winerror", None)
    return exc.errno in _LOCAL_RESOURCE_ERRNOS or winerror in _LOCAL_RESOURCE_ERRNOS


async def _read_some(reader: asyncio.StreamReader, timeout: float) -> bytes | None:
    """Прочитать первые байты ответа. None — таймаут/ошибка, b'' — закрытие."""
    if timeout <= 0:
        return None
    try:
        return await asyncio.wait_for(reader.read(2048), timeout=timeout)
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
        await asyncio.wait_for(writer.drain(), timeout=max(0.05, deadline - loop.time()))
    except asyncio.CancelledError:
        raise
    except Exception:
        return False
    data = await _read_some(reader, max(0.05, deadline - loop.time()))
    return bool(data)


async def _verify_tls(writer: asyncio.StreamWriter, timeout: float) -> bool:
    """Настоящее TLS-рукопожатие поверх уже открытого соединения."""
    loop = asyncio.get_running_loop()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    protocol = getattr(writer, "_protocol", None)
    if protocol is None:
        return False
    upgraded = None
    try:
        upgraded = await asyncio.wait_for(
            loop.start_tls(writer.transport, protocol, context, server_hostname=None),
            timeout=timeout,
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
    """Запасная проверка новым соединением с произвольной пробой."""
    loop = asyncio.get_running_loop()
    started = loop.time()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=min(timeout, 1.0)
        )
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
    """Запасная HTTP-проверка новым соединением (например, HTTP на порту 443)."""
    return await _verify_fresh(ip, port, _http_probe(ip), timeout)


async def _verify_camera(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ip: str,
    port: int,
    timeout: float,
) -> bool:
    """Подтверждение сервиса на портах камер: баннер + несколько проб."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    payloads = _camera_payloads(ip, port)
    if not payloads:
        return False
    # 1. Часть устройств (например, Hikvision SDK на 8000) говорит первой.
    data = await _read_some(reader, min(0.3, timeout * 0.25))
    if data:
        return True
    closed = data == b""
    remaining = deadline - loop.time()
    if remaining <= 0.1:
        return False
    # 2. Основная проба в уже открытом соединении.
    if not closed:
        share = remaining * (0.6 if len(payloads) > 1 else 1.0)
        if await _send_and_read(reader, writer, payloads[0], max(0.1, share)):
            return True
    # 3. Запасные пробы новыми соединениями, пока не вышло время.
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
    """Неизвестный порт: ждём баннер, затем пробуем HTTP HEAD."""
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
    """Подтвердить, что за портом действительно работает сервис."""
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
    """Одна попытка. Итог: open, unverified, refused, timeout или error."""
    for attempt in range(7):
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=timeout
            )
        except ConnectionRefusedError:
            return "refused"
        except (asyncio.TimeoutError, TimeoutError):
            return "timeout"
        except asyncio.CancelledError:
            raise
        except OSError as exc:
            if _is_local_resource_error(exc) and attempt < 6:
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
            try:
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
    """Попытка подключения с повторами только при таймауте."""
    outcome = "timeout"
    for _ in range(retries + 1):
        outcome = await _probe_once(ip, port, timeout, verify_timeout, verify_mode)
        if outcome != "timeout":
            return outcome
    return outcome


def iter_probes(hosts: Iterator[str], ports: list[int]) -> Iterator[tuple[str, int]]:
    """Ленивая последовательность (IP, порт): сначала все порты первого IP."""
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

        # Хост уже подтверждён на другом порту — остальные порты не нужны.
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
    """Отметить завершение очередного порта IP. True — IP только что закрыт."""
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
    """Учесть IP, у которого проверены все порты. True — IP закрыт."""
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
    """Снимок прогресса для интерфейса (обычные значения, без ссылок на состояние)."""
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
            f"Прогресс: {snap['percent']:5.1f}% | IP {_fmt_int(snap['hosts_checked'])}/"
            f"{_fmt_int(snap['total_hosts'])} (открыто {_fmt_int(snap['open_hosts'])}, "
            f"закрыто {_fmt_int(snap['closed_hosts'])}) | проверок {_fmt_int(snap['done'])}/"
            f"{_fmt_int(snap['total_probes'])} | прошло {format_duration(snap['elapsed'])} | "
            f"осталось ~{format_duration(snap['eta'])}"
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
    """Регулярно отдавать снимки прогресса наружу (для окна интерфейса)."""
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
    """Добавить порты к списку без дублей (порядок исходных сохраняется)."""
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
    worker_count = max(1, min(concurrency, total_probes))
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


# ---------------------------------------------------------------------- файлы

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
    """Буферизованная дозапись строк; файл уже очищен при старте запуска."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._buffer: list[str] = []

    def add(self, line: str) -> None:
        self._buffer.append(line)
        if len(self._buffer) >= WRITE_EVERY:
            self.flush()

    def flush(self) -> None:
        if not self._buffer:
            return
        with self.path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(self._buffer) + "\n")
        self._buffer.clear()


def _rewrite_results(
    output_path: Path,
    details_path: Path | None,
    open_hosts: dict[str, set[int]],
    output_format: str = "both",
) -> None:
    """Записать итог в стабильном порядке: IP по возрастанию, порты по возрастанию."""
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


# --------------------------------------------------------------- CLI и запуск

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ips_scanner",
        description="Быстрый асинхронный сканер открытых IP-адресов (TCP connect).",
        epilog=(
            "Примеры:\n"
            "  ips_scanner.exe\n"
            "  ips_scanner.exe --preset web\n"
            "  ips_scanner.exe --ports 22,80,443,8000-8010\n"
            "  ips_scanner.exe -i other.txt -o result.txt --all-ports -t 2 -c 1000\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-i", "--input", help=f"файл с диапазонами (по умолчанию {DEFAULT_INPUT})")
    parser.add_argument("-o", "--output", help=f"файл с открытыми IP (по умолчанию {DEFAULT_OUTPUT})")
    parser.add_argument("--details", help=f"файл «IP:порт» (по умолчанию {DEFAULT_DETAILS})")
    parser.add_argument(
        "--preset",
        choices=list(PORT_PRESETS),
        default=None,
        help=f"набор проверяемых портов (по умолчанию {DEFAULT_PRESET})",
    )
    parser.add_argument(
        "-p", "--ports",
        default=None,
        help="свой список портов, например: 22,80,443,8000-8010",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"таймаут одной TCP-попытки, сек (по умолчанию {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "-c", "--concurrency",
        type=int,
        default=DEFAULT_CONCURRENCY,
        help=f"одновременных подключений (по умолчанию {DEFAULT_CONCURRENCY})",
    )
    parser.add_argument(
        "-r", "--retries",
        type=int,
        default=DEFAULT_RETRIES,
        help=f"повторов после таймаута (по умолчанию {DEFAULT_RETRIES})",
    )
    parser.add_argument(
        "--verify",
        choices=("auto", "connect"),
        default=DEFAULT_VERIFY,
        help=(
            "auto — подтверждать ответом сервиса (точно, по умолчанию); "
            "connect — доверять только TCP-рукопожатию (быстро, но возможны "
            "ложные срабатывания за прокси/межсетевым экраном)"
        ),
    )
    parser.add_argument(
        "--verify-timeout",
        type=float,
        default=DEFAULT_VERIFY_TIMEOUT,
        help=f"таймаут подтверждения ответа сервиса, сек (по умолчанию {DEFAULT_VERIFY_TIMEOUT})",
    )
    parser.add_argument(
        "--all-ports",
        action="store_true",
        help="проверять все порты у открытого IP, а не останавливаться на первом",
    )
    parser.add_argument(
        "--format",
        choices=("both", "ip", "ip-port"),
        default="both",
        help=(
            "формат результата: both — IP в -o и IP:порт в --details (по умолчанию); "
            "ip — только IP; ip-port — строки IP:порт в файл -o"
        ),
    )
    parser.add_argument("--no-details", action="store_true", help="не создавать файл с портами")
    parser.add_argument(
        "--gui", action="store_true", help="открыть окно с интерфейсом (то же, что запуск без параметров)"
    )
    parser.add_argument("--pause", action="store_true", help="всегда ждать Enter в конце")
    parser.add_argument("--no-pause", action="store_true", help="никогда не ждать Enter в конце")
    return parser


def _launched_by_double_click() -> bool:
    """True, если exe запущен сам по себе (двойным щелчком), а не из терминала."""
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
        input("\nНажмите Enter, чтобы закрыть окно...")
    except (EOFError, KeyboardInterrupt):
        pass


def _attach_parent_console() -> bool:
    """Для оконной сборки: подключиться к консоли cmd/PowerShell, откуда запущен exe."""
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
        raise ConfigError(f"файл с диапазонами не найден: {path}")
    if not path.is_file():
        raise ConfigError(f"путь не является файлом: {path}")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        text = path.read_text(encoding="cp1251", errors="replace")
    except OSError as exc:
        raise ConfigError(f"не удалось прочитать {path}: {exc}") from None
    parsed = parse_ranges_text(text)
    if not parsed.intervals:
        raise ConfigError(f"в файле {path} нет корректных диапазонов IP")
    return parsed


def _fmt_int(value: int) -> str:
    return f"{value:,}".replace(",", " ")


def _ports_preview(ports: list[int]) -> str:
    if len(ports) <= 12:
        return ", ".join(map(str, ports))
    return ", ".join(map(str, ports[:10])) + f", ... , {ports[-1]} (всего {len(ports)})"


def _parse_and_validate(
    args: argparse.Namespace, input_path: Path
) -> tuple[ParsedRanges, list[int], str]:
    if args.preset and args.ports:
        raise ConfigError("укажите что-то одно: --preset или --ports")
    ports, ports_label = resolve_ports(args.preset, args.ports)
    if not 0 < args.timeout <= 60:
        raise ConfigError("таймаут должен быть в пределах (0; 60] секунд")
    if not 1 <= args.concurrency <= 5000:
        raise ConfigError("число одновременных подключений должно быть от 1 до 5000")
    if not 0 <= args.retries <= 10:
        raise ConfigError("число повторов должно быть от 0 до 10")
    if not 0.2 <= args.verify_timeout <= 15:
        raise ConfigError("--verify-timeout должен быть в пределах 0.2-15 секунд")
    parsed = _read_ranges(input_path)
    return parsed, ports, ports_label


def main(argv: list[str] | None = None) -> int:
    _configure_console()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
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
        print("Ошибка: файлы --input, --output и --details должны быть разными.", file=sys.stderr)
        _pause_at_end(args)
        return 2

    # Файлы результатов очищаются при КАЖДОМ запуске, ещё до чтения диапазонов.
    try:
        _clear_file(output_path)
        if details_path is not None:
            _clear_file(details_path)
        parsed, ports, ports_label = _parse_and_validate(args, input_path)
    except ConfigError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        _pause_at_end(args)
        return 2
    except OSError as exc:
        print(f"Ошибка доступа к файлу: {exc}", file=sys.stderr)
        _pause_at_end(args)
        return 2

    for warning in parsed.warnings:
        print(f"Предупреждение: {warning}")

    if args.all_ports:
        ports = merge_ports(ports, list(range(1, 65536)))
        ports_label = ports_label + " + все остальные порты 1-65535"

    host_count = sum(item.count for item in parsed.intervals)
    probes_total = host_count * len(ports)
    state = ScanState(total_probes=probes_total, total_hosts=host_count)
    output_sink = AppendSink(output_path)
    details_sink = AppendSink(output_details_path) if output_details_path is not None else None

    workers = min(args.concurrency, probes_total)
    per_probe = args.timeout * (args.retries + 1)
    if args.verify != "connect":
        per_probe += args.verify_timeout
    worst_seconds = math.ceil(probes_total / workers) * per_probe
    print("=" * 64)
    print("Сканер открытых IP-адресов")
    print("=" * 64)
    print(f"Диапазоны: {input_path}")
    print(f"Уникальных IP: {_fmt_int(host_count)} (интервалов: {len(parsed.intervals)})")
    print(f"Порты: {ports_label} — {_ports_preview(ports)}")
    print(f"Таймаут TCP: {args.timeout:g} с | повторов: {args.retries} | потоков: {workers}")
    if args.verify == "connect":
        print("Подтверждение: только TCP-рукопожатие (быстрый режим, возможны ложные срабатывания)")
    else:
        print(f"Подтверждение: ответ сервиса (HTTP/TLS/баннер), таймаут {args.verify_timeout:g} с")
    print(f"Всего проверок: {_fmt_int(probes_total)}")
    if probes_total > 2_000_000:
        print("Внимание: объём проверок очень большой — сканирование может занять много времени.")
    print(f"Оценка худшего случая (если никто не отвечает): ~{format_duration(worst_seconds)}")
    if output_format == "ip-port":
        print(f"Результат (IP:порт): {output_path}")
    else:
        print(f"Открытые IP: {output_path}")
    if details_sink is not None:
        print(f"Открытые порты: {details_path}")
    print("Сканирование... (Ctrl+C — остановить, найденное сохранится)", flush=True)

    def on_open(ip: str, port: int, is_new_host: bool) -> None:
        if output_format == "ip-port":
            output_sink.add(format_endpoint(ip, port))
            output_sink.flush()
            return
        if is_new_host:
            output_sink.add(ip)
            output_sink.flush()
        if details_sink is not None:
            details_sink.add(format_endpoint(ip, port))
            details_sink.flush()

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
        print("\nПрервано пользователем — сохраняю найденное...")
    finally:
        output_sink.flush()
        if details_sink is not None:
            details_sink.flush()

    exit_code = 0
    try:
        _rewrite_results(output_path, output_details_path, state.open_hosts, output_format)
    except OSError as exc:
        print(f"Ошибка записи результатов: {exc}", file=sys.stderr)
        exit_code = 1

    open_hosts = sorted(state.open_hosts, key=ip_sort_key)
    print()
    if interrupted:
        print("Сканирование остановлено досрочно — результаты неполные.")
    print(
        f"Обработано IP: {_fmt_int(state.host_checked)} из {_fmt_int(host_count)} | "
        f"открыто IP: {_fmt_int(len(open_hosts))} | закрыто IP: {_fmt_int(state.closed_hosts)}"
    )
    print(
        f"Выполнено проверок: {_fmt_int(state.done)} из {_fmt_int(probes_total)} | "
        f"открытых пар IP:порт: {_fmt_int(state.open_ports)}"
    )
    print(
        f"Закрыто портов (RST): {_fmt_int(state.refused)} | "
        f"таймаутов: {_fmt_int(state.timeouts)} | "
        f"не подтверждено (нет ответа сервиса): {_fmt_int(state.unverified)} | "
        f"ошибок: {_fmt_int(state.errors)} | пропущено: {_fmt_int(state.skipped)}"
    )
    if elapsed > 0:
        speed = int(round(state.done / elapsed))
        print(f"Время: {format_duration(elapsed)} ({_fmt_int(speed)} проверок/с)")
    if state.unverified and args.verify == "auto":
        print(
            "Совет: «не подтверждено» — TCP-рукопожатие прошло, но сервис не ответил. "
            "Это может быть межсетевой экран/прокси; при медленном сервисе увеличьте --verify-timeout."
        )
    if state.errors:
        print("Совет: были ошибки подключения — уменьшите --concurrency или увеличьте --timeout.")

    if open_hosts:
        print("\nОткрытые IP (обнаруженные порты):")
        limit = 50
        for ip in open_hosts[:limit]:
            ports_text = ", ".join(str(port) for port in sorted(state.open_hosts[ip]))
            print(f"  {ip}  [{ports_text}]")
        if len(open_hosts) > limit:
            print(f"  ... и ещё {_fmt_int(len(open_hosts) - limit)} (полный список — в файле)")
    else:
        print("\nОткрытых IP не найдено.")

    if output_format == "ip-port":
        print(f"\nГотово. Результат (IP:порт): {output_path}")
    else:
        print(f"\nГотово. Результат: {output_path}")
    if details_sink is not None:
        print(f"Порты: {details_path}")
    _pause_at_end(args)
    if interrupted:
        exit_code = 130
    return exit_code


def run_gui() -> int:
    """Запустить окно с интерфейсом (реализация в ips_gui.py)."""
    try:
        from ips_gui import gui_main
    except Exception as exc:
        print(f"Ошибка: не удалось загрузить интерфейс: {exc}", file=sys.stderr)
        return 1
    return gui_main(sys.modules[__name__])


if __name__ == "__main__":
    raise SystemExit(main())



