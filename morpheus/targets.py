"""Target safety: internal addresses and names are never scanned."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Iterable

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

ALWAYS_BLOCKED: tuple[IPNetwork, ...] = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fe80::/10", "ff00::/8",
))
BLOCKED_ENV = "MORPHEUS_BLOCKED_CIDRS"
_extra_cache: tuple[str, tuple[IPNetwork, ...]] = ("", ())


def extra_blocked() -> tuple[IPNetwork, ...]:
    """Operator-configured always-refused ranges (MORPHEUS_BLOCKED_CIDRS)."""
    global _extra_cache
    raw = os.environ.get(BLOCKED_ENV) or ""
    if not raw.strip():
        return ()
    if _extra_cache[0] != raw:
        nets = []
        for part in raw.replace(";", ",").split(","):
            try:
                nets.append(ipaddress.ip_network(part.strip(), strict=False))
            except ValueError:
                pass
        _extra_cache = (raw, tuple(nets))
    return _extra_cache[1]


def blocked_networks() -> tuple[IPNetwork, ...]:
    return ALWAYS_BLOCKED + extra_blocked()
PRIVATE: tuple[IPNetwork, ...] = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fec0::/10",
))
# names that resolve to loopback for every label
LOOPBACK_DOMAINS = ("localhost", "localdomain", "localtest.me", "lvh.me", "vcap.me", "lacolhost.com",
                    "localhost.direct", "yoogle.com")
# wildcard DNS services that answer with the IP embedded in the name
EMBED_DOMAINS = ("nip.io", "sslip.io", "xip.io", "traefik.me", "nip.direct", "backname.io", "local.gd",
                 "localh.st")
_EMBED_DOTTED = re.compile(r"(?<![0-9])(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})(?![0-9])")
_EMBED_HEX = re.compile(r"(?:^|[.-])([0-9a-f]{8})(?:[.-]|$)")

_own_lock = threading.Lock()
_own_cache: tuple[float, frozenset] = (0.0, frozenset())


def own_ips() -> frozenset:
    """Addresses of this host's interfaces (cached 60 s)."""
    global _own_cache
    with _own_lock:
        if time.monotonic() - _own_cache[0] < 60:
            return _own_cache[1]
        out = set()
        try:
            import psutil
            for addrs in psutil.net_if_addrs().values():
                for a in addrs:
                    if a.family in (socket.AF_INET, socket.AF_INET6):
                        try:
                            out.add(ipaddress.ip_address(a.address.split("%")[0]))
                        except ValueError:
                            pass
        except Exception:
            pass
        _own_cache = (time.monotonic(), frozenset(out))
        return _own_cache[1]


def _ip(value) -> IPAddress | None:
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        ip = value
    else:
        try:
            ip = ipaddress.ip_address(str(value).strip().strip("[]").split("%")[0])
        except ValueError:
            return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def blocked_reason(value) -> str | None:
    """Why an IP may never be a target (None = not always-blocked)."""
    ip = _ip(value)
    if ip is None:
        return "not an IP address"
    if ip.is_loopback:
        return f"{ip} is a loopback address"
    if ip.is_link_local:
        return f"{ip} is a link-local address"
    for n in blocked_networks():
        if ip.version == n.version and ip in n:
            return f"{ip} is in the blocked range {n}"
    if ip in own_ips():
        return f"{ip} is an address of this host"
    return None


def is_private(value) -> bool:
    ip = _ip(value)
    return ip is not None and any(ip.version == n.version and ip in n for n in PRIVATE)


def network_blocked_reason(net: IPNetwork) -> str | None:
    """A CIDR overlapping an always-blocked range is refused (own interface IPs are filtered per address)."""
    for n in blocked_networks():
        if n.version == net.version and net.overlaps(n):
            return f"{net} overlaps the blocked range {n}"
    return None


def embedded_ip(host: str) -> IPAddress | None:
    """The IP a nip.io/sslip.io style name answers with (None if it is not such a name)."""
    h = host.lower().rstrip(".")
    if not any(h == d or h.endswith("." + d) for d in EMBED_DOMAINS):
        return None
    m = None
    for m in _EMBED_DOTTED.finditer(h):
        pass
    if m:
        try:
            return ipaddress.ip_address(".".join(m.groups()))
        except ValueError:
            pass
    for label in h.split("."):
        if "--" in label or label.count("-") == 7:  # sslip.io IPv6 form: --1.sslip.io = ::1
            try:
                return ipaddress.ip_address(label.replace("-", ":"))
            except ValueError:
                pass
    m = _EMBED_HEX.search(h)
    if m:
        return ipaddress.ip_address(int(m.group(1), 16))
    return None


def name_blocked_reason(host: str) -> str | None:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return "empty host"
    for d in LOOPBACK_DOMAINS:
        if h == d or h.endswith("." + d):
            return f"{h} is a localhost name"
    ip = embedded_ip(h)
    if ip is not None:
        r = blocked_reason(ip)
        if r:
            return f"{h} resolves to {ip} ({r})"
    return None


def resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    out: list[str] = []
    for info in infos:
        a = str(info[4][0]).split("%")[0]
        if a not in out:
            out.append(a)
    return out


class TargetPolicy:
    """Decides whether an address/host may be probed."""

    def __init__(self, scope: Iterable[str] = ()):
        self.nets: list[IPNetwork] = []
        for s in scope or ():
            try:
                self.nets.append(ipaddress.ip_network(str(s).strip(), strict=False))
            except ValueError:
                continue
        self._cache: dict[str, tuple[str | None, list[str]]] = {}
        self._lock = threading.Lock()

    def in_scope(self, value) -> bool:
        ip = _ip(value)
        return ip is not None and any(ip.version == n.version and ip in n for n in self.nets)

    def ip_reason(self, value) -> str | None:
        """None = may be probed, else why not."""
        r = blocked_reason(value)
        if r:
            return r
        if is_private(value) and not self.in_scope(value):
            return f"{_ip(value)} is a private address outside the job's explicit scope"
        return None

    def ip_ok(self, value) -> bool:
        return self.ip_reason(value) is None

    def host_reason(self, host: str, resolver=None) -> tuple[str | None, list[str]]:
        """(reason or None, resolved IPs)."""
        h = (host or "").strip().lower().rstrip(".").strip("[]")
        if _ip(h) is not None:
            return self.ip_reason(h), [str(_ip(h))]
        with self._lock:
            hit = self._cache.get(h)
        if hit is not None:
            return hit
        r = name_blocked_reason(h)
        ips: list[str] = []
        if not r:
            ips = (resolver or resolve)(h)
            for ip in ips:
                why = self.ip_reason(ip)
                if why:
                    r = f"{h} resolves to {why}"
                    break
        with self._lock:
            self._cache[h] = (r, ips)
        return r, ips

    def filter_hosts(self, hosts: list[str], log=None, workers: int = 16) -> list[str]:
        """Keep the hosts (names, IPs, URLs, host:port) that may be probed."""
        uniq = list(dict.fromkeys(host_of(t) for t in hosts))
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(uniq) or 1))) as ex:
            verdict = dict(zip(uniq, ex.map(lambda h: self.host_reason(h)[0], uniq)))
        keep = []
        for t in hosts:
            why = verdict.get(host_of(t))
            if why:
                if log:
                    log(f"[scope] skipping {t}: {why}")
            else:
                keep.append(t)
        return keep


def host_of(target: str) -> str:
    """Host part of a URL, 'host:port', '[v6]:port' or a bare host/IP."""
    from urllib.parse import urlsplit

    t = (target or "").strip()
    if "://" in t:
        try:
            return urlsplit(t).hostname or ""
        except ValueError:
            return ""
    if t.startswith("["):
        return t[1:].split("]")[0]
    if t.count(":") == 1:
        return t.split(":")[0]
    return t


def policy_for(targets: Iterable[str], scope: Iterable[str] = ()) -> TargetPolicy:
    """Explicit scope of a job = its scope IPs/CIDRs + the IP literals among its targets."""
    lits = [h for h in (host_of(t) for t in targets) if _ip(h) is not None]
    return TargetPolicy(list(scope or ()) + lits)
