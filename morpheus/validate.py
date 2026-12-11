"""Parameter validation (hand-rolled, strict)."""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit, urlunsplit


class ValidationError(ValueError):
    pass


_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_TAG = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,48}$")


@lru_cache(maxsize=1)
def _tld():
    import tldextract

    # Offline: bundled public suffix snapshot only, never fetch at runtime.
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False)


def normalize_domain(value: Any, field: str = "domain") -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field}: expected a string")
    v = value.strip().lower().rstrip(".")
    if v.startswith("*."):
        v = v[2:]
    if not v or len(v) > 253:
        raise ValidationError(f"{field}: invalid domain {value!r}")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValidationError(f"{field}: invalid domain {value!r} (IDNA)") from None
    labels = v.split(".")
    if len(labels) < 2 or not all(_LABEL.match(lbl) for lbl in labels):
        raise ValidationError(f"{field}: invalid domain {value!r}")
    if labels[-1].isdigit():
        raise ValidationError(f"{field}: invalid domain {value!r}")
    ext = _tld()(v)
    if not ext.suffix or not ext.domain:
        raise ValidationError(f"{field}: {value!r} is not under a known public suffix")
    return v


def root_domain(domain: str) -> str:
    ext = _tld()(domain)
    if not ext.suffix or not ext.domain:
        return domain
    return f"{ext.domain}.{ext.suffix}"


# Provider namespaces shared by many customers that the PSL private section does not fully cover
SHARED_ROOTS = frozenset({
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "azureedge.net", "cloudapp.net", "windows.net",
    "herokuapp.com", "herokudns.com", "github.io", "githubusercontent.com", "googleusercontent.com", "appspot.com",
    "fastly.net", "fastlylb.net", "akamaihd.net", "akamaiedge.net", "akamaized.net", "edgekey.net", "edgesuite.net",
    "cloudflare.net", "netlify.app", "vercel.app", "pages.dev", "workers.dev", "firebaseapp.com", "web.app",
    "wpengine.com", "myshopify.com", "trafficmanager.net",
})


@lru_cache(maxsize=1)
def _tld_private():
    import tldextract

    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


def shared_host(domain: str) -> bool:
    """A name in a provider's shared namespace (bucket.s3.amazonaws.com, app.herokuapp.com)."""
    return _tld_private()(domain).is_private or root_domain(domain) in SHARED_ROOTS


def enum_roots(domains: list[str]) -> list[str]:
    """Registrable roots to enumerate for a list of hosts; shared provider namespaces are never enumerated."""
    return sorted({root_domain(d) for d in domains if not shared_host(d)})


def is_domain(value: Any) -> bool:
    try:
        normalize_domain(value)
        return True
    except ValidationError:
        return False


def normalize_ip(value: Any, field: str = "ip") -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field}: expected a string")
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        raise ValidationError(f"{field}: invalid IP address {value!r}") from None


def is_ip(value: Any) -> bool:
    try:
        normalize_ip(value)
        return True
    except ValidationError:
        return False


def normalize_cidr(value: Any, field: str = "cidr", max_addresses: int = 65536) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field}: expected a string")
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise ValidationError(f"{field}: invalid CIDR {value!r}") from None
    if net.num_addresses > max_addresses:
        raise ValidationError(f"{field}: {value!r} too large (max {max_addresses} addresses)")
    return str(net)


def normalize_host(value: Any, field: str = "host") -> str:
    if isinstance(value, str) and is_ip(value):
        return normalize_ip(value, field)
    return normalize_domain(value, field)


def normalize_url(value: Any, field: str = "url") -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field}: expected a string")
    v = value.strip()
    if not v or len(v) > 4096 or any(ord(c) < 33 or c in "\"'<>`\\^{}|" for c in v):
        raise ValidationError(f"{field}: invalid URL {value!r}")
    try:
        parts = urlsplit(v)
        port = parts.port
    except ValueError:
        raise ValidationError(f"{field}: invalid URL {value!r}") from None
    if parts.scheme.lower() not in ("http", "https"):
        raise ValidationError(f"{field}: only http/https URLs are allowed ({value!r})")
    if parts.username or parts.password:
        raise ValidationError(f"{field}: credentials in URL are not allowed")
    host = parts.hostname or ""
    host = normalize_host(host, field)
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        if not 0 < port < 65536:
            raise ValidationError(f"{field}: invalid port in {value!r}")
        netloc += f":{port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))


def url_or_host_to_url(value: Any, field: str = "target") -> str:
    if isinstance(value, str) and re.match(r"(?i)^https?://", value.strip()):
        return normalize_url(value, field)
    return normalize_host(value, field)


def normalize_ports(value: Any, field: str = "ports") -> str:
    """'top100' | 'top1000' | 'all' | '22,80,8000-8100'."""
    if value is None:
        return "top1000"
    v = str(value).strip().lower().replace(" ", "")
    if v in ("top100", "top1000", "all"):
        return v
    if not v or len(v) > 2000:
        raise ValidationError(f"{field}: invalid port spec")
    out = []
    for part in v.split(","):
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not m:
            raise ValidationError(f"{field}: invalid port spec {part!r}")
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) else a
        if not (1 <= a <= 65535 and 1 <= b <= 65535 and a <= b):
            raise ValidationError(f"{field}: port out of range {part!r}")
        out.append(f"{a}-{b}" if b != a else str(a))
    return ",".join(out)


def target_ip(value: Any, field: str = "ip") -> str:
    from .targets import blocked_reason

    ip = normalize_ip(value, field)
    why = blocked_reason(ip)
    if why:
        raise ValidationError(f"{field}: refused target: {why}")
    return ip


def target_cidr(value: Any, field: str = "cidr", max_addresses: int = 65536) -> str:
    from .targets import network_blocked_reason

    c = normalize_cidr(value, field, max_addresses)
    why = network_blocked_reason(ipaddress.ip_network(c))
    if why:
        raise ValidationError(f"{field}: refused target: {why}")
    return c


def target_domain(value: Any, field: str = "domain") -> str:
    from .targets import name_blocked_reason

    d = normalize_domain(value, field)
    why = name_blocked_reason(d)
    if why:
        raise ValidationError(f"{field}: refused target: {why}")
    return d


def target_host(value: Any, field: str = "host") -> str:
    if isinstance(value, str) and is_ip(value):
        return target_ip(value, field)
    return target_domain(value, field)


def target_url(value: Any, field: str = "url") -> str:
    u = normalize_url(value, field)
    target_host(urlsplit(u).hostname or "", field)
    return u


def target_url_or_host(value: Any, field: str = "target") -> str:
    if isinstance(value, str) and re.match(r"(?i)^https?://", value.strip()):
        return target_url(value, field)
    return target_host(value, field)


def explicit_scope(value: Any, field: str = "scope") -> list[str]:
    """Optional explicit IP/CIDR scope of a job."""
    if isinstance(value, dict):
        items = as_list(value.get("ips"), f"{field}.ips", 4096) + as_list(value.get("cidrs"), f"{field}.cidrs", 64)
    else:
        items = as_list(value, field, 4096)
    out = []
    for i, x in enumerate(items):
        if isinstance(x, str) and "/" in x:
            out.append(target_cidr(x, f"{field}[{i}]", 1 << 24))
        else:
            out.append(target_ip(x, f"{field}[{i}]"))
    return out


def tag(value: Any, field: str = "tag") -> str:
    if not isinstance(value, str) or not _TAG.match(value.strip().lower()):
        raise ValidationError(f"{field}: invalid tag {value!r}")
    return value.strip().lower()


def as_list(value: Any, field: str, max_items: int = 1000) -> list:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        raise ValidationError(f"{field}: expected a list")
    if len(value) > max_items:
        raise ValidationError(f"{field}: too many items (max {max_items})")
    return value


def as_int(value: Any, field: str, lo: int, hi: int, default: int | None = None) -> int:
    if value is None or value == "":
        if default is None:
            raise ValidationError(f"{field}: required")
        return default
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise ValidationError(f"{field}: expected an integer") from None
    if not lo <= n <= hi:
        raise ValidationError(f"{field}: must be between {lo} and {hi}")
    return n


def as_float(value: Any, field: str, lo: float, hi: float, default: float | None = None) -> float:
    if value is None or value == "":
        if default is None:
            raise ValidationError(f"{field}: required")
        return default
    try:
        n = float(value)
    except (TypeError, ValueError):
        raise ValidationError(f"{field}: expected a number") from None
    if not lo <= n <= hi:
        raise ValidationError(f"{field}: must be between {lo} and {hi}")
    return n


def choice(value: Any, field: str, options: tuple[str, ...], default: str | None = None) -> str:
    if value is None or value == "":
        if default is None:
            raise ValidationError(f"{field}: required")
        return default
    v = str(value).strip().lower()
    if v not in options:
        raise ValidationError(f"{field}: must be one of {', '.join(options)}")
    return v


class Exclusions:

    def __init__(self, items: list[str] | None = None):
        self.domains: set[str] = set()
        self.nets: list = []
        for raw in items or []:
            raw = str(raw).strip()
            if not raw:
                continue
            if "/" in raw:
                self.nets.append(ipaddress.ip_network(normalize_cidr(raw, "exclude", 1 << 128)))
            elif is_ip(raw):
                self.nets.append(ipaddress.ip_network(normalize_ip(raw)))
            else:
                self.domains.add(normalize_domain(raw, "exclude"))

    def __bool__(self) -> bool:
        return bool(self.domains or self.nets)

    def host(self, host: str) -> bool:
        if not host:
            return False
        h = host.strip().lower().rstrip(".").strip("[]")
        try:
            ip = ipaddress.ip_address(h)
            return any(ip in n for n in self.nets)
        except ValueError:
            pass
        return any(h == d or h.endswith("." + d) for d in self.domains)

    def url(self, url: str) -> bool:
        try:
            return self.host(urlsplit(url).hostname or "")
        except ValueError:
            return True

    def value(self, v: str) -> bool:
        if "://" in v:
            return self.url(v)
        h = v.split("/")[0]
        if h.count(":") == 1:
            h = h.split(":")[0]
        return self.host(h.split(" ")[0])

    def as_list(self) -> list[str]:
        return sorted(self.domains) + [str(n) for n in self.nets]
