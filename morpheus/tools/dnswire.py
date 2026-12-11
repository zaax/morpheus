"""Minimal DNS client (UDP/TCP queries, AXFR) for checks dnsx does not cover."""
from __future__ import annotations

import ipaddress
import os
import random
import socket
import struct

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "DNSKEY": 48,
         "CAA": 257, "AXFR": 252}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
FALLBACK_RESOLVERS = ("1.1.1.1", "8.8.8.8")


class DNSError(Exception):
    pass


def system_resolvers() -> list[str]:
    out = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    try:
                        out.append(str(ipaddress.ip_address(parts[1].split("%")[0])))
                    except ValueError:
                        pass
    except OSError:
        pass
    env = os.environ.get("MORPHEUS_DNS_RESOLVERS", "")
    if env.strip():
        out = [r.strip() for r in env.split(",") if r.strip()]
    return out or list(FALLBACK_RESOLVERS)


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        if label:
            b = label.encode("idna") if not label.isascii() else label.encode()
            if len(b) > 63:
                raise DNSError(f"label too long in {name!r}")
            out += bytes([len(b)]) + b
    return out + b"\x00"


def build_query(name: str, qtype: int, qid: int | None = None, rd: bool = True, do: bool = False) -> bytes:
    qid = random.randint(0, 0xFFFF) if qid is None else qid
    flags = 0x0100 if rd else 0
    arcount = 1 if do else 0
    msg = struct.pack(">HHHHHH", qid, flags, 1, 0, 0, arcount) + encode_name(name) + struct.pack(">HH", qtype, 1)
    if do:  # EDNS0 OPT with the DO bit
        msg += b"\x00" + struct.pack(">HHIH", 41, 4096, 0x8000, 0)
    return msg


def read_name(msg: bytes, off: int) -> tuple[str, int]:
    labels = []
    end = None
    hops = 0
    while True:
        if off >= len(msg):
            raise DNSError("truncated name")
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise DNSError("truncated pointer")
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | msg[off + 1]
            hops += 1
            if hops > 64:
                raise DNSError("pointer loop")
            continue
        if n == 0:
            off += 1
            break
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels).lower(), (end if end is not None else off)


def _rdata(msg: bytes, rtype: int, off: int, rdlen: int):
    data = msg[off:off + rdlen]
    if rtype in (2, 5):
        return read_name(msg, off)[0]
    if rtype == 1 and rdlen == 4:
        return socket.inet_ntop(socket.AF_INET, data)
    if rtype == 28 and rdlen == 16:
        return socket.inet_ntop(socket.AF_INET6, data)
    if rtype == 15:
        return read_name(msg, off + 2)[0]
    if rtype == 16:
        parts, i = [], 0
        while i < len(data):
            n = data[i]
            parts.append(data[i + 1:i + 1 + n].decode("utf-8", "replace"))
            i += 1 + n
        return "".join(parts)
    if rtype == 6:
        mname, o = read_name(msg, off)
        rname, _ = read_name(msg, o)
        return f"{mname} {rname}"
    if rtype == 257 and len(data) >= 2:
        tl = data[1]
        return f"{data[0]} {data[2:2 + tl].decode('ascii', 'replace')} {data[2 + tl:].decode('utf-8', 'replace')}"
    return data.hex()


def parse_response(msg: bytes) -> dict:
    if len(msg) < 12:
        raise DNSError("short response")
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    for _ in range(qd):
        _, off = read_name(msg, off)
        off += 4
    sections = []
    for count in (an, ns):
        rrs = []
        for _ in range(count):
            name, off = read_name(msg, off)
            if off + 10 > len(msg):
                raise DNSError("truncated record")
            rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
            off += 10
            rrs.append({"name": name, "type": TYPE_NAMES.get(rtype, str(rtype)), "ttl": ttl,
                        "data": _rdata(msg, rtype, off, rdlen)})
            off += rdlen
        sections.append(rrs)
    return {"id": qid, "rcode": RCODES.get(flags & 0xF, str(flags & 0xF)), "ad": bool(flags & 0x0020),
            "tc": bool(flags & 0x0200), "answers": sections[0], "authority": sections[1]}


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise DNSError("connection closed")
        buf += chunk
    return buf


def _family(server: str) -> int:
    return socket.AF_INET6 if ":" in server else socket.AF_INET


def query(name: str, qtype: str, server: str | None = None, timeout: float = 4.0, do: bool = False) -> dict:
    """One query (UDP, TCP on truncation) against server or the system resolvers."""
    t = TYPES[qtype]
    last: Exception | None = None
    for srv in ([server] if server else system_resolvers()[:3]):
        try:
            q = build_query(name, t, do=do)
            with socket.socket(_family(srv), socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(q, (srv, 53))
                while True:
                    data, _ = s.recvfrom(65535)
                    if data[:2] == q[:2]:
                        break
            r = parse_response(data)
            if r["tc"]:
                r = query_tcp(name, qtype, srv, timeout, do=do)
            return r
        except (OSError, DNSError) as e:
            last = e
    raise DNSError(f"{name} {qtype}: {last}")


def query_tcp(name: str, qtype: str, server: str, timeout: float = 6.0, do: bool = False) -> dict:
    q = build_query(name, TYPES[qtype], do=do)
    with socket.create_connection((server, 53), timeout=timeout) as s:
        s.sendall(struct.pack(">H", len(q)) + q)
        n = struct.unpack(">H", _recv_exact(s, 2))[0]
        return parse_response(_recv_exact(s, n))


def axfr(zone: str, server: str, timeout: float = 8.0, max_records: int = 20000) -> list[dict]:
    """Records of a zone transfer, [] when refused."""
    q = build_query(zone, TYPES["AXFR"], rd=False)
    records: list[dict] = []
    soa = 0
    with socket.create_connection((server, 53), timeout=timeout) as s:
        s.sendall(struct.pack(">H", len(q)) + q)
        while soa < 2 and len(records) < max_records:
            try:
                n = struct.unpack(">H", _recv_exact(s, 2))[0]
            except DNSError:
                break
            r = parse_response(_recv_exact(s, n))
            if r["rcode"] != "NOERROR" or not r["answers"]:
                break
            for rr in r["answers"]:
                if rr["type"] == "SOA":
                    soa += 1
                records.append(rr)
    return records if soa >= 1 and len(records) > 1 else []


def resolve_ips(name: str, timeout: float = 4.0) -> list[str]:
    out = []
    for t in ("A", "AAAA"):
        try:
            out += [rr["data"] for rr in query(name, t, timeout=timeout)["answers"] if rr["type"] == t]
        except DNSError:
            pass
    return out
