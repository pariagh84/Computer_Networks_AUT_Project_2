"""Shared values and wire helpers, provided for all stages. Python 3.10+."""
from dataclasses import dataclass
from ipaddress import IPv4Address
import struct

MOD = 1 << 32


def wire(n: int) -> int:
    """Unbounded local position -> unsigned 32-bit wire value."""
    return n % MOD


def unwrap(n: int, near: int) -> int:
    """Return the representative of n nearest to near, ties go down."""
    return near + (n - near + MOD // 2) % MOD - MOD // 2


@dataclass(frozen=True)
class Segment:
    seq: int
    ack: int | None = None
    data: bytes = b""
    syn: bool = False
    fin: bool = False
    wnd: int = 4096

    @property
    def size(self):
        return len(self.data) + int(self.syn) + int(self.fin)


@dataclass
class Pending:
    seg: Segment
    end: int
    sent: float
    retry: bool = False


@dataclass(frozen=True)
class Packet:
    src: str
    dst: str
    body: bytes
    ttl: int = 64
    proto: int = 6
    ident: int = 0


@dataclass(frozen=True)
class Route:
    prefix: str
    interface: str
    via: str | None = None
    metric: int = 0


@dataclass(frozen=True)
class Hop:
    interface: str
    next_ip: str
    packet: Packet


def ip(s: str) -> bytes:
    return IPv4Address(s).packed


def checksum(data: bytes) -> int:
    """16-bit Internet checksum. Valid data including its checksum yields 0."""
    if len(data) % 2:
        data += b"\0"
    total = sum(x[0] for x in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def _pseudo(src, dst, length):
    return ip(src) + ip(dst) + struct.pack("!BBH", 0, 6, length)


def pack_tcp(src: str, dst: str, sport: int, dport: int, s: Segment) -> bytes:
    """Encode the lab TCP subset and calculate its checksum."""
    flags = (16 if s.ack is not None else 0) | (2 if s.syn else 0) | int(s.fin)
    raw = struct.pack("!HHIIBBHHH", sport, dport, wire(s.seq), wire(s.ack or 0),
                      0x50, flags, s.wnd, 0, 0) + s.data
    crc = checksum(_pseudo(src, dst, len(raw)) + raw)
    return raw[:16] + struct.pack("!H", crc) + raw[18:]


def unpack_tcp(p: Packet) -> tuple[int, int, Segment]:
    """Validate TCP, then return (source port, destination port, segment)."""
    raw = p.body
    if p.proto != 6 or not 20 <= len(raw) <= 65515:
        raise ValueError("tcp")
    sport, dport, seq, ack, off, flags, wnd, _, urg = struct.unpack(
        "!HHIIBBHHH", raw[:20])
    if (off != 80 or flags & ~19 or urg or not sport or not dport or
            checksum(_pseudo(p.src, p.dst, len(raw)) + raw)):
        raise ValueError("tcp")
    return sport, dport, Segment(seq, ack if flags & 16 else None,
                                raw[20:], bool(flags & 2), bool(flags & 1), wnd)
