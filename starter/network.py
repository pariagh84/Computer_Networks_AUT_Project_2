"""IPv4, static forwarding and TCP port translation, stages 10-12."""
from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network
import struct
from common import Packet, Route, Hop, ip, checksum, pack_tcp, unpack_tcp

HEADER = struct.Struct("!BBHHHBBH4s4s")


def encode(p: Packet) -> bytes:
    """10. Build a 20-byte IPv4 header followed by p.body."""
    # TODO 10
    raise NotImplementedError("stage 10 / encode")


def decode(raw: bytes) -> Packet:
    """10. Validate one complete datagram, then extract its fields."""
    # TODO 10
    raise NotImplementedError("stage 10 / decode")


def lookup(dst: str, table: list[Route]) -> Route | None:
    """11. Longest prefix, lowest metric, earliest insertion."""
    # TODO 11
    raise NotImplementedError("stage 11 / lookup")


def forward(p: Packet, table: list[Route]) -> Hop | None:
    """11. Route without modifying p. Charge exactly one hop."""
    # TODO 11
    raise NotImplementedError("stage 11 / forward")


class NAT:
    def __init__(self, public="203.0.113.9", first=40000, last=40003, timeout=30000):
        self.public = public
        self.first, self.last, self.timeout = first, last, timeout
        self.lan = IPv4Network("10.0.0.0/8")
        self.rows: dict[tuple[str, int, str, int], tuple[int, float]] = {}

    def expire(self, now: float) -> None:
        """12. Remove rows idle for at least timeout milliseconds."""
        # TODO 12
        raise NotImplementedError("stage 12 / expire")

    def outbound(self, p: Packet, now: float) -> Packet | None:
        """12. Translate a valid LAN -> external TCP packet, or drop it."""
        # TODO 12
        raise NotImplementedError("stage 12 / outbound")

    def inbound(self, p: Packet, now: float) -> Packet | None:
        """12. Only the recorded remote endpoint may use the reverse mapping."""
        # TODO 12
        raise NotImplementedError("stage 12 / inbound")
