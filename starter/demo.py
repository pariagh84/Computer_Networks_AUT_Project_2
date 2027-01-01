"""End-to-end lab. No sockets, administrator rights, or Internet connection."""
from common import Segment, Packet, Route, pack_tcp, unpack_tcp
from transport import Client
from network import NAT, encode, decode, forward

HOST, REMOTE = "10.0.0.7", "198.51.100.8"
TABLE = [Route("0.0.0.0/0", "wan", "192.0.2.1"), Route("10.0.0.0/8", "lan")]


def run(log=print):
    client, nat = Client(), NAT()

    def cross(seg, returning=False):
        src, dst, sport, dport = ((REMOTE, nat.public, 80, 40000) if returning
                                  else (HOST, REMOTE, 53000, 80))
        p = decode(encode(Packet(src, dst, pack_tcp(src, dst, sport, dport, seg))))
        translated = (nat.inbound if returning else nat.outbound)(p, client.now)
        if translated is None:
            raise RuntimeError("NAT dropped a valid packet")
        hop = forward(translated, TABLE)
        if hop is None or hop.interface != ("lan" if returning else "wan"):
            raise RuntimeError("wrong route")
        packet = decode(encode(hop.packet))
        a, b, delivered = unpack_tcp(packet)
        expected = ((REMOTE, HOST, 80, 53000) if returning
                    else (nat.public, REMOTE, 40000, 80))
        if (packet.src, packet.dst, a, b) != expected or packet.ttl != 63 or delivered != seg:
            raise RuntimeError("bad translation, TTL or TCP content")
        log(f"{hop.interface} {packet.src}:{a} -> {packet.dst}:{b} "
            f"ttl={packet.ttl} seq={seg.seq} ack={seg.ack} data={seg.data!r}")
        return delivered

    def take():
        result = client.drain()
        if len(result) != 1:
            raise RuntimeError(f"expected 1 segment, got {len(result)}")
        return result[0]

    def incoming(s):
        client.receive(cross(s, True))

    client.connect()
    cross(take())
    incoming(Segment(900, 101, syn=True))
    cross(take())
    client.write(b"PING")
    lost = cross(take())
    log("DROP after router")
    client.tick(1000)
    if cross(take()) != lost:
        raise RuntimeError("expected identical retransmission")
    client.tick(1050)
    incoming(Segment(903, 105, b"NG"))
    if cross(take()).ack != 901:
        raise RuntimeError("gap skipped")
    incoming(Segment(901, 105, b"PO"))
    if cross(take()).ack != 905 or bytes(client.rx) != b"PONG":
        raise RuntimeError("reassembly failed")
    client.close()
    cross(take())
    incoming(Segment(905, 106, fin=True))
    cross(take())
    client.tick(3050)
    if client.state != "CLOSED":
        raise RuntimeError("close failed")
    log("OK: PONG | CLOSED")
    return bytes(client.rx), client.state


if __name__ == "__main__":
    try:
        run()
    except NotImplementedError as exc:
        raise SystemExit(f"Complete the indicated stage first: {exc}") from None
