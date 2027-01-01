"""Offline prediction exercise: python lab.py 27 [--run]. No student data is sent."""
from argparse import ArgumentParser
from common import Segment, Packet, Route, pack_tcp, unpack_tcp, wire, MOD
from network import NAT, forward, decode, encode
from transport import Client


def exercise(seed, run=False, log=print):
    """Print the inputs first. Optionally evaluate the student's implementation."""
    base = MOD - (seed % 5 + 1)
    octet = 1 + (seed * 37) % 254
    peer = f"198.51.100.{octet}"
    host = f"10.0.0.{1 + seed % 200}"
    port, timeout = 41000 + seed % 500, 10 + seed % 17
    ttl = 1 + seed % 3
    reply_at = timeout - 1 + seed % 2
    gap = 1 + seed % 3
    data = b"STREAM"
    frames = [(wire(base+gap), data[gap:]), (wire(base), data[:gap+1])]
    routes = [Route("0.0.0.0/0", "wan", "192.0.2.1"),
              Route("198.51.100.0/24", "edge", "192.0.2.2", 1),
              Route("198.51.100.64/26", "lab", "192.0.2.3", 9)]
    log(f"seed={seed}  rcv={base}  capacity=8")
    for seq, part in frames:
        log(f"IN seq={seq} data={part!r}")
    log(f"IP {host}:53000 -> {peer}:80  ttl={ttl}")
    for r in routes:
        log(f"{r.prefix:20} {r.interface:5} via={r.via} metric={r.metric}")
    log(f"NAT public=203.0.113.9  pool={port}..{port+1}  timeout={timeout}")
    log(f"NAT events: OUT@0, wrong-sport@{timeout-2}, valid@{reply_at}")
    if not run:
        return
    c = Client(capacity=8)
    c.state, c.rcv, c.una, c.nxt = "ESTABLISHED", base, 101, 101
    for seq, part in frames:
        c.receive(Segment(seq, data=part))
        emitted = c.drain()
        if len(emitted) != 1:
            raise ValueError("expected one cumulative ACK")
        log(f"ACK={emitted[0].ack} rx={bytes(c.rx)!r} gaps={sorted(c.gaps)}")
    seg = Segment(101, wire(base+6), b"Q")
    p = Packet(host, peer, pack_tcp(host, peer, 53000, 80, seg), ttl)
    hop = forward(decode(encode(p)), routes)
    if hop is None:
        log("FORWARD DROP")
    else:
        log(f"FORWARD {hop.interface} via={hop.next_ip} ttl={hop.packet.ttl}")
    # Independent experiment. The preceding TTL decision does not affect this flow.
    nat = NAT(first=port, last=port+1, timeout=timeout)
    q = nat.outbound(Packet(host, peer, p.body), 0)
    if q is None:
        raise ValueError("outbound mapping missing")
    public_port = unpack_tcp(q)[0]
    log(f"OUT {q.src}:{public_port}")
    for when, sport in [(timeout-2, 81), (reply_at, 80)]:
        body = pack_tcp(peer, nat.public, sport, public_port, Segment(1, 102))
        result = nat.inbound(Packet(peer, nat.public, body), when)
        decision = "DROP" if result is None else f"DELIVER {result.dst}"
        log(f"IN t={when} {decision} rows={len(nat.rows)}")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=int, help="an integer from 0 to 9999")
    parser.add_argument("--run", action="store_true", help="use the completed implementation")
    args = parser.parse_args()
    if not 0 <= args.seed <= 9999:
        parser.error("seed must be in 0..9999")
    try:
        exercise(args.seed, args.run)
    except NotImplementedError as exc:
        raise SystemExit(f"Complete this stage before --run: {exc}") from None
