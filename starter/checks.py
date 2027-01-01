"""Public tests. Run python check.py 3, python check.py all or python check.py demo."""
import unittest
from dataclasses import replace
from common import (Segment as S, Pending, Packet, Route, Hop, wire, unwrap,
                    MOD, pack_tcp, unpack_tcp, checksum)
from transport import Client
from network import encode, decode, lookup, forward, NAT
import demo


def ready(**kwargs):
    c = Client(**kwargs)
    c.state, c.una, c.nxt, c.rcv, c.wnd = 'ESTABLISHED', 101, 101, 901, 8
    return c


def pkt(a='10.0.0.7', b='198.51.100.8', x=53000, y=80, data=b'abc'):
    return Packet(a, b, pack_tcp(a, b, x, y, S(17, 91, data)), 43, 6, 42)


def reply(port=40000, host='198.51.100.8', sport=80):
    return pkt(host, '203.0.113.9', sport, port)


class Lab(unittest.TestCase):
    def test_00_numbers(self):
        self.assertEqual(wire(MOD + 9), 9)
        self.assertEqual(unwrap(0, MOD - 2), MOD)

    def test_00_wire(self):
        self.assertEqual(checksum(b'abc'), 0x3b9d)
        self.assertEqual(unpack_tcp(pkt()), (53000, 80, S(17, 91, b'abc')))

    def test_00_queue(self):
        c = ready()
        c.emit(b'xy')
        self.assertEqual(c.drain(), [S(101, 901, b'xy')])
        self.assertEqual((c.nxt, c.pending[0].end, c.drain()), (103, 103, []))

    def test_01_handshake(self):
        c = Client()
        c.connect()
        self.assertEqual(c.drain(), [S(100, syn=True)])
        self.assertEqual((c.nxt, c.state, len(c.pending)), (101, 'SYN_SENT', 1))
        c.receive(S(900, 101, syn=True, wnd=7))
        self.assertEqual((c.una, c.rcv, c.wnd, c.state), (101, 901, 7, 'ESTABLISHED'))
        self.assertEqual((c.pending, c.drain()), ([], [S(101, 901)]))

    def test_01_invalid(self):
        c = Client()
        c.connect()
        c.drain()
        c.connect()
        for s in [S(9, 102, syn=True), S(9, 101), S(9, 101, b'x', syn=True),
                  S(9, 101, syn=True, fin=True), S(9, syn=True)]:
            c.receive(s)
        self.assertEqual((c.state, c.drain(), c.nxt), ('SYN_SENT', [], 101))

    def test_01_wrap(self):
        c = Client(MOD - 1)
        c.connect()
        c.drain()
        c.receive(S(MOD - 1, 0, syn=True))
        self.assertEqual((c.una, c.rcv, c.drain()), (MOD, MOD, [S(0, 0)]))

    def test_02_order(self):
        c = ready()
        c.in_order(S(901, data=b'abc'))
        c.in_order(S(904, data=b'de'))
        self.assertEqual((c.rx, c.drain()), (b'abcde', [S(101, 904), S(101, 906)]))

    def test_02_gap_and_repeat(self):
        c = ready()
        for n in [902, 901, 901]:
            c.in_order(S(n, data=b'x'))
        self.assertEqual((c.rx, c.gaps), (b'x', {}))
        self.assertEqual([s.ack for s in c.drain()], [901, 902, 902])

    def test_03_gap(self):
        c = ready()
        c.receive(S(903, data=b'CD'))
        self.assertEqual((c.rx, c.gaps), (b'', {903: 67, 904: 68}))
        c.receive(S(901, data=b'AB'))
        self.assertEqual((c.rx, c.gaps, c.drain()), (b'ABCD', {}, [S(101, 901), S(101, 905)]))

    def test_03_overlap(self):
        c = ready()
        for n, data in [(903, b'CD'), (902, b'BxxE'), (900, b'ZA'), (902, b'BCDEF')]:
            c.receive_data(S(n, data=data))
        self.assertEqual((c.rx, c.rcv, c.gaps), (b'ABCDEF', 907, {}))
        self.assertEqual([s.ack for s in c.drain()], [901, 901, 906, 907])

    def test_03_clip(self):
        c = ready(capacity=3)
        c.receive_data(S(903, data=b'CD'))
        c.receive_data(S(901, data=b'AB'))
        self.assertEqual((c.rx, c.rcv, c.gaps), (b'ABC', 904, {}))
        self.assertEqual(c.drain()[-1], S(101, 904, wnd=3))

    def test_03_wrap(self):
        c = ready()
        c.rcv = MOD - 1
        c.receive_data(S(0, data=b'B'))
        c.receive_data(S(MOD - 1, data=b'A'))
        self.assertEqual((c.rx, c.rcv, c.drain()[-1].ack), (b'AB', MOD + 1, 1))

    def test_04_mss(self):
        c = ready()
        c.write(b'abcdef')
        self.assertEqual(c.drain(), [S(101, 901, b'abcd'), S(105, 901, b'ef')])
        self.assertEqual([p.end for p in c.pending], [105, 107])

    def test_04_invalid_duplicate(self):
        c = ready()
        c.emit(b'ab')
        for n in [100, 104]:
            self.assertIs(c.acknowledge(n), False)
        self.assertIs(c.acknowledge(101), True)
        self.assertEqual((c.una, len(c.pending)), (101, 1))

    def test_04_partial(self):
        c = ready()
        c.emit(b'abcd')
        c.emit(b'ef')
        self.assertIs(c.acknowledge(104), True)
        self.assertEqual((c.una, len(c.pending)), (104, 2))
        self.assertTrue(c.acknowledge(105))
        self.assertEqual(c.pending[0].seg.data, b'ef')
        self.assertTrue(c.acknowledge(107))
        self.assertEqual(c.pending, [])

    def test_04_wrap(self):
        c = ready()
        c.una = c.nxt = MOD - 2
        c.write(b'abcd')
        self.assertTrue(c.acknowledge(2))
        self.assertEqual((c.una, c.nxt, c.pending), (MOD+2, MOD+2, []))

    def test_05_zero_reopen(self):
        c = ready()
        c.window(0)
        c.write(b'abcde')
        self.assertEqual(c.drain(), [])
        c.receive(S(901, 101, wnd=3))
        self.assertEqual((c.drain(), c.tx), ([S(101, 901, b'abc')], b'de'))
        c.receive(S(901, 104, wnd=5))
        self.assertEqual(c.drain(), [S(104, 901, b'de')])

    def test_05_shrink(self):
        c = ready()
        c.write(b'abcdefghi')
        c.drain()
        c.window(2)
        self.assertEqual((c.wnd, c.tx, c.nxt, c.drain()), (2, b'i', 109, []))
        c.receive(S(901, 110, wnd=90))
        self.assertEqual(c.wnd, 2)

    def test_06_passive(self):
        c = ready()
        c.receive(S(901, fin=True))
        self.assertEqual((c.state, c.drain()), ('CLOSE_WAIT', [S(101, 902)]))
        c.close()
        self.assertEqual((c.state, c.drain()), ('LAST_ACK', [S(101, 902, fin=True)]))
        c.receive(S(902, 101))
        self.assertEqual(c.state, 'LAST_ACK')
        c.receive(S(902, 102))
        self.assertEqual((c.state, c.pending, c.una), ('CLOSED', [], 102))

    def test_06_early_fin(self):
        c = ready()
        c.passive(S(905, fin=True))
        self.assertEqual((c.state, c.rcv, c.drain()), ('ESTABLISHED', 901, [S(101, 901)]))

    def test_07_normal(self):
        c = ready()
        c.close()
        self.assertEqual((c.state, c.drain()), ('FIN_WAIT_1', [S(101, 901, fin=True)]))
        c.receive(S(901, 102))
        self.assertEqual(c.state, 'FIN_WAIT_2')
        c.receive(S(901, fin=True))
        self.assertEqual((c.drain(), c.state), ([S(102, 902)], 'TIME_WAIT'))
        c.tick(1999)
        self.assertEqual(c.state, 'TIME_WAIT')
        c.tick(2000)
        self.assertEqual((c.state, c.deadline), ('CLOSED', None))

    def test_07_simultaneous(self):
        c = ready()
        c.close()
        c.drain()
        c.receive(S(901, fin=True))
        self.assertEqual((c.state, c.drain()), ('CLOSING', [S(102, 902)]))
        c.receive(S(902, 102))
        self.assertEqual((c.state, c.deadline, c.pending), ('TIME_WAIT', 2000, []))

    def test_07_combined_and_repeat(self):
        c = ready()
        c.close()
        c.drain()
        c.receive(S(901, 102, fin=True))
        self.assertEqual(c.state, 'TIME_WAIT')
        c.tick(600)
        c.receive(S(901, 102, fin=True))
        self.assertEqual((c.rcv, c.deadline, c.drain()), (902, 2600, [S(102, 902)]*2))

    def test_08_threshold(self):
        c = ready()
        c.emit(b'AB')
        c.emit(b'CD')
        first = c.drain()[0]
        c.tick(999)
        self.assertEqual(c.drain(), [])
        c.tick(1000)
        self.assertEqual(c.drain(), [first])
        self.assertEqual((c.nxt, len(c.pending), c.pending[0].sent), (105, 2, 1000))
        self.assertTrue(c.pending[0].retry)
        c.tick(1001)
        self.assertFalse(c.drain())

    def test_08_ack_cancels(self):
        c = ready()
        c.emit(b'xy')
        c.drain()
        c.acknowledge(103)
        c.tick(5000)
        self.assertEqual(c.drain(), [])

    def test_08_syn(self):
        c = Client()
        c.connect()
        c.drain()
        c.tick(1000)
        self.assertEqual(c.drain(), [S(100, syn=True)])

    def test_09_two_samples(self):
        c = ready()
        c.emit(b'a')
        c.tick(400)
        c.acknowledge(102)
        self.assertEqual((c.srtt, c.var, c.rto), (400, 200, 1200))
        c.emit(b'b')
        c.tick(1000)
        c.acknowledge(103)
        self.assertEqual((c.srtt, c.var, c.rto), (425, 200, 1225))

    def test_09_latest_and_floor(self):
        c = ready()
        c.emit(b'a')
        c.tick(50)
        c.emit(b'b')
        c.tick(120)
        c.acknowledge(103)
        self.assertEqual((c.srtt, c.var, c.rto), (70, 35, 1000))

    def test_09_karn(self):
        c = ready()
        c.emit(b'ab')
        c.emit(b'cd')
        c.tick(1000)
        c.tick(1100)
        c.acknowledge(105)
        self.assertEqual((c.srtt, c.var, c.rto), (None, None, 2000))

    def test_09_ceiling(self):
        c = ready()
        for _ in range(9):
            c.backoff()
        self.assertEqual(c.rto, 60000)

    def test_10_vector(self):
        p = Packet('192.0.2.1', '198.51.100.8', b'abc', ident=42)
        raw = bytes.fromhex('45000017002a000040068e7ac0000201c6336408616263')
        self.assertEqual(encode(p), raw)
        self.assertEqual(decode(raw), p)

    def test_10_lengths(self):
        raw = encode(pkt())
        for bad in (b'', raw[:19], raw[:-1], raw + b'x', raw[:8]+b'\x00'+raw[9:]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                decode(bad)

    def test_10_unsupported(self):
        for i, x in [(0, 0x65), (0, 0x46), (1, 1), (6, 32), (7, 1)]:
            raw = bytearray(encode(pkt()))
            raw[i] = x
            raw[10:12] = b'\0\0'
            raw[10:12] = checksum(bytes(raw[:20])).to_bytes(2, 'big')
            with self.assertRaises(ValueError):
                decode(bytes(raw))

    def test_10_bounds(self):
        for p in [Packet('192.0.2.1', '192.0.2.2', b'', 0, 17, 65535),
                  Packet('192.0.2.1', '192.0.2.2', bytes(65515), 255)]:
            self.assertEqual(decode(encode(p)), p)
        for bad in (dict(ttl=256), dict(src='xx'), dict(body=bytes(65516)),
                    dict(proto=-1), dict(ident=65536)):
            with self.assertRaises(ValueError):
                encode(replace(pkt(), **bad))

    def test_11_lpm(self):
        table = [Route('0.0.0.0/0', 'a'), Route('10.0.0.0/8', 'b'),
                 Route('10.1.0.0/16', 'c', metric=9), Route('10.1.2.3/32', 'd')]
        for dst, r in zip(['1.2.3.4', '10.2.0.1', '10.1.5.2', '10.1.2.3'], table):
            self.assertEqual(lookup(dst, table), r)

    def test_11_tie(self):
        table = [Route('0.0.0.0/0', name, metric=m) for name, m in zip('abc', [9, 3, 3])]
        self.assertEqual(lookup('192.0.2.1', table), table[1])

    def test_11_drop(self):
        self.assertIsNone(lookup(pkt().dst, []))
        self.assertIsNone(forward(pkt(), []))
        for ttl in (0, 1):
            self.assertIsNone(forward(replace(pkt(), ttl=ttl), demo.TABLE))

    def test_11_gateway(self):
        self.assertEqual(forward(pkt(), demo.TABLE), Hop('wan', '192.0.2.1', replace(pkt(), ttl=42)))
        p = pkt('198.51.100.8', '10.1.1.3')
        self.assertEqual(forward(p, demo.TABLE), Hop('lan', p.dst, replace(p, ttl=42)))

    def test_12_round_trip(self):
        nat = NAT()
        q = nat.outbound(pkt(), 0)
        self.assertEqual(q, pkt(a=nat.public, x=40000))
        self.assertEqual(nat.inbound(reply(), 3), pkt('198.51.100.8', '10.0.0.7', 80, 53000))
        self.assertEqual(list(nat.rows.values()), [(40000, 3)])

    def test_12_pool(self):
        nat = NAT(last=40001)
        p = pkt()
        nat.outbound(p, 0)
        self.assertEqual(unpack_tcp(nat.outbound(pkt(y=81), 5))[0], 40001)
        self.assertEqual(unpack_tcp(nat.outbound(p, 8))[0], 40000)
        self.assertIsNone(nat.outbound(pkt(a='10.0.0.9'), 10))
        self.assertEqual(len(nat.rows), 2)

    def test_12_endpoint(self):
        nat = NAT()
        nat.outbound(pkt(), 0)
        for p in [reply(40001), reply(host='192.0.2.1'), reply(sport=81),
                  pkt('198.51.100.8', '203.0.113.10', 80, 40000)]:
            self.assertIsNone(nat.inbound(p, 55))
        self.assertEqual(list(nat.rows.values()), [(40000, 0)])

    def test_12_expiry(self):
        nat = NAT(timeout=10)
        nat.outbound(pkt(), 0)
        self.assertIsNotNone(nat.inbound(reply(), 9))
        self.assertIsNone(nat.inbound(reply(), 19))
        self.assertEqual(nat.rows, {})
        self.assertEqual(unpack_tcp(nat.outbound(pkt(x=2000), 20))[0], 40000)

    def test_12_bad_input(self):
        nat = NAT()
        p = pkt()
        for q in [replace(p, proto=17), replace(p, body=p.body[:-1]),
                  pkt(a='192.0.2.1'), pkt(b='10.0.0.8'), pkt(b=nat.public)]:
            self.assertIsNone(nat.outbound(q, 0))
        self.assertEqual(nat.rows, {})
        nat.outbound(p, 1)
        self.assertIsNone(nat.inbound(replace(reply(), body=b''), 3))
        self.assertEqual(list(nat.rows.values()), [(40000, 1)])

    def test_demo_integration(self):
        self.assertEqual(demo.run(lambda line: None), (b'PONG', 'CLOSED'))
