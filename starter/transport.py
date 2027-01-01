"""Client side of the teaching TCP. Times are in virtual milliseconds."""
from common import Segment, Pending, wire, unwrap


class Client:
    def __init__(self, iss=100, mss=4, capacity=4096):
        self.state = "CLOSED"
        self.una = self.nxt = iss
        self.rcv = 0
        self.mss, self.capacity = mss, capacity
        self.wnd = 0
        self.rx, self.tx = bytearray(), bytearray()
        self.gaps: dict[int, int] = {}
        self.pending: list[Pending] = []
        self.srtt = self.var = None
        self.rto = 1000.0
        self.deadline = None
        self.now = 0.0
        self.out: list[Segment] = []

    def drain(self) -> list[Segment]:
        """Take all emitted segments in order. No automatic peer or timer."""
        result, self.out = self.out, []
        return result

    def ack_only(self):
        self.out.append(Segment(wire(self.nxt), wire(self.rcv), wnd=self.capacity))

    def emit(self, data=b"", *, syn=False, fin=False):
        """Send NEW sequence space. Retransmission must not call this helper."""
        s = Segment(wire(self.nxt), None if syn else wire(self.rcv), data,
                    syn, fin, self.capacity)
        self.nxt += s.size
        self.pending.append(Pending(s, self.nxt, self.now))
        self.out.append(s)

    def connect(self) -> None:
        """01. Start a connection from a fresh CLOSED client."""
        # TODO 01
        raise NotImplementedError("stage 01 / connect")

    def welcome(self, s: Segment) -> None:
        """01. Validate a SYN+ACK, establish state, emit the final ACK."""
        # TODO 01
        raise NotImplementedError("stage 01 / welcome")

    def in_order(self, s: Segment) -> None:
        """02. Baseline receive rule, called separately in stage 2 only."""
        # TODO 02
        raise NotImplementedError("stage 02 / in_order")

    def receive_data(self, s: Segment) -> None:
        """03. Buffer in-window bytes, resolve overlaps, emit one cumulative ACK."""
        # TODO 03
        raise NotImplementedError("stage 03 / receive_data")

    def flush(self) -> None:
        """04. Send queued bytes within the current peer window and MSS."""
        # TODO 04
        raise NotImplementedError("stage 04 / flush")

    def acknowledge(self, ack: int) -> bool:
        """04. Reject invalid ACKs. Remove fully acknowledged entries and sample."""
        # TODO 04
        raise NotImplementedError("stage 04 / acknowledge")

    def window(self, size: int) -> None:
        """05. Store the advertised window and try to send queued bytes."""
        # TODO 05
        raise NotImplementedError("stage 05 / window")

    def passive(self, s: Segment | None) -> None:
        """06. s=None is local close in CLOSE_WAIT, otherwise process FIN/ACK."""
        # TODO 06
        raise NotImplementedError("stage 06 / passive")

    def active(self, s: Segment | None) -> None:
        """07. Initiate or advance active close. Handle simultaneous FIN."""
        # TODO 07
        raise NotImplementedError("stage 07 / active")

    def on_timer(self) -> None:
        """08. Retransmit at most one expired entry, then call backoff."""
        # TODO 08
        raise NotImplementedError("stage 08 / on_timer")

    def observe(self, done: list[Pending]) -> None:
        """09. Update estimates on an unambiguous data ACK, at most once."""
        # TODO 09
        pass

    def backoff(self) -> None:
        """09. Exponential timeout backoff, capped at 60000 ms."""
        # TODO 09
        pass

    def tick(self, now: float) -> None:
        if now < self.now:
            raise ValueError("clock")
        self.now = now
        if self.state == "TIME_WAIT" and now >= self.deadline:
            self.state, self.deadline = "CLOSED", None
        if self.pending:
            self.on_timer()

    def write(self, data: bytes) -> None:
        if self.state != "ESTABLISHED":
            raise ValueError("state")
        self.tx.extend(data)
        self.flush()

    def receive(self, s: Segment) -> None:
        """Dispatcher for lab traffic. Control packets never carry data."""
        if self.state == "SYN_SENT":
            self.welcome(s)
        elif self.state in ("CLOSE_WAIT", "LAST_ACK"):
            self.passive(s)
        elif self.state in ("FIN_WAIT_1", "FIN_WAIT_2", "CLOSING", "TIME_WAIT"):
            self.active(s)
        elif self.state == "ESTABLISHED" and not s.syn:
            if s.ack is not None:
                if not self.acknowledge(s.ack):
                    return
                self.window(s.wnd)
            if s.fin:
                self.passive(s)
            elif s.data:
                self.receive_data(s)

    def close(self) -> None:
        if self.tx or self.pending:
            raise ValueError("busy")
        if self.state == "CLOSE_WAIT":
            self.passive(None)
        elif self.state == "ESTABLISHED":
            self.active(None)
        else:
            raise ValueError("state")
