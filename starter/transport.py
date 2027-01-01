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
        if self.state == "CLOSED":
            self.emit(syn=True)
            self.state = "SYN_SENT"

    def welcome(self, s: Segment) -> None:
        """01. Validate a SYN+ACK, establish state, emit the final ACK."""
        if self.state != "SYN_SENT" or not s.syn or s.fin or s.data:
            return
        if s.ack != wire(self.nxt):
            return
        self.una = self.nxt
        self.pending.clear()
        self.rcv = s.seq + 1
        self.wnd = s.wnd
        self.state = "ESTABLISHED"
        self.ack_only()

    def in_order(self, s: Segment) -> None:
        """02. Baseline receive rule, called separately in stage 2 only."""
        if unwrap(s.seq, self.rcv) == self.rcv:
            self.rx.extend(s.data)
            self.rcv += len(s.data)
        self.ack_only()

    def receive_data(self, s: Segment) -> None:
        """03. Buffer in-window bytes, resolve overlaps, emit one cumulative ACK."""
        start = unwrap(s.seq, self.rcv)
        # Clip before advancing rcv so the window stays fixed for this segment.
        left = max(start, self.rcv)
        right = min(start + len(s.data), self.rcv + self.capacity)
        for pos in range(left, right):
            self.gaps.setdefault(pos, s.data[pos - start])

        while self.rcv in self.gaps:
            self.rx.append(self.gaps.pop(self.rcv))
            self.rcv += 1
        self.ack_only()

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
        if self.state == "ESTABLISHED" and s is not None and s.fin:
            if s.seq == wire(self.rcv):
                self.rcv += 1
                self.state = "CLOSE_WAIT"
            self.ack_only()
        elif self.state == "CLOSE_WAIT" and s is None:
            self.emit(fin=True)
            self.state = "LAST_ACK"
        elif self.state == "LAST_ACK" and s is not None and s.ack == wire(self.nxt):
            self.una = self.nxt
            self.pending.clear()
            self.state = "CLOSED"

    def active(self, s: Segment | None) -> None:
        """07. Initiate or advance active close. Handle simultaneous FIN."""
        if s is None:
            if self.state == "ESTABLISHED":
                self.emit(fin=True)
                self.state = "FIN_WAIT_1"
            return
        if self.state not in ("FIN_WAIT_1", "FIN_WAIT_2", "CLOSING", "TIME_WAIT"):
            return

        # A single segment can acknowledge our FIN and carry the peer's FIN.
        if s.ack == wire(self.nxt):
            self.una = self.nxt
            self.pending.clear()
            if self.state == "FIN_WAIT_1":
                self.state = "FIN_WAIT_2"
            elif self.state == "CLOSING":
                self.state = "TIME_WAIT"
                self.deadline = self.now + 2000

        if not s.fin:
            return
        if self.state in ("FIN_WAIT_1", "FIN_WAIT_2") and s.seq == wire(self.rcv):
            self.rcv += 1
            if self.state == "FIN_WAIT_1":
                self.state = "CLOSING"
            else:
                self.state = "TIME_WAIT"
                self.deadline = self.now + 2000
        elif self.state == "TIME_WAIT" and s.seq == wire(self.rcv - 1):
            self.deadline = self.now + 2000
        self.ack_only()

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
