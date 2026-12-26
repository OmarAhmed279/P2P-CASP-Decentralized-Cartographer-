"""Socket-level network impairment harness for P2P-CASP experiments.

Solution 2 validation aid: Windows does not provide Linux ``tc netem``. This
module wraps ``socket.socket`` for one node process and emulates the same
egress/ingress effects that ``netem loss`` and ``netem delay ... jitter`` apply:
  * loss 5%      -> each node drops 5% of its outgoing datagrams
  * delay 100ms 20ms -> selected clients delay both outgoing and incoming
                         datagrams by 100 ms +/- 20 ms (uniform jitter)

The harness is deliberately outside the protocol code: protocol.py, client.py
and server.py do not know it exists. It is only imported by scripts/run_node.py
for experiment runs. An optional minimal libpcap writer records the datagrams
that pass through the wrapped sockets so every run can produce a .pcap artifact.

Limitations (also stated in docs/Mini-RFC.md): this is a userspace queue, not a
kernel qdisc. It models delay, jitter and independent loss; it does not model
link bandwidth shaping or packet duplication/reordering beyond jitter.
"""

from __future__ import annotations

import heapq
import itertools
import random
import socket
import struct
import threading
import time
import zlib
from dataclasses import dataclass
from pathlib import Path

_REAL_SOCKET = socket.socket


@dataclass(frozen=True)
class ImpairmentConfig:
    """Impairment parameters for one node."""

    loss_rate: float = 0.0
    delay_ms: float = 0.0
    jitter_ms: float = 0.0
    seed: int = 42
    node_name: str = "node"

    @property
    def has_delay(self) -> bool:
        # Jitter alone still requires the delayed queue.
        return self.delay_ms > 0.0 or self.jitter_ms > 0.0


class PcapWriter:
    """Tiny thread-safe libpcap writer for real UDP datagrams seen by a node.

    Each packet is wrapped in synthetic Ethernet + IPv4 + UDP headers around
    the actual application payload so the file opens in Wireshark/tshark and
    shows the real custom P2P-CASP header bytes.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = self.path.open("wb")
        # Classic libpcap global header, little-endian, Ethernet link type.
        self._fh.write(
            struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        )
        self._fh.flush()
        self._ip_id = itertools.count(1)

    def write(
        self,
        direction: str,
        data: bytes,
        dst_addr: tuple[str, int],
        src_port: int,
        dst_port: int,
    ) -> None:
        """Append one UDP datagram (direction is metadata only)."""
        now = time.time()
        sec = int(now)
        usec = int((now - sec) * 1_000_000)
        # Direction does not change the synthetic addressing; keep loopback.
        src_ip = socket.inet_aton("127.0.0.1")
        dst_ip = socket.inet_aton(dst_addr[0])
        udp_len = 8 + len(data)
        ip_len = 20 + udp_len
        ip_header = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_len,
            next(self._ip_id) & 0xFFFF,
            0x4000,
            64,
            17,
            0,
            src_ip,
            dst_ip,
        )
        udp_header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
        ethernet = b"\x00" * 12 + struct.pack("!H", 0x0800)
        frame = ethernet + ip_header + udp_header + data
        record = struct.pack(
            "<IIII", sec, usec, len(frame), len(frame)
        ) + frame
        with self._lock:
            if not self._fh.closed:
                self._fh.write(record)
                self._fh.flush()

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()


# Global pcap writer installed for this process (one file per node process).
_PCAP_WRITER: PcapWriter | None = None


def set_pcap_writer(writer: PcapWriter | None) -> None:
    """Install (or clear) the process-wide pcap writer."""
    global _PCAP_WRITER
    _PCAP_WRITER = writer


class ImpairmentSocket:
    """Socket proxy that emulates netem-style loss/delay for one UDP socket."""

    def __init__(self, real_sock: socket.socket, config: ImpairmentConfig):
        self._real = real_sock
        self._cfg = config
        self._rng = random.Random(config.seed ^ zlib.crc32(config.node_name.encode()))
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._timeout: float | None = None
        self._closed = False
        self._reader_started = False
        self._sender_started = False
        self._event_ids = itertools.count()
        # Heaps: (deliver_monotonic_time, tie_breaker, data, address)
        self._recv_heap: list[tuple[float, int, bytes, tuple[str, int]]] = []
        self._send_heap: list[tuple[float, int, bytes, tuple[str, int]]] = []
        # Non-delay mode forwards the timeout directly to the real socket.
        if not config.has_delay:
            self._real.settimeout(self._timeout)

    # ----- impairment helpers -------------------------------------------------
    def _should_drop(self) -> bool:
        if self._cfg.loss_rate <= 0.0:
            return False
        with self._lock:
            return self._rng.random() < self._cfg.loss_rate

    def _sample_delay_seconds(self) -> float:
        with self._lock:
            jitter = (
                self._rng.uniform(-self._cfg.jitter_ms, self._cfg.jitter_ms)
                if self._cfg.jitter_ms > 0.0
                else 0.0
            )
        return max(0.0, (self._cfg.delay_ms + jitter) / 1000.0)

    def _record_pcap(
        self, data: bytes, address: tuple[str, int]
    ) -> None:
        writer = _PCAP_WRITER
        if writer is None:
            return
        try:
            src_port = self._real.getsockname()[1]
        except OSError:
            src_port = 0
        dst_ip, dst_port = address[0], int(address[1])
        writer.write("send", data, (dst_ip, dst_port), src_port, dst_port)

    def _real_send(self, data: bytes, address: tuple[str, int]) -> None:
        # Record before actual send so dropped packets also appear in the pcap
        # (netem/tcpdump on egress observes the packet before the drop decision).
        self._record_pcap(data, address)
        try:
            self._real.sendto(data, address)
        except OSError:
            # Match UDP behaviour of the real protocol code: transient send
            # errors are handled by the caller/timers, not by the harness.
            pass

    # ----- background threads for delay mode ---------------------------------
    def _ensure_reader(self) -> None:
        with self._cond:
            if self._reader_started or self._closed:
                return
            self._reader_started = True
            # Short real timeout lets the reader observe close() promptly.
            self._real.settimeout(0.05)
        thread = threading.Thread(
            target=self._reader_loop, name="impairment-reader", daemon=True
        )
        thread.start()

    def _reader_loop(self) -> None:
        while not self._closed:
            try:
                data, address = self._real.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self._closed:
                    break
                # On Windows a previous send to a dead port can surface as
                # ConnectionResetError; keep listening like the client does.
                continue
            delay = self._sample_delay_seconds()
            deliver_at = time.monotonic() + delay
            with self._cond:
                heapq.heappush(
                    self._recv_heap,
                    (deliver_at, next(self._event_ids), data, address),
                )
                self._cond.notify_all()

    def _ensure_sender(self) -> None:
        with self._cond:
            if self._sender_started or self._closed:
                return
            self._sender_started = True
        thread = threading.Thread(
            target=self._sender_loop, name="impairment-sender", daemon=True
        )
        thread.start()

    def _sender_loop(self) -> None:
        while True:
            with self._cond:
                while True:
                    if self._send_heap and self._send_heap[0][0] <= time.monotonic():
                        _, _, data, address = heapq.heappop(self._send_heap)
                        break
                    if self._closed and not self._send_heap:
                        return
                    wait = 0.05
                    if self._send_heap:
                        wait = max(
                            0.001, self._send_heap[0][0] - time.monotonic()
                        )
                    self._cond.wait(timeout=wait)
            self._real_send(data, address)

    # ----- socket API ---------------------------------------------------------
    def bind(self, address) -> None:
        self._real.bind(address)

    def settimeout(self, value: float | None) -> None:
        with self._cond:
            self._timeout = value
            if not self._cfg.has_delay:
                self._real.settimeout(value)

    def gettimeout(self) -> float | None:
        with self._cond:
            return self._timeout

    def sendto(self, data: bytes, address) -> int:
        if self._closed:
            raise OSError("socket is closed")
        # Loss decision happens on egress, exactly like netem loss on a NIC.
        if self._should_drop():
            self._record_pcap(data, address)
            return len(data)
        if self._cfg.has_delay:
            self._ensure_sender()
            deliver_at = time.monotonic() + self._sample_delay_seconds()
            with self._cond:
                heapq.heappush(
                    self._send_heap,
                    (deliver_at, next(self._event_ids), bytes(data), address),
                )
                self._cond.notify_all()
            return len(data)
        self._real_send(bytes(data), address)
        return len(data)

    def recvfrom(self, bufsize: int):
        if not self._cfg.has_delay:
            return self._real.recvfrom(bufsize)
        self._ensure_reader()
        with self._cond:
            deadline: float | None = None
            if self._timeout is not None:
                deadline = time.monotonic() + self._timeout
            while True:
                now = time.monotonic()
                if self._recv_heap and self._recv_heap[0][0] <= now:
                    _, _, data, address = heapq.heappop(self._recv_heap)
                    return data[:bufsize], address
                if self._closed:
                    raise OSError("socket is closed")
                if deadline is not None and now >= deadline:
                    raise socket.timeout("timed out")
                wait: float | None = None
                if self._recv_heap:
                    wait = max(0.0005, self._recv_heap[0][0] - now)
                if deadline is not None:
                    remaining = max(0.0005, deadline - now)
                    wait = remaining if wait is None else min(wait, remaining)
                self._cond.wait(timeout=wait)

    def close(self) -> None:
        # Let delayed packets that are already queued (e.g. the final LEAVE)
        # leave the socket before tearing the UDP endpoint down.
        with self._cond:
            drain_deadline = time.monotonic() + 1.0
            while (
                self._send_heap
                and self._sender_started
                and not self._closed
                and time.monotonic() < drain_deadline
            ):
                self._cond.wait(timeout=0.02)
            self._closed = True
            self._cond.notify_all()
        try:
            self._real.close()
        except OSError:
            pass

    def __getattr__(self, name):
        # Delegate everything else (getsockname, ioctl, setsockopt, ...).
        return getattr(self._real, name)


def install_impairment(config: ImpairmentConfig) -> None:
    """Monkeypatch ``socket.socket`` for this process with the impairment proxy.

    Must be called before client.py/server.py create their UDP sockets.
    """
    # Also install the transparent capture wrapper when only a pcap was
    # requested (baseline/churn/unimpaired nodes have zero loss and zero delay),
    # so every node's outbound datagrams appear in its .pcap artifact.
    if (
        config.loss_rate <= 0.0
        and not config.has_delay
        and _PCAP_WRITER is None
    ):
        return

    def factory(family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0, fileno=None):
        if fileno is not None:
            real = _REAL_SOCKET(family, type, proto, fileno)
        else:
            real = _REAL_SOCKET(family, type, proto)
        # Only impair UDP sockets; nothing else is used by P2P-CASP.
        if type == socket.SOCK_DGRAM:
            return ImpairmentSocket(real, config)
        return real

    socket.socket = factory  # type: ignore[assignment]
