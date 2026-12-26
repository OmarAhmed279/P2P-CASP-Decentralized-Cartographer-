"""Metrics and optional packet logging for P2P-CASP experiments.

Added for the Solution 2 validation against the project PDF:
  * exact required metric building blocks (signaling bytes, chunk payload bytes,
    P2P vs server chunk sources, duplicate chunk suppression)
  * optional JSONL packet logging controlled by P2P_CASP_PACKET_LOG_DIR
  * thread-safe counters shared by client and server threads
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any


# PDF metric "signaling_overhead": bytes consumed by bitmaps and heartbeats.
# HEARTBEAT_ACK is included because it is part of the heartbeat exchange.
SIGNALING_TYPES = frozenset({"CHUNK_BITMAP", "PEER_HEARTBEAT", "HEARTBEAT_ACK"})


def _type_name(msg_type: Any) -> str:
    """Return the enum name (e.g. CHUNK_DATA) in a JSON/display friendly form."""
    return getattr(msg_type, "name", str(msg_type))


class TrafficMetrics:
    """Thread-safe packet/byte counters shared by client and server nodes."""

    def __init__(self, role: str):
        self.role = role
        self._lock = threading.RLock()
        self.sent_packets = 0
        self.received_packets = 0
        self.bytes_sent = 0
        self.bytes_received = 0
        self.signaling_bytes_sent = 0
        self.signaling_bytes_received = 0
        self.chunk_payload_bytes_sent = 0
        self.chunk_payload_bytes_received = 0
        self.chunk_packets_sent = 0
        self.chunk_packets_received = 0
        # PDF metric "p2p_transfer_ratio": chunks accepted from peers vs server.
        # Only accepted chunks are counted here; duplicates are counted below.
        self.chunks_received_from_server = 0
        self.chunks_received_from_peer = 0
        # PDF metric "duplicate_chunk_count": redundant CHUNK_DATA deliveries
        # that were suppressed because the bitmap already had the chunk.
        self.duplicate_chunks_received = 0
        # Useful for loss debugging: datagrams rejected by protocol.decode_packet.
        self.invalid_packets_received = 0
        self.bytes_sent_by_type: dict[str, int] = defaultdict(int)
        self.bytes_received_by_type: dict[str, int] = defaultdict(int)

    def record_sent(
        self,
        msg_type: Any,
        wire_bytes: int,
        chunk_payload_bytes: int = 0,
    ) -> None:
        """Record one datagram sent on the wire."""
        name = _type_name(msg_type)
        with self._lock:
            self.sent_packets += 1
            self.bytes_sent += wire_bytes
            self.bytes_sent_by_type[name] += wire_bytes
            if name in SIGNALING_TYPES:
                self.signaling_bytes_sent += wire_bytes
            if name == "CHUNK_DATA":
                self.chunk_packets_sent += 1
                self.chunk_payload_bytes_sent += chunk_payload_bytes

    def record_received(
        self,
        msg_type: Any,
        wire_bytes: int,
        chunk_payload_bytes: int = 0,
    ) -> None:
        """Record one decoded datagram received from the wire."""
        name = _type_name(msg_type)
        with self._lock:
            self.received_packets += 1
            self.bytes_received += wire_bytes
            self.bytes_received_by_type[name] += wire_bytes
            if name in SIGNALING_TYPES:
                self.signaling_bytes_received += wire_bytes
            if name == "CHUNK_DATA":
                self.chunk_packets_received += 1
                self.chunk_payload_bytes_received += chunk_payload_bytes

    def record_invalid_received(self, wire_bytes: int) -> None:
        """Count a received datagram that failed protocol validation."""
        with self._lock:
            self.invalid_packets_received += 1
            self.bytes_received += wire_bytes
            self.bytes_received_by_type["INVALID"] += wire_bytes

    def record_chunk_source(self, from_server: bool) -> None:
        """Count one newly accepted chunk from the server or a P2P peer."""
        with self._lock:
            if from_server:
                self.chunks_received_from_server += 1
            else:
                self.chunks_received_from_peer += 1

    def record_duplicate_chunk(self) -> None:
        """Count one redundant CHUNK_DATA delivery suppressed by the bitmap."""
        with self._lock:
            self.duplicate_chunks_received += 1

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-safe copy of the counters plus derived PDF metrics."""
        with self._lock:
            accepted_chunks = (
                self.chunks_received_from_server + self.chunks_received_from_peer
            )
            chunk_payload_total = (
                self.chunk_payload_bytes_sent + self.chunk_payload_bytes_received
            )
            signaling_total = (
                self.signaling_bytes_sent + self.signaling_bytes_received
            )
            return {
                "role": self.role,
                "sent_packets": self.sent_packets,
                "received_packets": self.received_packets,
                "bytes_sent": self.bytes_sent,
                "bytes_received": self.bytes_received,
                "signaling_bytes_sent": self.signaling_bytes_sent,
                "signaling_bytes_received": self.signaling_bytes_received,
                "signaling_bytes_total": signaling_total,
                "chunk_payload_bytes_sent": self.chunk_payload_bytes_sent,
                "chunk_payload_bytes_received": self.chunk_payload_bytes_received,
                "chunk_payload_bytes_total": chunk_payload_total,
                "chunk_packets_sent": self.chunk_packets_sent,
                "chunk_packets_received": self.chunk_packets_received,
                "chunks_received_from_server": self.chunks_received_from_server,
                "chunks_received_from_peer": self.chunks_received_from_peer,
                "chunks_received_total": accepted_chunks,
                # PDF metric p2p_transfer_ratio (0.0 until a chunk arrives).
                "p2p_transfer_ratio": (
                    self.chunks_received_from_peer / accepted_chunks
                    if accepted_chunks
                    else 0.0
                ),
                # PDF metric duplicate_chunk_count plus its percentage of all
                # CHUNK_DATA datagrams received (for the <= 2% acceptance check).
                "duplicate_chunk_count": self.duplicate_chunks_received,
                "duplicate_chunk_ratio": (
                    self.duplicate_chunks_received
                    / (self.chunk_packets_received or 1)
                ),
                # PDF metric signaling_overhead: signaling wire bytes divided by
                # actual chunk data payload bytes (0.0 until chunk data exists).
                "signaling_overhead_ratio": (
                    signaling_total / chunk_payload_total
                    if chunk_payload_total
                    else 0.0
                ),
                "invalid_packets_received": self.invalid_packets_received,
                "bytes_sent_by_type": dict(self.bytes_sent_by_type),
                "bytes_received_by_type": dict(self.bytes_received_by_type),
            }


def _safe_node_name(name: str) -> str:
    """Make a node name safe for use as a filename on Windows and Linux."""
    return "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in name)


class PacketLogger:
    """Optional JSONL packet log enabled by setting P2P_CASP_PACKET_LOG_DIR.

    Disabled by default so normal runs pay no file-I/O cost. When enabled, every
    send/receive call records timestamp, node, direction, address, message type,
    sequence number, peer id, payload length, and wire size. Each node writes its
    own file so a multi-process experiment can never interleave partial lines.

    Solution 2 validation: entries are batched in memory and flushed every 32
    records or 0.25 s (and on close()) instead of opening/closing the file for
    every datagram; this keeps packet logging from slowing the protocol loops.
    """

    _FLUSH_EVERY_RECORDS = 32
    _FLUSH_EVERY_SECONDS = 0.25

    def __init__(self, node_name: str):
        self.node_name = node_name
        self.log_dir = os.environ.get("P2P_CASP_PACKET_LOG_DIR")
        self._enabled = bool(self.log_dir)
        self._lock = threading.Lock()
        self._buffer: list[str] = []
        self._last_flush = time.monotonic()
        self._fh = None
        if self._enabled:
            Path(self.log_dir).mkdir(parents=True, exist_ok=True)
        self.path = self._compute_path()

    def _compute_path(self) -> Path | None:
        if not self._enabled or not self.log_dir:
            return None
        return Path(self.log_dir) / f"packets-{_safe_node_name(self.node_name)}.jsonl"

    def set_node_name(self, node_name: str) -> None:
        """Rename the log file after a client learns its assigned peer ID."""
        if node_name == self.node_name:
            return
        with self._lock:
            if self._fh is not None:
                self._flush_locked()
                self._fh.close()
                self._fh = None
            self.node_name = node_name
            self.path = self._compute_path()
            # Records buffered before the ID was known should carry the final
            # node name too; rewrite their "node" field while they are in memory.
            if self._buffer:
                updated = []
                for line in self._buffer:
                    try:
                        entry = json.loads(line)
                        entry["node"] = node_name
                        updated.append(json.dumps(entry, separators=(",", ":")) + "\n")
                    except Exception:
                        updated.append(line)
                self._buffer = updated

    def _flush_locked(self) -> None:
        """Write buffered lines; caller must hold self._lock."""
        if not self._buffer or not self._enabled or self.path is None:
            return
        if self._fh is None:
            self._fh = self.path.open("a", encoding="utf-8")
        self._fh.write("".join(self._buffer))
        self._fh.flush()
        self._buffer.clear()
        self._last_flush = time.monotonic()

    def flush(self) -> None:
        """Flush buffered packet records to disk."""
        if not self._enabled:
            return
        with self._lock:
            self._flush_locked()

    def close(self) -> None:
        """Flush and close the node log file (called when a node finishes)."""
        if not self._enabled:
            return
        with self._lock:
            self._flush_locked()
            if self._fh is not None:
                self._fh.close()
                self._fh = None

    def log(
        self,
        direction: str,
        address: tuple[str, int] | None,
        raw_bytes: bytes,
        msg_type: Any = None,
    ) -> None:
        if not self._enabled or self.path is None:
            return
        entry: dict[str, Any] = {
            "time": time.time(),
            "node": self.node_name,
            "direction": direction,
            "address": f"{address[0]}:{address[1]}" if address else "",
            "size": len(raw_bytes),
            "msg_type": _type_name(msg_type) if msg_type is not None else "UNKNOWN",
        }
        # Include decoded header metadata when a full header is present.
        if len(raw_bytes) >= 12:
            try:
                (_, version_message_type, sequence, peer_id,
                 payload_length, timestamp_delta) = protocol_header_unpack(raw_bytes)
                entry.update(
                    {
                        "protocol_id": raw_bytes[0],
                        "version": version_message_type >> 4,
                        "msg_type": entry["msg_type"]
                        if msg_type is not None
                        else f"TYPE_{version_message_type & 0x0F}",
                        "sequence_number": sequence,
                        "peer_id": peer_id,
                        "payload_length": payload_length,
                        "timestamp_delta_ms": timestamp_delta,
                    }
                )
            except Exception:
                # Logging must never break packet processing.
                pass

        line = json.dumps(entry, separators=(",", ":")) + "\n"
        now = time.monotonic()
        with self._lock:
            self._buffer.append(line)
            if (
                len(self._buffer) >= self._FLUSH_EVERY_RECORDS
                or now - self._last_flush >= self._FLUSH_EVERY_SECONDS
            ):
                self._flush_locked()


def protocol_header_unpack(raw_bytes: bytes):
    """Decode just the 12-byte Solution 2 header for packet-log metadata."""
    import protocol

    return protocol.HEADER.unpack_from(raw_bytes)
