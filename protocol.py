from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Callable, Iterable


# Shared wire format, packet codecs, and bitmap helpers for the server and all clients.
#   Python message -> encode_packet() -> bytes -> UDP -> decode_packet() -> Packet
#
# HEADER (12 bytes, network byte order)
#   offset  size  field
#   0       1     Protocol ID                 B   (0x67)
#   1       1     Version (4b) | Type (4b)    B
#   2..3    2     Sequence number             H
#   4..5    2     Peer ID                     H
#   6..7    2     Payload length              H
#   8..11   4     Timestamp delta             i   (signed ms since sender session start)
#   [12-byte header][payload bytes]
PROTO_ID = 0x67
PROTOCOL_VERSION = 1
SUPPORTED_VERSIONS = frozenset({PROTOCOL_VERSION})

HEADER = struct.Struct("!BBHHHi")
HEADER_SIZE = HEADER.size
assert HEADER_SIZE == 12 and HEADER_SIZE <= 16

# Map: 64 x 64 cells, 64 bytes per chunk, 256 chunks total (16,384 bytes).
CHUNK_SIZE = 64
NUM_CHUNKS = 256
BITMAP_SIZE = (NUM_CHUNKS + 7) // 8          # 32 bytes
MANIFEST_SIZE = 32                           # raw SHA-256 digest

# PDF page 3: maximum application payload is 1200 bytes to avoid IP fragmentation.
MAX_PAYLOAD_SIZE = 1200
# A full datagram is header + payload; receive buffers must be at least this big.
MAX_PACKET_SIZE = HEADER_SIZE + MAX_PAYLOAD_SIZE  # 1212 bytes

# Fixed payload formats (network byte order / big-endian).
CHUNK_REQ_FORMAT = "!H"
CHUNK_DATA_FORMAT = "!H64s"
PEER_RECORD_FORMAT = "!H4sH32sB"
PEER_LIST_HEADER_FORMAT = "!H"
ACK_FORMAT = "!?"
ERROR_FORMAT = "!B"

CHUNK_REQ_SIZE = struct.calcsize(CHUNK_REQ_FORMAT)        # 2
CHUNK_DATA_SIZE = struct.calcsize(CHUNK_DATA_FORMAT)      # 66
PEER_RECORD_SIZE = struct.calcsize(PEER_RECORD_FORMAT)    # 41
MAX_PEERS_IN_LIST = (MAX_PAYLOAD_SIZE - 2) // PEER_RECORD_SIZE  # 29


class ProtocolError(ValueError):
    """Raised when a packet or message body does not follow the P2P-CASP wire format."""


class MessageType(IntEnum):
    JOIN = 0
    PEER_LIST = 1
    PEER_HEARTBEAT = 2
    CHUNK_BITMAP = 3
    CHUNK_REQ = 4
    CHUNK_DATA = 5
    MAP_COMPLETE = 6
    COMPLETE_ACK = 7
    HEARTBEAT_ACK = 8
    LEAVE = 9
    ERROR = 10
    PEER_UPDATE = 11      # single PeerRecord update (distinct from full PEER_LIST registry)


@dataclass(frozen=True)
class PeerRecord:
    """Wire-safe peer state carried in PEER_LIST / PEER_UPDATE payloads."""
    peer_id: int
    ip: str
    port: int
    bitmap: int
    done: bool = False


@dataclass(frozen=True)
class ChunkData:
    """One map chunk carried in a CHUNK_DATA payload."""
    chunk_id: int
    data: bytes


@dataclass(frozen=True)
class Packet:
    """A fully validated packet returned by decode_packet()."""
    protocol_id: int
    version: int
    msg_type: MessageType
    sequence_number: int
    peer_id: int
    timestamp_delta_ms: int
    payload_length: int
    body: Any


# ---------------------------------------------------------------------------
# Integer / bitmap validation helpers
# ---------------------------------------------------------------------------

def _wrap_i32(value: int) -> int:
    # Wrap a value into the signed 32-bit range (-2^31 .. 2^31 - 1).
    return ((value + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def _require_int(name: str, value: Any, low: int, high: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ProtocolError(f"{name} must be an integer")
    if not low <= value <= high:
        raise ProtocolError(f"{name} must be between {low} and {high}")
    return value


_SESSION_START_MS = time.monotonic_ns() // 1_000_000


def session_ms() -> int:
    """Milliseconds elapsed since this process started, wrapped to int32."""
    return _wrap_i32(time.monotonic_ns() // 1_000_000 - _SESSION_START_MS)


def now_ms() -> int:
    """Current wall-clock Unix time in milliseconds (for logging only)."""
    return time.time_ns() // 1_000_000


def _validate_chunk_id(chunk: int) -> None:
    _require_int("chunk", chunk, 0, NUM_CHUNKS - 1)


def _validate_bitmap(bitmap: int) -> None:
    if not isinstance(bitmap, int) or isinstance(bitmap, bool):
        raise ProtocolError("bitmap must be an integer")
    if not 0 <= bitmap < (1 << NUM_CHUNKS):
        raise ProtocolError(f"bitmap must fit in {NUM_CHUNKS} bits")


def has(bm: int, chunk: int) -> bool:
    """Return True if chunk's bit is set in bm."""
    _validate_bitmap(bm)
    _validate_chunk_id(chunk)
    return bool((bm >> chunk) & 1)


def set_bit(bm: int, chunk: int) -> int:
    """Return bm with chunk's bit set."""
    _validate_bitmap(bm)
    _validate_chunk_id(chunk)
    return bm | (1 << chunk)


def pack_bitmap(bitmap: int) -> bytes:
    """Encode a 256-bit chunk bitmap as exactly 32 big-endian bytes."""
    _validate_bitmap(bitmap)
    return bitmap.to_bytes(BITMAP_SIZE, byteorder="big")


def unpack_bitmap(raw_bytes: bytes) -> int:
    """Decode a 32-byte big-endian chunk bitmap into an int."""
    if not isinstance(raw_bytes, (bytes, bytearray, memoryview)):
        raise ProtocolError("bitmap payload must be bytes")
    raw_bytes = bytes(raw_bytes)
    if len(raw_bytes) != BITMAP_SIZE:
        raise ProtocolError(f"bitmap payload must be exactly {BITMAP_SIZE} bytes")
    return int.from_bytes(raw_bytes, byteorder="big")


# ---------------------------------------------------------------------------
# Per-message body codecs
# ---------------------------------------------------------------------------

def _encode_empty(body: Any) -> bytes:
    if body is not None:
        raise ProtocolError("this message type must have an empty body")
    return b""


def _decode_empty(body: bytes) -> None:
    if body:
        raise ProtocolError("this message type must have an empty body")


def encode_chunk_req(chunk_id: int) -> bytes:
    _validate_chunk_id(chunk_id)
    return struct.pack(CHUNK_REQ_FORMAT, chunk_id)


def decode_chunk_req(body: bytes) -> int:
    if len(body) != CHUNK_REQ_SIZE:
        raise ProtocolError(f"CHUNK_REQ body must be exactly {CHUNK_REQ_SIZE} bytes")
    chunk_id, = struct.unpack(CHUNK_REQ_FORMAT, body)
    _validate_chunk_id(chunk_id)
    return chunk_id


def encode_chunk_data(chunk: ChunkData) -> bytes:
    if not isinstance(chunk, ChunkData):
        raise ProtocolError("CHUNK_DATA body must be a ChunkData object")
    _validate_chunk_id(chunk.chunk_id)
    if not isinstance(chunk.data, bytes) or len(chunk.data) != CHUNK_SIZE:
        raise ProtocolError(f"chunk data must be exactly {CHUNK_SIZE} bytes")
    return struct.pack(CHUNK_DATA_FORMAT, chunk.chunk_id, chunk.data)


def decode_chunk_data(body: bytes) -> ChunkData:
    if len(body) != CHUNK_DATA_SIZE:
        raise ProtocolError(f"CHUNK_DATA body must be exactly {CHUNK_DATA_SIZE} bytes")
    chunk_id, data = struct.unpack(CHUNK_DATA_FORMAT, body)
    _validate_chunk_id(chunk_id)
    return ChunkData(chunk_id=chunk_id, data=data)


def encode_manifest(digest: bytes) -> bytes:
    if not isinstance(digest, (bytes, bytearray, memoryview)):
        raise ProtocolError("MAP_COMPLETE body must be bytes")
    digest = bytes(digest)
    if len(digest) != MANIFEST_SIZE:
        raise ProtocolError(f"MAP_COMPLETE body must be exactly {MANIFEST_SIZE} bytes")
    return digest


def decode_manifest(body: bytes) -> bytes:
    if len(body) != MANIFEST_SIZE:
        raise ProtocolError(f"MAP_COMPLETE body must be exactly {MANIFEST_SIZE} bytes")
    return body


def encode_ack(ok: bool) -> bytes:
    if not isinstance(ok, bool):
        raise ProtocolError("COMPLETE_ACK body must be a bool")
    return struct.pack(ACK_FORMAT, ok)


def decode_ack(body: bytes) -> bool:
    if len(body) != struct.calcsize(ACK_FORMAT):
        raise ProtocolError("COMPLETE_ACK body must be exactly 1 byte")
    if body[0] not in (0, 1):
        raise ProtocolError("COMPLETE_ACK body must be 0 or 1")
    return bool(body[0])


def encode_error(code: int) -> bytes:
    _require_int("error code", code, 0, 255)
    return struct.pack(ERROR_FORMAT, code)


def decode_error(body: bytes) -> int:
    if len(body) != struct.calcsize(ERROR_FORMAT):
        raise ProtocolError("ERROR body must be exactly 1 byte")
    code, = struct.unpack(ERROR_FORMAT, body)
    return code


def _validate_peer_record(rec: PeerRecord) -> None:
    if not isinstance(rec, PeerRecord):
        raise ProtocolError("peer body must be a PeerRecord object")
    _require_int("peer_id", rec.peer_id, 0, 0xFFFF)
    _require_int("port", rec.port, 1, 0xFFFF)
    _validate_bitmap(rec.bitmap)
    if not isinstance(rec.done, bool):
        raise ProtocolError("peer done flag must be a bool")
    if not isinstance(rec.ip, str):
        raise ProtocolError("peer IP must be a string")


def encode_peer_record(rec: PeerRecord) -> bytes:
    _validate_peer_record(rec)
    try:
        ip_bytes = socket.inet_aton(rec.ip)
    except OSError as exc:
        raise ProtocolError(f"invalid IPv4 address: {rec.ip!r}") from exc
    return struct.pack(
        PEER_RECORD_FORMAT,
        rec.peer_id,
        ip_bytes,
        rec.port,
        pack_bitmap(rec.bitmap),
        1 if rec.done else 0,
    )


def decode_peer_record(body: bytes) -> PeerRecord:
    if len(body) != PEER_RECORD_SIZE:
        raise ProtocolError(f"peer record must be exactly {PEER_RECORD_SIZE} bytes")
    peer_id, ip_bytes, port, bitmap_bytes, done_flag = struct.unpack(
        PEER_RECORD_FORMAT, body
    )
    _require_int("port", port, 1, 0xFFFF)
    if done_flag not in (0, 1):
        raise ProtocolError("peer done flag must be 0 or 1")
    return PeerRecord(
        peer_id=peer_id,
        ip=socket.inet_ntoa(ip_bytes),
        port=port,
        bitmap=unpack_bitmap(bitmap_bytes),
        done=bool(done_flag),
    )


def encode_peer_list(records: Iterable[PeerRecord]) -> bytes:
    if isinstance(records, (bytes, bytearray, str)):
        raise ProtocolError("PEER_LIST body must be an iterable of PeerRecord")
    try:
        records = list(records)
    except TypeError as exc:
        raise ProtocolError("PEER_LIST body must be an iterable of PeerRecord") from exc
    if len(records) > MAX_PEERS_IN_LIST:
        raise ProtocolError(
            f"PEER_LIST can contain at most {MAX_PEERS_IN_LIST} peers in one packet"
        )
    seen_ids = set()
    encoded_records = []
    for rec in records:
        _validate_peer_record(rec)
        if rec.peer_id in seen_ids:
            raise ProtocolError(f"duplicate peer_id in PEER_LIST: {rec.peer_id}")
        seen_ids.add(rec.peer_id)
        encoded_records.append(encode_peer_record(rec))
    return struct.pack(PEER_LIST_HEADER_FORMAT, len(records)) + b"".join(encoded_records)


def decode_peer_list(body: bytes) -> list[PeerRecord]:
    if len(body) < 2:
        raise ProtocolError("PEER_LIST body is too short")
    count, = struct.unpack_from(PEER_LIST_HEADER_FORMAT, body)
    if count > MAX_PEERS_IN_LIST:
        raise ProtocolError("PEER_LIST count exceeds the MTU limit")
    expected = 2 + count * PEER_RECORD_SIZE
    if len(body) != expected:
        raise ProtocolError(
            f"PEER_LIST length mismatch: expected {expected}, received {len(body)}"
        )
    records = []
    seen_ids = set()
    for i in range(count):
        start = 2 + i * PEER_RECORD_SIZE
        rec = decode_peer_record(body[start:start + PEER_RECORD_SIZE])
        if rec.peer_id in seen_ids:
            raise ProtocolError(f"duplicate peer_id in PEER_LIST: {rec.peer_id}")
        seen_ids.add(rec.peer_id)
        records.append(rec)
    return records


# ---------------------------------------------------------------------------
# Header pack / unpack and complete packet encode / decode
# ---------------------------------------------------------------------------

def _pack_header(
    version: int,
    msg_type: MessageType,
    sequence_number: int,
    peer_id: int,
    payload_length: int,
    timestamp_delta: int,
) -> bytes:
    version = _require_int("version", version, 0, 15)
    if version not in SUPPORTED_VERSIONS:
        raise ProtocolError(f"unsupported version: {version}")
    if not isinstance(msg_type, MessageType):
        raise ProtocolError("msg_type must be a MessageType")
    if not isinstance(timestamp_delta, int) or isinstance(timestamp_delta, bool):
        raise ProtocolError("timestamp_delta must be an integer")

    _require_int("sequence_number", sequence_number, 0, 0xFFFF)
    _require_int("peer_id", peer_id, 0, 0xFFFF)
    _require_int("payload_length", payload_length, 0, MAX_PAYLOAD_SIZE)

    version_message_type = (version << 4) | int(msg_type)
    return HEADER.pack(
        PROTO_ID,
        version_message_type,
        sequence_number,
        peer_id,
        payload_length,
        _wrap_i32(timestamp_delta),
    )


def _unpack_header(raw_bytes: bytes) -> tuple[int, int, int, int, int, int, int]:
    if len(raw_bytes) < HEADER_SIZE:
        raise ProtocolError("packet is smaller than the header")
    (protocol_id, version_message_type, sequence_number, peer_id,
     payload_length, timestamp_delta) = HEADER.unpack_from(raw_bytes)
    version = version_message_type >> 4
    message_type = version_message_type & 0x0F
    return (
        protocol_id,
        version,
        message_type,
        sequence_number,
        peer_id,
        payload_length,
        timestamp_delta,
    )


_BODY_ENCODERS: dict[MessageType, Callable[[Any], bytes]] = {
    MessageType.JOIN: _encode_empty,
    MessageType.PEER_LIST: encode_peer_list,
    MessageType.PEER_HEARTBEAT: _encode_empty,
    MessageType.CHUNK_BITMAP: pack_bitmap,
    MessageType.CHUNK_REQ: encode_chunk_req,
    MessageType.CHUNK_DATA: encode_chunk_data,
    MessageType.MAP_COMPLETE: encode_manifest,
    MessageType.COMPLETE_ACK: encode_ack,
    MessageType.HEARTBEAT_ACK: _encode_empty,
    MessageType.LEAVE: _encode_empty,
    MessageType.ERROR: encode_error,
    MessageType.PEER_UPDATE: encode_peer_record,
}

_BODY_DECODERS: dict[MessageType, Callable[[bytes], Any]] = {
    MessageType.JOIN: _decode_empty,
    MessageType.PEER_LIST: decode_peer_list,
    MessageType.PEER_HEARTBEAT: _decode_empty,
    MessageType.CHUNK_BITMAP: unpack_bitmap,
    MessageType.CHUNK_REQ: decode_chunk_req,
    MessageType.CHUNK_DATA: decode_chunk_data,
    MessageType.MAP_COMPLETE: decode_manifest,
    MessageType.COMPLETE_ACK: decode_ack,
    MessageType.HEARTBEAT_ACK: _decode_empty,
    MessageType.LEAVE: _decode_empty,
    MessageType.ERROR: decode_error,
    MessageType.PEER_UPDATE: decode_peer_record,
}


def encode_packet(
    msg_type: MessageType | int,
    *,
    peer_id: int,
    body: Any = None,
    sequence_number: int = 0,
    timestamp_delta_ms: int | None = None,
) -> bytes:
    """Encode a complete, self-consistent P2P-CASP packet.

    The caller supplies a typed body (see _BODY_ENCODERS); protocol.py computes
    the header, payload length, and body bytes so they cannot disagree.
    """
    try:
        msg_type = MessageType(msg_type)
    except ValueError as exc:
        raise ProtocolError(f"unknown message_type: {msg_type!r}") from exc

    if timestamp_delta_ms is None:
        timestamp_delta_ms = session_ms()

    try:
        payload = _BODY_ENCODERS[msg_type](body)
    except ProtocolError:
        raise
    except (ValueError, TypeError, struct.error) as exc:
        raise ProtocolError(f"invalid {msg_type.name} body: {exc}") from exc

    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ProtocolError(
            f"{msg_type.name} payload exceeds maximum of {MAX_PAYLOAD_SIZE} bytes"
        )

    header = _pack_header(
        version=PROTOCOL_VERSION,
        msg_type=msg_type,
        sequence_number=sequence_number,
        peer_id=peer_id,
        payload_length=len(payload),
        timestamp_delta=timestamp_delta_ms,
    )
    return header + payload


def decode_packet(
    raw_bytes: bytes,
    supported_versions: Iterable[int] | None = SUPPORTED_VERSIONS,
) -> Packet:
    """Validate and decode a complete P2P-CASP datagram into a typed Packet."""
    if not isinstance(raw_bytes, (bytes, bytearray, memoryview)):
        raise ProtocolError("packet must be bytes")
    raw_bytes = bytes(raw_bytes)

    if len(raw_bytes) < HEADER_SIZE:
        raise ProtocolError("packet is smaller than the header")
    if len(raw_bytes) > MAX_PACKET_SIZE:
        raise ProtocolError("packet exceeds maximum wire size")

    (protocol_id, version, msg_type_raw, sequence_number, peer_id,
     payload_length, timestamp_delta_ms) = _unpack_header(raw_bytes)

    if protocol_id != PROTO_ID:
        raise ProtocolError(f"unexpected protocol_id: {protocol_id:#04x}")
    if supported_versions is not None and version not in supported_versions:
        raise ProtocolError(f"unsupported version: {version}")
    try:
        msg_type = MessageType(msg_type_raw)
    except ValueError as exc:
        raise ProtocolError(f"unknown message_type: {msg_type_raw}") from exc
    if payload_length > MAX_PAYLOAD_SIZE:
        raise ProtocolError(
            f"declared payload length {payload_length} exceeds maximum {MAX_PAYLOAD_SIZE}"
        )

    payload = raw_bytes[HEADER_SIZE:]
    if len(payload) != payload_length:
        raise ProtocolError(
            f"payload length mismatch: expected {payload_length}, received {len(payload)}"
        )

    try:
        body = _BODY_DECODERS[msg_type](payload)
    except ProtocolError:
        raise
    except (ValueError, TypeError, struct.error) as exc:
        raise ProtocolError(f"invalid {msg_type.name} payload: {exc}") from exc

    return Packet(
        protocol_id=protocol_id,
        version=version,
        msg_type=msg_type,
        sequence_number=sequence_number,
        peer_id=peer_id,
        timestamp_delta_ms=timestamp_delta_ms,
        payload_length=payload_length,
        body=body,
    )
