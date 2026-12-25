from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Callable, Iterable


# ctypes is no longer needed because timestamps use regular integers.
# Shared packet format and bitmap helpers for the server and all clients.
#   Python fields -> pack_header() -> bytes -> UDP -> unpack_header() -> fields
# Solution 2: protocol.py now owns BOTH the header and each message's typed payload:
#   typed body -> encode_packet() -> bytes -> UDP -> decode_packet() -> Packet
#
# Network byte order (!) keeps multi-byte fields consistent across machines.
# Header layout, in bytes
#   0        Protocol ID                 B  (1 byte)
#   1        Version | message type      B  (1 byte, 4 bits each)
#   2..3     Sequence number             H  (2 bytes)
#   4..5     Peer ID                     H  (2 bytes)
#   6..7     Payload length              H  (2 bytes)
#   8..11    Timestamp delta             i  (4 signed bytes)
#   [12-byte header][payload bytes]
PROTO_ID = 0x67
PROTOCOL_VERSION = 1
SUPPORTED_VERSIONS = frozenset({PROTOCOL_VERSION}) #this is a set of supported protocol versions, currently only version 1 is supported. Using a frozenset makes it immutable and hashable, which can be useful for performance and safety.

HEADER_FORMAT = '!BBHHHi' #TODO: maybe add flags if needed, if not this should be finished
# Solution 2: one compiled struct is the source of truth for both packing and size.
HEADER = struct.Struct(HEADER_FORMAT)
HEADER_SIZE = HEADER.size  # replaces the old hardcoded 12
# PDF requires the custom UDP header to be at most 16 bytes.
assert HEADER_SIZE == 12 and HEADER_SIZE <= 16

# The map is split into 256 pieces of 64 bytes each (16,384 bytes total).
# Map: 64 x 64 cells, 64 bytes per chunk, 256 chunks total (16,384 bytes).
CHUNK_SIZE = 64
NUM_CHUNKS = 256
BITMAP_SIZE = (NUM_CHUNKS + 7) // 8          # 32 bytes
MANIFEST_SIZE = 32                           # raw SHA-256 digest

# PDF page 3: maximum application payload is 1200 bytes to avoid IP fragmentation.
MAX_PAYLOAD_SIZE = 1200  # The maximum size of a UDP packet is 65507 bytes, but we limit the payload to 1200 bytes to avoid fragmentation and ensure reliable delivery. This leaves room for the header and any additional protocol overhead.
# The length describes only the payload; the 12-byte header is separate.
#go to the PDF page 3 MTU limit to avoid fragmentation
# Solution 2 addition: a full datagram is header + payload; all recvfrom buffers use this size.
MAX_PACKET_SIZE = HEADER_SIZE + MAX_PAYLOAD_SIZE  # 1212 bytes on wire

# Fixed payload formats (network byte order / big-endian).
# Solution 2 replaces pickle payloads with these explicit struct schemas.
CHUNK_REQ_FORMAT = "!H"          # uint16 chunk_id
CHUNK_DATA_FORMAT = "!H64s"      # uint16 chunk_id + exactly 64 bytes of chunk data
PEER_RECORD_FORMAT = "!H4sH32sB" # peer_id, IPv4 bytes, port, 32-byte bitmap, done flag
PEER_LIST_HEADER_FORMAT = "!H"   # uint16 peer count, followed by fixed-size records
ACK_FORMAT = "!?"                # one byte bool
ERROR_FORMAT = "!B"              # uint8 error code

# Sizes are calculated with struct.calcsize so code and docs cannot drift apart.
CHUNK_REQ_SIZE = struct.calcsize(CHUNK_REQ_FORMAT)        # 2
CHUNK_DATA_SIZE = struct.calcsize(CHUNK_DATA_FORMAT)      # 66
PEER_RECORD_SIZE = struct.calcsize(PEER_RECORD_FORMAT)    # 41
# PEER_LIST starts with a 2-byte count; each record costs 41 bytes.
# 2 + 29 * 41 = 1191 payload bytes, so 29 is the maximum that fits the 1200-byte payload limit.
MAX_PEERS_IN_LIST = (MAX_PAYLOAD_SIZE - 2) // PEER_RECORD_SIZE  # 29


class ProtocolError(ValueError):
    """Raised when a packet or message body does not follow the P2P-CASP wire format."""


# Numeric message codes carried in the low four bits of the second byte.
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
    # Solution 2 addition: PEER_LIST is only the full registry now; this separate
    # type carries one PeerRecord so the two payload schemas cannot be confused.
    PEER_UPDATE = 11      # single PeerRecord update (distinct from full PEER_LIST registry)


# Solution 2 addition: typed wire objects replace pickle.loads()/pickle.dumps().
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
    # Wrap a value to fit in a signed 32-bit integer range (-2^31 to 2^31 - 1).
    # Solution 2 keeps plain Python int fields and wraps only at the struct boundary.
    return ((value + 0x80000000) & 0xFFFFFFFF) - 0x80000000


# Solution 2 addition: one shared integer validator replaces the repeated checks.
# It also rejects bool (a subclass of int) so True/False cannot sneak in as 0/1.
def _require_int(name: str, value: Any, low: int, high: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ProtocolError(f"{name} must be an integer")
    if not low <= value <= high:
        raise ProtocolError(f"{name} must be between {low} and {high}")
    return value


# Solution 2: replaces the old delta(srvr_time) helper.
# made delta function take an int instead of a ctypes.c_int32 because timestamps are now regular integers
# Convert the current time to milliseconds and subtract the supplied
# reference. Both values are wrapped to signed 32-bit integers.
# _wrap_i32 ensures the result fits in a signed 32-bit integer range
# The old client kept server_time = -1 forever, so delta(-1) produced wrapped
# epoch garbage. Now timestamps are milliseconds since this process started,
# using a monotonic clock so wall-clock changes cannot corrupt them.
_SESSION_START_MS = time.monotonic_ns() // 1_000_000


def session_ms() -> int:
    """Milliseconds elapsed since this process started, wrapped to int32."""
    # Convert the current monotonic time to milliseconds and subtract this
    # process's reference point. Both values are wrapped to signed 32-bit integers.
    # _wrap_i32 ensures the result fits in a signed 32-bit integer range.
    return _wrap_i32(time.monotonic_ns() // 1_000_000 - _SESSION_START_MS)


def now_ms() -> int:
    """Current wall-clock Unix time in milliseconds (for logging only)."""
    return time.time_ns() // 1_000_000


def _validate_chunk_id(chunk: int) -> None:
    # Valid map chunk IDs run from 0 through 255.
    _require_int("chunk", chunk, 0, NUM_CHUNKS - 1)


# Solution 2 addition: bm must fit in 256 bits, not just the chunk index.
# Main's old helpers only checked chunk; malformed bitmaps could now arrive from
# untrusted wire bytes, so the bitmap itself is validated too.
def _validate_bitmap(bitmap: int) -> None:
    if not isinstance(bitmap, int) or isinstance(bitmap, bool):
        raise ProtocolError("bitmap must be an integer")
    if not 0 <= bitmap < (1 << NUM_CHUNKS):
        raise ProtocolError(f"bitmap must fit in {NUM_CHUNKS} bits")


def has(bm: int, chunk: int) -> bool:
    """Return True if chunk's bit is set in bm."""
    _validate_bitmap(bm)
    _validate_chunk_id(chunk)
    # Shift the chunk's bit to position 0, then read it with & 1.
    # Example: bitmap 1011, chunk 2 -> (1011 >> 2) & 1 = 0 (missing).
    return bool((bm >> chunk) & 1)


def set_bit(bm: int, chunk: int) -> int:
    """Return bm with chunk's bit set."""
    _validate_bitmap(bm)
    _validate_chunk_id(chunk)
    # OR a one-bit mask into the bitmap. The caller stores the returned int.
    # Example: bitmap 1011 | mask 0100 = 1111 (chunk 2 is now present).
    return bm | (1 << chunk)


def pack_bitmap(bitmap: int) -> bytes:
    """Encode a 256-bit chunk bitmap as exactly 32 big-endian bytes."""
    # PDF bitfield rule: most-significant bit first, 32 bytes total.
    _validate_bitmap(bitmap)
    return bitmap.to_bytes(BITMAP_SIZE, byteorder="big")


def unpack_bitmap(raw_bytes: bytes) -> int:
    """Decode a 32-byte big-endian chunk bitmap into an int."""
    # Solution 2 addition: reject truncated, oversized, or non-bytes bodies.
    if not isinstance(raw_bytes, (bytes, bytearray, memoryview)):
        raise ProtocolError("bitmap payload must be bytes")
    raw_bytes = bytes(raw_bytes)
    if len(raw_bytes) != BITMAP_SIZE:
        raise ProtocolError(f"bitmap payload must be exactly {BITMAP_SIZE} bytes")
    return int.from_bytes(raw_bytes, byteorder="big")


# ---------------------------------------------------------------------------
# Per-message body codecs
# ---------------------------------------------------------------------------

# Empty-body messages: JOIN, PEER_HEARTBEAT, HEARTBEAT_ACK, LEAVE.
# Solution 2 encodes them as zero payload bytes and rejects a non-None body.
def _encode_empty(body: Any) -> bytes:
    if body is not None:
        raise ProtocolError("this message type must have an empty body")
    return b""


def _decode_empty(body: bytes) -> None:
    if body:
        raise ProtocolError("this message type must have an empty body")


# CHUNK_REQ payload: 2-byte big-endian chunk id (0..255).
def encode_chunk_req(chunk_id: int) -> bytes:
    _validate_chunk_id(chunk_id)
    return struct.pack(CHUNK_REQ_FORMAT, chunk_id)


def decode_chunk_req(body: bytes) -> int:
    if len(body) != CHUNK_REQ_SIZE:
        raise ProtocolError(f"CHUNK_REQ body must be exactly {CHUNK_REQ_SIZE} bytes")
    chunk_id, = struct.unpack(CHUNK_REQ_FORMAT, body)
    _validate_chunk_id(chunk_id)
    return chunk_id


# CHUNK_DATA payload: 2-byte chunk id + 64 raw chunk bytes = 66 bytes.
# Replaces the old pickle.dumps((chunk, payload)) body.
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


# MAP_COMPLETE payload: raw 32-byte SHA-256 manifest digest.
# Main sent a hex string through pickle; the wire body is now the raw digest.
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


# COMPLETE_ACK payload: exactly one boolean byte, 0 = rejected, 1 = accepted.
def encode_ack(ok: bool) -> bytes:
    if not isinstance(ok, bool):
        raise ProtocolError("COMPLETE_ACK body must be a bool")
    return struct.pack(ACK_FORMAT, ok)


def decode_ack(body: bytes) -> bool:
    if len(body) != struct.calcsize(ACK_FORMAT):
        raise ProtocolError("COMPLETE_ACK body must be exactly 1 byte")
    # Solution 2 hardening: struct '?' treats any non-zero byte as True; the
    # P2P-CASP schema only allows 0 or 1, so reject invalid boolean encodings.
    if body[0] not in (0, 1):
        raise ProtocolError("COMPLETE_ACK body must be 0 or 1")
    return bool(body[0])


# ERROR payload: one unsigned error code byte (0..255).
def encode_error(code: int) -> bytes:
    _require_int("error code", code, 0, 255)
    return struct.pack(ERROR_FORMAT, code)


def decode_error(body: bytes) -> int:
    if len(body) != struct.calcsize(ERROR_FORMAT):
        raise ProtocolError("ERROR body must be exactly 1 byte")
    code, = struct.unpack(ERROR_FORMAT, body)
    return code


# Solution 2 addition: PEER_UPDATE and PEER_LIST share one fixed PeerRecord codec.
# PeerRecord layout: id(2) + IPv4(4) + port(2) + bitmap(32) + done(1) = 41 bytes.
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
        # inet_aton converts dotted IPv4 text to exactly 4 wire bytes.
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
    # Only 0/1 are legal on the wire, so reject other byte values.
    if done_flag not in (0, 1):
        raise ProtocolError("peer done flag must be 0 or 1")
    return PeerRecord(
        peer_id=peer_id,
        # inet_ntoa turns the 4 wire bytes back into dotted IPv4 text.
        ip=socket.inet_ntoa(ip_bytes),
        port=port,
        bitmap=unpack_bitmap(bitmap_bytes),
        done=bool(done_flag),
    )


# PEER_LIST payload: 2-byte count followed by count 41-byte PeerRecord entries.
def encode_peer_list(records: Iterable[PeerRecord]) -> bytes:
    # Reject raw bytes/strings because they are iterable but not PeerRecords.
    if isinstance(records, (bytes, bytearray, str)):
        raise ProtocolError("PEER_LIST body must be an iterable of PeerRecord")
    try:
        records = list(records)
    except TypeError as exc:
        raise ProtocolError("PEER_LIST body must be an iterable of PeerRecord") from exc
    # Respect the 1200-byte payload limit: at most 29 peer records fit.
    if len(records) > MAX_PEERS_IN_LIST:
        raise ProtocolError(
            f"PEER_LIST can contain at most {MAX_PEERS_IN_LIST} peers in one packet"
        )
    seen_ids = set()
    encoded_records = []
    for rec in records:
        _validate_peer_record(rec)
        # Duplicate IDs would make the client dictionary silently drop a peer.
        if rec.peer_id in seen_ids:
            raise ProtocolError(f"duplicate peer_id in PEER_LIST: {rec.peer_id}")
        seen_ids.add(rec.peer_id)
        encoded_records.append(encode_peer_record(rec))
    return struct.pack(PEER_LIST_HEADER_FORMAT, len(records)) + b"".join(encoded_records)


def decode_peer_list(body: bytes) -> list[PeerRecord]:
    if len(body) < 2:
        raise ProtocolError("PEER_LIST body is too short")
    count, = struct.unpack_from(PEER_LIST_HEADER_FORMAT, body)
    # Check the count before trusting it to size the expected body.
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

# TODO make it pack / unpack not exclusive to headers #changed timestamp_delta to int because it is now a regular integer instead of a ctypes.c_int32
# Solution 2 fulfills the TODO at packet level: encode_packet()/decode_packet()
# now own both header and typed body; the two helpers below stay private.
def _pack_header(
    version: int,
    msg_type: MessageType,
    sequence_number: int,
    peer_id: int,
    payload_length: int,
    timestamp_delta: int,
) -> bytes:
    # this checks if the version is a 4 bit number, since 4 bits can represent numbers from 0 to 15
    version = _require_int("version", version, 0, 15)
    if version not in SUPPORTED_VERSIONS:
        raise ProtocolError(f"unsupported version: {version}")
    # this checks if the message type is a 4 bit number, since 4 bits can represent numbers from 0 to 15
    # MessageType is an IntEnum whose values are all <= 11, so this check enforces the 4-bit limit.
    if not isinstance(msg_type, MessageType):
        raise ProtocolError("msg_type must be a MessageType")
    # now that timestamp_delta is a regular integer, we check if it's an int and not a bool
    if not isinstance(timestamp_delta, int) or isinstance(timestamp_delta, bool):
        raise ProtocolError("timestamp_delta must be an integer")

    _require_int("sequence_number", sequence_number, 0, 0xFFFF)
    _require_int("peer_id", peer_id, 0, 0xFFFF)
    _require_int("payload_length", payload_length, 0, MAX_PAYLOAD_SIZE)

    # The second header byte shares the 4-bit version and 4-bit message type.
    version_message_type = (version << 4) | int(msg_type)
    return HEADER.pack(
        PROTO_ID,  # checking the ID range to ensure it fits in a single byte (constant 0x67 in _pack_header and decode_packet)
        version_message_type,
        sequence_number,
        peer_id,
        payload_length,
        # added _wrap_i32 to ensure timestamp_delta fits in a signed 32-bit integer range
        _wrap_i32(timestamp_delta),
    )


def _unpack_header(raw_bytes: bytes) -> tuple[int, int, int, int, int, int, int]:
    if len(raw_bytes) < HEADER_SIZE:
        raise ProtocolError("packet is smaller than the header")
    # unpackFROM doesnt give error and unpack according to the format without it needing to match the size
    (protocol_id, version_message_type, sequence_number, peer_id,
     payload_length, timestamp_delta) = HEADER.unpack_from(raw_bytes)
    version = version_message_type >> 4
    # both are 4 bits so this code to get them out the 8 bit char the share
    message_type = version_message_type & 0x0F
    # payload_length is the 6th element (tuple index 5), not index 4.
    # fixed from header[4] to [5] because payload_length is the 6th element in the header tuple
    return (
        protocol_id,
        version,
        message_type,
        sequence_number,
        peer_id,
        payload_length,
        timestamp_delta,
    )


# Solution 2: one encoder/decoder per MessageType. Callers pass a typed body;
# these tables make protocol.py the single owner of every wire payload schema.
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
    # changed from payload: bytes to payload=b'' because the default value of payload should be an empty bytes object, not a bytes type
    # Solution 2 change: callers now supply a typed body (None = empty body);
    # encode_packet() builds payload bytes itself so no caller passes payload.
    body: Any = None,
    sequence_number: int = 0,
    # changed from timestamp: int = None to timestamp=None because the default value of timestamp should be None, not an int
    # None still means "use session_ms() now" when encode_packet() packs the header.
    timestamp_delta_ms: int | None = None,
) -> bytes:
    """Encode a complete, self-consistent P2P-CASP packet.

    The caller supplies a typed body (see _BODY_ENCODERS); protocol.py computes
    the header, payload length, and body bytes so they cannot disagree.
    """
    # Accept int codes for convenience, but normalize to MessageType so both
    # encoder and decoder use the same enum and reject unknown types.
    try:
        msg_type = MessageType(msg_type)
    except ValueError as exc:
        raise ProtocolError(f"unknown message_type: {msg_type!r}") from exc

    if timestamp_delta_ms is None:
        timestamp_delta_ms = session_ms()

    # Encode the typed body first; the resulting byte count fills Payload_Length.
    try:
        payload = _BODY_ENCODERS[msg_type](body)
    except ProtocolError:
        raise
    except (ValueError, TypeError, struct.error) as exc:
        raise ProtocolError(f"invalid {msg_type.name} body: {exc}") from exc

    # Enforce the PDF's 1200-byte application payload ceiling before packing.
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
    # Old helper comment kept for history:
    #   [header][payload] -> one complete packet
    return header + payload


def decode_packet(
    raw_bytes: bytes,
    supported_versions: Iterable[int] | None = SUPPORTED_VERSIONS,
) -> Packet:
    """Validate and decode a complete P2P-CASP datagram into a typed Packet."""
    if not isinstance(raw_bytes, (bytes, bytearray, memoryview)):
        raise ProtocolError("packet must be bytes")
    raw_bytes = bytes(raw_bytes)

    # Validate minimum/maximum datagram size before reading any header field.
    if len(raw_bytes) < HEADER_SIZE:
        raise ProtocolError("packet is smaller than the header")
    if len(raw_bytes) > MAX_PACKET_SIZE:
        raise ProtocolError("packet exceeds maximum wire size")

    # Validate a decoded header's identity, version, type, and length.
    (protocol_id, version, msg_type_raw, sequence_number, peer_id,
     payload_length, timestamp_delta_ms) = _unpack_header(raw_bytes)

    if protocol_id != PROTO_ID:
        # checking the ID range to ensure it fits in a single byte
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

    # Split the packet at byte 12, then validate the header and payload size.
    payload = raw_bytes[HEADER_SIZE:]
    # Packet_Length must describe the payload exactly; reject truncation/trailing bytes.
    if len(payload) != payload_length:
        raise ProtocolError(
            f"payload length mismatch: expected {payload_length}, received {len(payload)}"
        )

    # Decode the body with the schema registered for this message type.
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
