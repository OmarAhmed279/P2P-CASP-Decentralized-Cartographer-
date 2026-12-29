# ctypes is no longer needed because timestamps use regular integers.
import struct
import time
from enum import IntEnum

# Shared packet format and bitmap helpers for the server and all clients.
#   Python fields -> pack_header() -> bytes -> UDP -> unpack_header() -> fields
PROTO_ID = 0x67
# The map is split into 256 pieces of 64 bytes each (16,384 bytes total).
CHUNK_SIZE = 64
NUM_CHUNKS = 256
BITMAP_SIZE = (NUM_CHUNKS + 7) // 8 

# CHUNK_DATA payload: [chunk_id 1 B][data 64 B][digest 8 B] = 73 bytes (struct instead of pickle)
CHUNK_DIGEST_SIZE = 8
CHUNK_DATA_FORMAT = f'!B{CHUNK_SIZE}s{CHUNK_DIGEST_SIZE}s'
CHUNK_DATA_SIZE = struct.calcsize(CHUNK_DATA_FORMAT)   # 73


def pack_chunk_data(chunk_id: int, data: bytes, digest: bytes) -> bytes:
    """Encode a CHUNK_DATA payload: chunk ID, 64 data bytes and the 8-byte digest."""
    return struct.pack(CHUNK_DATA_FORMAT, chunk_id, data, digest)


def unpack_chunk_data(payload: bytes):
    """Decode a CHUNK_DATA payload into (chunk_id, data, digest)."""
    if len(payload) != CHUNK_DATA_SIZE:
        raise ProtocolError(f"CHUNK_DATA must be {CHUNK_DATA_SIZE} bytes, got {len(payload)}")
    return struct.unpack(CHUNK_DATA_FORMAT, payload)
# Network byte order (!) keeps multi-byte fields consistent across machines.
# Header layout, in bytes
#   0        Protocol ID                 B  (1 byte)
#   1        Version | message type      B  (1 byte, 4 bits each)
#   2..3     Sequence number             H  (2 bytes)
#   4..5     Peer ID                     H  (2 bytes)
#   6..7     Payload length              H  (2 bytes)
#   8..11    Timestamp delta             i  (4 signed bytes)
#   [12-byte header][payload bytes]
HEADER_SIZE = 12
HEADER_FORMAT = '!BBHHHi' #TODO: maybe add flags if needed, if not this should be finished
MAX_PAYLOAD_SIZE = 1200  # The maximum size of a UDP packet is 65507 bytes, but we limit the payload to 1200 bytes to avoid fragmentation and ensure reliable delivery. This leaves room for the header and any additional protocol overhead.
#go to the PDF page 3 MTU limit to avoid fragmentation 

PROTOCOL_VERSION = 1
SUPPORTED_VERSIONS = frozenset({PROTOCOL_VERSION}) #this is a set of supported protocol versions, currently only version 1 is supported. Using a frozenset makes it immutable and hashable, which can be useful for performance and safety.


class ProtocolError(ValueError):
    """Raised when a datagram is not a valid P2P-CASP packet."""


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

def _wrap_i32(value: int) -> int:  # Wrap a value to fit in a signed 32-bit integer range (-2^31 to 2^31 - 1).
    return ((value + 0x80000000) & 0xFFFFFFFF) - 0x80000000  


def now_ms() -> int:
    """Current wall-clock time in milliseconds."""
    return time.time_ns() // 1_000_000


def pack_header(version, msg_type, sequence_number, peer_id, payload_length, timestamp_delta: int, protocol_id = PROTO_ID):  # TODO make it pack / unpack not exclusive to headers #changed timestamp_delta to int because it is now a regular integer instead of a ctypes.c_int32
    
    if not (0 <= version < 16):
        raise ValueError("Version must be between 0 and 15") # this checks if the version is a 4 bit number, since 4 bits can represent numbers from 0 to 15
    if not (0 <= msg_type < 16):
        raise ValueError("Message type must be between 0 and 15") # this checks if the message type is a 4 bit number, since 4 bits can represent numbers from 0 to 15
    if not (0 <= sequence_number < 65536):
        raise ValueError("Sequence number must be between 0 and 65535") # this checks if the sequence number is a 16 bit number, since 16 bits can represent numbers from 0 to 65535
    if not (0 <= peer_id < 65536):
        raise ValueError("Peer ID must be between 0 and 65535") 
    if not (0 <= payload_length <= MAX_PAYLOAD_SIZE):
        raise ValueError("Payload length must be between 0 and MAX_PAYLOAD_SIZE") 
    if not (0 <= protocol_id <= 255):
        raise ValueError("Protocol ID must be between 0 and 255") # checking the ID range to ensure it fits in a single byte

    version_message_type = (version << 4) + msg_type 
    if not isinstance(timestamp_delta, int) or isinstance(timestamp_delta, bool): 
        raise TypeError("Timestamp delta must be an integer")  # now that timestamp_delta is a regular integer, we check if it's an int and not a bool
    header_bytes = struct.pack(HEADER_FORMAT, protocol_id, version_message_type, sequence_number, peer_id, payload_length, _wrap_i32(timestamp_delta))  # added _wrap_i32 to ensure timestamp_delta fits in a signed 32-bit integer range
    return header_bytes

def unpack_header(raw_bytes):
    if len(raw_bytes) < HEADER_SIZE:
        raise ValueError("Packet is smaller than the header")
    
    protocol_id, version_message_type, sequence_number, peer_id, payload_length, timestamp_delta  = struct.unpack_from(HEADER_FORMAT, raw_bytes)  # unpackFROM doesnt give error and unpack according to the format without it needing to match the size
    version = version_message_type >> 4
    message_type = version_message_type & 0xF  # both are 4 bits so this code to get them out the 8 bit char the share
    return protocol_id, version, message_type, sequence_number, peer_id, payload_length, timestamp_delta

def pack_packet(
    version,
    msg_type,
    sequence_number,
    peer_id,
    payload=b'', # changed from payload: bytes to payload=b'' because the default value of payload should be an empty bytes object, not a bytes type
    timestamp=None, # changed from timestamp: int = None to timestamp=None because the default value of timestamp should be None, not an int
    protocol_id=PROTO_ID
):
    """Pack a complete packet containing a header and payload."""
    
    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")
    if timestamp is None:
        timestamp = now_ms()  
    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ValueError(f"Payload size exceeds maximum allowed ({MAX_PAYLOAD_SIZE} bytes)")
    # The length describes only the payload; the 12-byte header is separate.
    header = pack_header(
        version,
        msg_type,
        sequence_number,
        peer_id,
        len(payload),
        timestamp,
        protocol_id
    )
    if len(header) != HEADER_SIZE:
        raise ValueError(f"Header size mismatch: expected {HEADER_SIZE}, got {len(header)}")
    #   [header][payload] -> one complete packet
    return header + payload

# Validate a decoded header's identity, version, type, and length.
def validate_header(header, supported_versions=SUPPORTED_VERSIONS, expected_protocol_id=PROTO_ID): 
    """Validate a decoded header's identity, version, type, and length."""
    (protocol_id, version, message_type, sequence_number, peer_id,payload_length, timestamp_delta) = header

    if protocol_id != expected_protocol_id:
        raise ProtocolError(f"unexpected protocol_id: {protocol_id:#04x}")
    if supported_versions is not None and version not in supported_versions:
        raise ProtocolError(f"unsupported version: {version}")

    try:
        MessageType(message_type)
    except ValueError as exc:
        raise ProtocolError(f"unknown message_type: {message_type}") from exc

    if not 0 <= payload_length <= MAX_PAYLOAD_SIZE:
        raise ProtocolError(
            f"payload length {payload_length} exceeds maximum {MAX_PAYLOAD_SIZE}"
        )
    return header


def unpack_packet(raw_bytes, supported_versions=SUPPORTED_VERSIONS, expected_protocol_id=PROTO_ID):
    """Unpack and validate a complete packet into its header and payload."""

    if len(raw_bytes) < HEADER_SIZE:
        raise ProtocolError("Packet is smaller than the header")

    # Split the packet at byte 12, then validate the header and payload size.
    header = unpack_header(raw_bytes)
    validate_header(
        header,
        supported_versions=supported_versions,
        expected_protocol_id=expected_protocol_id,
    )

    payload_length = header[5]  # fixed from header[4] to [5] because payload_length is the 6th element in the header tuple
    payload = raw_bytes[HEADER_SIZE:]
    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ProtocolError(
            f"Payload size exceeds maximum allowed ({MAX_PAYLOAD_SIZE} bytes)"
        )

    if len(payload) != payload_length:
        raise ProtocolError(
            f"Payload length mismatch: expected {payload_length}, "
            f"received {len(payload)}"
        )

    return header, payload

def _validate_chunk_id(chunk: int) -> None:
    # Valid map chunk IDs run from 0 through 255.
    if not isinstance(chunk, int) or isinstance(chunk, bool):
        raise TypeError("chunk must be an integer")
    if not 0 <= chunk < NUM_CHUNKS:
        raise ValueError("Invalid chunk ID")


def has(bm: int, chunk: int) -> bool:
    # Shift the chunk's bit to position 0, then read it with & 1.
    # Example: bitmap 1011, chunk 2 -> (1011 >> 2) & 1 = 0 (missing).

    _validate_chunk_id(chunk)
    return bool((bm >> chunk) & 1)

def set_bit(bm: int, chunk: int) -> int:
    # OR a one-bit mask into the bitmap. The caller stores the returned int.
    # Example: bitmap 1011 | mask 0100 = 1111 (chunk 2 is now present).
    _validate_chunk_id(chunk)
    return bm | (1 << chunk)


def pack_bitmap(bitmap: int) -> bytes:
    """Encode the chunk bitmap as a fixed-width, big-endian byte sequence."""
    if not isinstance(bitmap, int) or isinstance(bitmap, bool):
        raise TypeError("bitmap must be an integer")
    if not 0 <= bitmap < (1 << NUM_CHUNKS):
        raise ValueError(f"bitmap must fit in {NUM_CHUNKS} bits")
    return bitmap.to_bytes(BITMAP_SIZE, byteorder="big")


def unpack_bitmap(raw_bytes: bytes) -> int:
    """Decode a fixed-width, big-endian chunk bitmap."""
    if not isinstance(raw_bytes, bytes):
        raise TypeError("bitmap payload must be bytes")
    if len(raw_bytes) != BITMAP_SIZE:
        raise ValueError(f"bitmap payload must be exactly {BITMAP_SIZE} bytes")
    return int.from_bytes(raw_bytes, byteorder="big")


def delta(srvr_time: int) -> int:  # made delta function take an int instead of a ctypes.c_int32 because timestamps are now regular integers
    # Convert the current time to milliseconds and subtract the supplied
    # reference. Both values are wrapped to signed 32-bit integers.
    curr_time = now_ms()
    return _wrap_i32(curr_time - srvr_time) # _wrap_i32 ensures the result fits in a signed 32-bit integer range

VERBOSE = False   # True = print everything, False = quiet (for timing runs)

def log(*args, **kwargs):
    if VERBOSE:
        print(*args, **kwargs)
        
        
        
# tc qdisc show dev lo 
# python3 metrics.py
# python3 metrics.py --kill-client 2 --kill-at 0.5
# python3 metrics.py --client-base-port 9001 --impaired 1,2 --sim-delay 100 --sim-jitter 20
# sudo tc qdisc replace dev lo root netem loss 5%
# python3 metrics.py --scenario loss5
# sudo tc qdisc del dev lo root