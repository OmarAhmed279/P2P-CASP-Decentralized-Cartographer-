import struct
import unittest

import protocol


def make_peer(peer_id: int = 1, bitmap: int = 0, done: bool = False) -> protocol.PeerRecord:
    return protocol.PeerRecord(
        peer_id=peer_id,
        ip="127.0.0.1",
        port=8000 + peer_id,
        bitmap=bitmap,
        done=done,
    )


class ProtocolTests(unittest.TestCase):
    # Solution 2 checks: header stays <= 16 bytes and is derived from struct.
    def test_header_is_12_bytes_and_within_pdf_limit(self):
        self.assertEqual(protocol.HEADER_SIZE, 12)
        self.assertLessEqual(protocol.HEADER_SIZE, 16)
        self.assertEqual(protocol.HEADER.size, 12)
        self.assertEqual(protocol.MAX_PACKET_SIZE, protocol.HEADER_SIZE + protocol.MAX_PAYLOAD_SIZE)

    # Solution 2 header codec check: verify exact byte offsets and network order.
    def test_header_field_layout_and_struct_format(self):
        raw = protocol.encode_packet(
            protocol.MessageType.CHUNK_REQ,
            peer_id=0x1234,
            sequence_number=0xABCD,
            body=7,
            timestamp_delta_ms=-5,
        )
        self.assertEqual(raw[0], protocol.PROTO_ID)
        self.assertEqual(raw[1], (protocol.PROTOCOL_VERSION << 4) | protocol.MessageType.CHUNK_REQ)
        seq, peer_id, payload_length = struct.unpack_from("!HHH", raw, 2)
        self.assertEqual((seq, peer_id, payload_length), (0xABCD, 0x1234, 2))
        self.assertEqual(struct.unpack_from("!i", raw, 8)[0], -5)
        self.assertEqual(len(raw), protocol.HEADER_SIZE + 2)

    # Solution 2 regression: timestamps are plain signed int32 session deltas.
    def test_default_timestamp_is_signed_int32(self):
        pkt = protocol.decode_packet(
            protocol.encode_packet(protocol.MessageType.JOIN, peer_id=0)
        )
        self.assertIsInstance(pkt.timestamp_delta_ms, int)
        self.assertGreaterEqual(pkt.timestamp_delta_ms, -(1 << 31))
        self.assertLessEqual(pkt.timestamp_delta_ms, (1 << 31) - 1)

    # Negative deltas must round-trip instead of failing struct packing.
    def test_explicit_timestamp_round_trips_negative_and_positive(self):
        for ts in (-1, -5, 0, 123456):
            pkt = protocol.decode_packet(
                protocol.encode_packet(
                    protocol.MessageType.JOIN, peer_id=0, timestamp_delta_ms=ts
                )
            )
            self.assertEqual(pkt.timestamp_delta_ms, ts)

    # Solution 2: empty-body messages serialize as zero payload bytes.
    def test_empty_body_messages_round_trip(self):
        for msg_type in (
            protocol.MessageType.JOIN,
            protocol.MessageType.PEER_HEARTBEAT,
            protocol.MessageType.HEARTBEAT_ACK,
            protocol.MessageType.LEAVE,
        ):
            raw = protocol.encode_packet(msg_type, peer_id=3, sequence_number=9)
            pkt = protocol.decode_packet(raw)
            self.assertEqual(pkt.msg_type, msg_type)
            self.assertEqual(pkt.peer_id, 3)
            self.assertEqual(pkt.sequence_number, 9)
            self.assertEqual(pkt.payload_length, 0)
            self.assertIsNone(pkt.body)

    # Solution 2: CHUNK_REQ body is exactly 2 bytes and chunk_id must be 0..255.
    def test_chunk_req_round_trip_and_limits(self):
        for chunk_id in (0, 1, 255):
            pkt = protocol.decode_packet(
                protocol.encode_packet(
                    protocol.MessageType.CHUNK_REQ, peer_id=1, body=chunk_id
                )
            )
            self.assertEqual(pkt.body, chunk_id)
            self.assertEqual(pkt.payload_length, protocol.CHUNK_REQ_SIZE)

        for bad in (-1, 256, True, "1"):
            with self.assertRaises(protocol.ProtocolError):
                protocol.encode_packet(
                    protocol.MessageType.CHUNK_REQ, peer_id=1, body=bad
                )

    # Solution 2: CHUNK_DATA body = 2-byte id + 64-byte chunk = 66 bytes.
    def test_chunk_data_round_trip_and_size(self):
        chunk = bytes(range(protocol.CHUNK_SIZE))
        raw = protocol.encode_packet(
            protocol.MessageType.CHUNK_DATA,
            peer_id=2,
            body=protocol.ChunkData(255, chunk),
        )
        self.assertEqual(len(raw), protocol.HEADER_SIZE + 66)
        pkt = protocol.decode_packet(raw)
        self.assertEqual(pkt.body, protocol.ChunkData(255, chunk))
        self.assertEqual(pkt.payload_length, protocol.CHUNK_DATA_SIZE)

    # Malformed chunk bodies (wrong size or non-bytes data) must be rejected.
    def test_chunk_data_rejects_bad_types_and_lengths(self):
        with self.assertRaises(protocol.ProtocolError):
            protocol.encode_packet(
                protocol.MessageType.CHUNK_DATA,
                peer_id=2,
                body=(1, b"x" * 64),
            )
        for data in (b"x" * 63, b"x" * 65, "x" * 64):
            with self.assertRaises(protocol.ProtocolError):
                protocol.encode_packet(
                    protocol.MessageType.CHUNK_DATA,
                    peer_id=2,
                    body=protocol.ChunkData(1, data),
                )

    # Solution 2: CHUNK_BITMAP body is exactly 32 big-endian bytes (256 bits).
    def test_chunk_bitmap_round_trip(self):
        for bitmap in (0, 1, (1 << 255), (1 << 0) | (1 << 7) | (1 << 128) | (1 << 255)):
            raw = protocol.encode_packet(
                protocol.MessageType.CHUNK_BITMAP, peer_id=1, body=bitmap
            )
            pkt = protocol.decode_packet(raw)
            self.assertEqual(pkt.body, bitmap)
            self.assertEqual(pkt.payload_length, 32)

    # MAP_COMPLETE body is a raw 32-byte digest; COMPLETE_ACK body is a bool byte.
    def test_manifest_and_ack_round_trip(self):
        digest = bytes(range(32))
        pkt = protocol.decode_packet(
            protocol.encode_packet(
                protocol.MessageType.MAP_COMPLETE, peer_id=1, body=digest
            )
        )
        self.assertEqual(pkt.body, digest)
        self.assertEqual(pkt.payload_length, 32)

        for value in (True, False):
            pkt = protocol.decode_packet(
                protocol.encode_packet(
                    protocol.MessageType.COMPLETE_ACK, peer_id=0, body=value
                )
            )
            self.assertIs(pkt.body, value)
            self.assertEqual(pkt.payload_length, 1)

    # ERROR body is one unsigned byte (0..255).
    def test_error_round_trip(self):
        pkt = protocol.decode_packet(
            protocol.encode_packet(protocol.MessageType.ERROR, peer_id=1, body=255)
        )
        self.assertEqual(pkt.body, 255)
        self.assertEqual(pkt.payload_length, 1)

    # Solution 2: PEER_UPDATE and PEER_LIST share the 41-byte PeerRecord codec.
    def test_peer_record_and_peer_update_round_trip(self):
        record = protocol.PeerRecord(
            peer_id=7,
            ip="192.168.1.20",
            port=9000,
            bitmap=(1 << 0) | (1 << 255),
            done=True,
        )
        raw = protocol.encode_packet(
            protocol.MessageType.PEER_UPDATE, peer_id=0, body=record
        )
        self.assertEqual(len(raw), protocol.HEADER_SIZE + 41)
        pkt = protocol.decode_packet(raw)
        self.assertEqual(pkt.body, record)
        self.assertEqual(pkt.payload_length, protocol.PEER_RECORD_SIZE)

    # PEER_LIST = 2-byte count + records; 29 records fit, 30 exceed 1200 bytes.
    def test_peer_list_round_trip_and_mtu_limit(self):
        for count in (0, 1, 4, protocol.MAX_PEERS_IN_LIST):
            records = [make_peer(i + 1, bitmap=1 << i) for i in range(count)]
            raw = protocol.encode_packet(
                protocol.MessageType.PEER_LIST, peer_id=0, body=records
            )
            self.assertLessEqual(len(raw), protocol.MAX_PACKET_SIZE)
            pkt = protocol.decode_packet(raw)
            self.assertEqual(pkt.body, records)
            self.assertEqual(pkt.payload_length, 2 + count * 41)

        records = [make_peer(i + 1) for i in range(protocol.MAX_PEERS_IN_LIST + 1)]
        with self.assertRaises(protocol.ProtocolError):
            protocol.encode_packet(
                protocol.MessageType.PEER_LIST, peer_id=0, body=records
            )

    # Duplicate peer IDs and invalid record fields must raise ProtocolError.
    def test_peer_list_rejects_duplicates_and_bad_records(self):
        with self.assertRaises(protocol.ProtocolError):
            protocol.encode_packet(
                protocol.MessageType.PEER_LIST,
                peer_id=0,
                body=[make_peer(1), make_peer(1)],
            )
        bad_records = [
            protocol.PeerRecord(1, "not-an-ip", 8000, 0, False),
            protocol.PeerRecord(1, "127.0.0.1", 0, 0, False),
            protocol.PeerRecord(1, "127.0.0.1", 65536, 0, False),
            protocol.PeerRecord(1, "127.0.0.1", 8000, -1, False),
            protocol.PeerRecord(1, "127.0.0.1", 8000, 1 << 256, False),
            protocol.PeerRecord(1, "127.0.0.1", 8000, 0, 1),
            protocol.PeerRecord(-1, "127.0.0.1", 8000, 0, False),
        ]
        for rec in bad_records:
            with self.subTest(rec=rec):
                with self.assertRaises(protocol.ProtocolError):
                    protocol.encode_packet(
                        protocol.MessageType.PEER_UPDATE, peer_id=0, body=rec
                    )

    # Minimum datagram is a header; anything larger than 1212 bytes is invalid.
    def test_decode_rejects_short_and_oversized_packets(self):
        with self.assertRaises(protocol.ProtocolError):
            protocol.decode_packet(b"\x00" * (protocol.HEADER_SIZE - 1))
        with self.assertRaises(protocol.ProtocolError):
            protocol.decode_packet(b"\x00" * (protocol.MAX_PACKET_SIZE + 1))

    # First header byte must equal PROTO_ID (0x67).
    def test_decode_rejects_wrong_protocol_id(self):
        raw = protocol.HEADER.pack(0x68, (1 << 4) | 0, 0, 0, 0, 0)
        with self.assertRaises(protocol.ProtocolError):
            protocol.decode_packet(raw)

    # Version nibble must be in the supported version set.
    def test_decode_rejects_unsupported_version(self):
        raw = protocol.HEADER.pack(protocol.PROTO_ID, (2 << 4) | 0, 0, 0, 0, 0)
        with self.assertRaises(protocol.ProtocolError):
            protocol.decode_packet(raw)
        pkt = protocol.decode_packet(raw, supported_versions={1, 2})
        self.assertEqual(pkt.version, 2)

    # High nibble 15 is reserved/unknown and must be dropped.
    def test_decode_rejects_unknown_message_type(self):
        raw = protocol.HEADER.pack(protocol.PROTO_ID, (1 << 4) | 15, 0, 0, 0, 0)
        with self.assertRaises(protocol.ProtocolError):
            protocol.decode_packet(raw)

    # Header Payload_Length must exactly match actual bytes after the header.
    def test_decode_rejects_payload_length_mismatch(self):
        raw = protocol.encode_packet(
            protocol.MessageType.CHUNK_REQ, peer_id=1, body=5
        )
        with self.assertRaises(protocol.ProtocolError):
            protocol.decode_packet(raw + b"\x00")
        with self.assertRaises(protocol.ProtocolError):
            protocol.decode_packet(raw[:-1])

    # Declared payload length above the 1200-byte MTU must be rejected.
    # (Old comment kept for history.)
    # Forge a header claiming a valid length but append an oversized payload.
    # Solution 2 rejects the oversized declared length before reading any body bytes.
    def test_decode_rejects_declared_payload_over_mtu(self):
        raw = protocol.HEADER.pack(
            protocol.PROTO_ID,
            (1 << 4) | int(protocol.MessageType.CHUNK_REQ),
            0,
            1,
            protocol.MAX_PAYLOAD_SIZE + 1,
            0,
        )
        with self.assertRaises(protocol.ProtocolError):
            protocol.decode_packet(raw)

    # Every message type has a fixed body size; wrong lengths must not reach callers.
    def test_decode_rejects_bad_body_sizes_for_every_type(self):
        cases = [
            (protocol.MessageType.JOIN, b"\x00"),
            (protocol.MessageType.PEER_HEARTBEAT, b"\x00"),
            (protocol.MessageType.HEARTBEAT_ACK, b"\x00"),
            (protocol.MessageType.LEAVE, b"\x00"),
            (protocol.MessageType.ERROR, b""),
            (protocol.MessageType.ERROR, b"\x00\x00"),
            (protocol.MessageType.CHUNK_REQ, b"\x00"),
            (protocol.MessageType.CHUNK_REQ, b"\x00\x01\x02"),
            (protocol.MessageType.CHUNK_DATA, b"\x00" * 65),
            (protocol.MessageType.CHUNK_DATA, b"\x00" * 67),
            (protocol.MessageType.CHUNK_BITMAP, b"\x00" * 31),
            (protocol.MessageType.CHUNK_BITMAP, b"\x00" * 33),
            (protocol.MessageType.MAP_COMPLETE, b"\x00" * 31),
            (protocol.MessageType.MAP_COMPLETE, b"\x00" * 33),
            (protocol.MessageType.COMPLETE_ACK, b""),
            (protocol.MessageType.COMPLETE_ACK, b"\x00\x00"),
            (protocol.MessageType.PEER_UPDATE, b"\x00" * 40),
            (protocol.MessageType.PEER_UPDATE, b"\x00" * 42),
            (protocol.MessageType.PEER_LIST, b"\x00" * 2 + b"\x00" * 41),
        ]
        for msg_type, body in cases:
            raw = protocol.HEADER.pack(
                protocol.PROTO_ID,
                (protocol.PROTOCOL_VERSION << 4) | int(msg_type),
                0,
                1,
                len(body),
                0,
            ) + body
            with self.subTest(msg_type=msg_type, length=len(body)):
                with self.assertRaises(protocol.ProtocolError):
                    protocol.decode_packet(raw)

    # Body values (not just lengths) are validated during decode.
    def test_decode_rejects_invalid_body_values(self):
        # CHUNK_REQ body encodes chunk_id 999 -> out of range.
        raw = protocol.HEADER.pack(
            protocol.PROTO_ID,
            (1 << 4) | int(protocol.MessageType.CHUNK_REQ),
            0,
            1,
            2,
            0,
        ) + struct.pack("!H", 999)
        with self.assertRaises(protocol.ProtocolError):
            protocol.decode_packet(raw)

        # COMPLETE_ACK with value 2 is not a bool.
        raw = protocol.HEADER.pack(
            protocol.PROTO_ID,
            (1 << 4) | int(protocol.MessageType.COMPLETE_ACK),
            0,
            1,
            1,
            0,
        ) + b"\x02"
        with self.assertRaises(protocol.ProtocolError):
            protocol.decode_packet(raw)

    # encode_packet() rejects header field values that cannot fit their wire types.
    def test_encode_rejects_bad_fields(self):
        with self.assertRaises(protocol.ProtocolError):
            protocol.encode_packet(15, peer_id=0)
        for kwargs in (
            {"peer_id": -1},
            {"peer_id": 65536},
            {"peer_id": True},
            {"peer_id": 0, "sequence_number": -1},
            {"peer_id": 0, "sequence_number": 65536},
            {"peer_id": 0, "sequence_number": True},
            {"peer_id": 0, "timestamp_delta_ms": True},
            {"peer_id": 0, "timestamp_delta_ms": 1.5},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(protocol.ProtocolError):
                    protocol.encode_packet(protocol.MessageType.JOIN, **kwargs)

    # encode_packet() rejects malformed typed bodies before sending.
    def test_encode_rejects_bad_bodies(self):
        bad = [
            (protocol.MessageType.JOIN, b"x"),
            (protocol.MessageType.PEER_HEARTBEAT, b"x"),
            (protocol.MessageType.HEARTBEAT_ACK, b"x"),
            (protocol.MessageType.LEAVE, b"x"),
            (protocol.MessageType.ERROR, -1),
            (protocol.MessageType.ERROR, 256),
            (protocol.MessageType.MAP_COMPLETE, b"x" * 31),
            (protocol.MessageType.COMPLETE_ACK, 1),
            (protocol.MessageType.CHUNK_BITMAP, -1),
            (protocol.MessageType.CHUNK_BITMAP, 1 << protocol.NUM_CHUNKS),
        ]
        for msg_type, body in bad:
            with self.subTest(msg_type=msg_type, body=body):
                with self.assertRaises(protocol.ProtocolError):
                    protocol.encode_packet(msg_type, peer_id=0, body=body)

    # Solution 2 hardening: bitmap helpers validate both bitmap range and chunk ID.
    def test_bitmap_helpers_reject_invalid_values(self):
        with self.assertRaises(protocol.ProtocolError):
            protocol.pack_bitmap(-1)
        with self.assertRaises(protocol.ProtocolError):
            protocol.pack_bitmap(1 << protocol.NUM_CHUNKS)
        with self.assertRaises(protocol.ProtocolError):
            protocol.unpack_bitmap(b"\x00" * 31)
        with self.assertRaises(protocol.ProtocolError):
            protocol.unpack_bitmap(b"\x00" * 33)
        with self.assertRaises(protocol.ProtocolError):
            protocol.has(-1, 0)
        with self.assertRaises(protocol.ProtocolError):
            protocol.has(0, -1)
        with self.assertRaises(protocol.ProtocolError):
            protocol.has(0, 256)
        with self.assertRaises(protocol.ProtocolError):
            protocol.set_bit(1 << protocol.NUM_CHUNKS, 0)

    # Sanity check that valid bitmap operations still behave as expected.
    def test_bitmap_helpers_work(self):
        bitmap = protocol.set_bit(0, 0)
        self.assertTrue(protocol.has(bitmap, 0))
        self.assertFalse(protocol.has(bitmap, 1))
        self.assertEqual(protocol.unpack_bitmap(protocol.pack_bitmap(bitmap)), bitmap)


if __name__ == "__main__":
    unittest.main()
