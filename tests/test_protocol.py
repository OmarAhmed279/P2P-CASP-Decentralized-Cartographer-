import unittest

import protocol


class BitmapWireFormatTests(unittest.TestCase):
    def test_pack_bitmap_uses_fixed_width_big_endian(self):
        self.assertEqual(
            protocol.pack_bitmap(1),
            b"\x00" * (protocol.BITMAP_SIZE - 1) + b"\x01",
        )
        self.assertEqual(
            protocol.pack_bitmap(1 << (protocol.NUM_CHUNKS - 1)),
            b"\x80" + b"\x00" * (protocol.BITMAP_SIZE - 1),
        )

    def test_bitmap_round_trip_preserves_all_chunk_bits(self):
        bitmap = (1 << 0) | (1 << 7) | (1 << 128) | (1 << 255)

        encoded = protocol.pack_bitmap(bitmap)

        self.assertEqual(len(encoded), 32)
        self.assertEqual(protocol.unpack_bitmap(encoded), bitmap)

    def test_unpack_bitmap_rejects_wrong_payload_size(self):
        with self.assertRaises(ValueError):
            protocol.unpack_bitmap(b"\x00" * (protocol.BITMAP_SIZE - 1))
        with self.assertRaises(ValueError):
            protocol.unpack_bitmap(b"\x00" * (protocol.BITMAP_SIZE + 1))

    def test_pack_bitmap_rejects_values_outside_unsigned_256_bit_range(self):
        with self.assertRaises(ValueError):
            protocol.pack_bitmap(-1)
        with self.assertRaises(ValueError):
            protocol.pack_bitmap(1 << protocol.NUM_CHUNKS)


class ProtocolValidationTests(unittest.TestCase):
    def test_pack_and_unpack_round_trip(self):
        raw = protocol.pack_packet(
            1, protocol.MessageType.CHUNK_REQ, 7, 3, b"abc", timestamp=-5
        )
        header, payload = protocol.unpack_packet(raw)
        self.assertEqual(header, (protocol.PROTO_ID, 1, 4, 7, 3, 3, -5))
        self.assertEqual(payload, b"abc")

    def test_default_timestamp_is_plain_int_and_valid(self):
        raw = protocol.pack_packet(1, protocol.MessageType.JOIN, 0, 999)
        header, payload = protocol.unpack_packet(raw)
        self.assertEqual(payload, b"")
        self.assertIsInstance(header[6], int)

    def test_rejects_short_packet(self):
        with self.assertRaises(protocol.ProtocolError):
            protocol.unpack_packet(b"\x00" * (protocol.HEADER_SIZE - 1))

    def test_rejects_wrong_protocol_id(self):
        raw = protocol.pack_packet(
            1, protocol.MessageType.JOIN, 0, 0, protocol_id=0x68
        )
        with self.assertRaises(protocol.ProtocolError):
            protocol.unpack_packet(raw)

    def test_rejects_unsupported_version(self):
        raw = protocol.pack_packet(2, protocol.MessageType.JOIN, 0, 0)
        with self.assertRaises(protocol.ProtocolError):
            protocol.unpack_packet(raw)

    def test_accepts_explicitly_supported_version(self):
        raw = protocol.pack_packet(2, protocol.MessageType.JOIN, 0, 0)
        header, _ = protocol.unpack_packet(raw, supported_versions={1, 2})
        self.assertEqual(header[1], 2)

    def test_rejects_unknown_message_type(self):
        raw = protocol.pack_packet(1, 15, 0, 0)
        with self.assertRaises(protocol.ProtocolError):
            protocol.unpack_packet(raw)

    def test_rejects_payload_length_mismatch(self):
        raw = protocol.pack_packet(1, protocol.MessageType.CHUNK_DATA, 0, 0, b"abcde")
        with self.assertRaises(protocol.ProtocolError):
            protocol.unpack_packet(raw[:-1])

    def test_rejects_oversized_payload_on_pack_and_unpack(self):
        with self.assertRaises(ValueError):
            protocol.pack_packet(
                1, protocol.MessageType.CHUNK_DATA, 0, 0,
                b"x" * (protocol.MAX_PAYLOAD_SIZE + 1),
            )
        # Forge a header claiming a valid length but append an oversized payload.
        raw = protocol.pack_packet(1, protocol.MessageType.CHUNK_DATA, 0, 0, b"")
        with self.assertRaises(protocol.ProtocolError):
            protocol.unpack_packet(raw + b"x" * (protocol.MAX_PAYLOAD_SIZE + 1))


if __name__ == "__main__":
    unittest.main()
