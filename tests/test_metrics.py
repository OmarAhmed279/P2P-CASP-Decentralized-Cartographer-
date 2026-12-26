import json
import os
import tempfile
import unittest
from pathlib import Path

import metrics
import protocol


class TrafficMetricsTests(unittest.TestCase):
    def test_counters_and_required_metric_ratios(self):
        m = metrics.TrafficMetrics("client-1")
        # One accepted chunk from the server and two from peers.
        m.record_sent(protocol.MessageType.CHUNK_DATA, 78, 64)
        m.record_sent(protocol.MessageType.CHUNK_BITMAP, 44)
        m.record_sent(protocol.MessageType.PEER_HEARTBEAT, 12)
        m.record_received(protocol.MessageType.CHUNK_DATA, 78, 64)
        m.record_received(protocol.MessageType.HEARTBEAT_ACK, 12)
        m.record_chunk_source(from_server=True)
        m.record_chunk_source(from_server=False)
        m.record_chunk_source(from_server=False)
        m.record_duplicate_chunk()
        m.record_invalid_received(7)

        snap = m.snapshot()
        self.assertEqual(snap["sent_packets"], 3)
        self.assertEqual(snap["received_packets"], 2)
        self.assertEqual(snap["bytes_sent"], 78 + 44 + 12)
        # Invalid datagrams still consume receive bytes.
        self.assertEqual(snap["bytes_received"], 78 + 12 + 7)
        # Signaling = CHUNK_BITMAP + PEER_HEARTBEAT + HEARTBEAT_ACK only.
        self.assertEqual(snap["signaling_bytes_sent"], 44 + 12)
        self.assertEqual(snap["signaling_bytes_received"], 12)
        self.assertEqual(snap["signaling_bytes_total"], 68)
        self.assertEqual(snap["chunk_payload_bytes_total"], 128)
        self.assertAlmostEqual(snap["signaling_overhead_ratio"], 68 / 128)
        self.assertEqual(snap["chunks_received_total"], 3)
        self.assertAlmostEqual(snap["p2p_transfer_ratio"], 2 / 3)
        self.assertEqual(snap["duplicate_chunk_count"], 1)
        self.assertEqual(snap["duplicate_chunk_ratio"], 1.0)
        self.assertEqual(snap["invalid_packets_received"], 1)
        self.assertEqual(snap["bytes_sent_by_type"]["CHUNK_DATA"], 78)
        # The snapshot must be directly serializable for JSON experiment files.
        json.dumps(snap)

    def test_empty_snapshot_ratios_are_zero_and_copy_is_isolated(self):
        m = metrics.TrafficMetrics("server")
        snap = m.snapshot()
        self.assertEqual(snap["p2p_transfer_ratio"], 0.0)
        self.assertEqual(snap["duplicate_chunk_ratio"], 0.0)
        self.assertEqual(snap["signaling_overhead_ratio"], 0.0)
        snap["bytes_sent_by_type"]["spoof"] = 1
        self.assertNotIn("spoof", m.snapshot()["bytes_sent_by_type"])


class PacketLoggerTests(unittest.TestCase):
    def test_disabled_by_default_writes_nothing(self):
        old = os.environ.pop("P2P_CASP_PACKET_LOG_DIR", None)
        try:
            logger = metrics.PacketLogger("client-1")
            self.assertIsNone(logger.path)
            packet = protocol.encode_packet(
                protocol.MessageType.LEAVE, peer_id=1, sequence_number=1
            )
            logger.log("send", ("127.0.0.1", 8000), packet, protocol.MessageType.LEAVE)
            logger.flush()
            logger.close()
        finally:
            if old is not None:
                os.environ["P2P_CASP_PACKET_LOG_DIR"] = old

    def test_logs_decoded_header_and_renames_buffered_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.get("P2P_CASP_PACKET_LOG_DIR")
            os.environ["P2P_CASP_PACKET_LOG_DIR"] = tmp
            try:
                logger = metrics.PacketLogger("client-1")
                req = protocol.encode_packet(
                    protocol.MessageType.CHUNK_REQ,
                    peer_id=7,
                    sequence_number=123,
                    body=5,
                )
                logger.log(
                    "send", ("127.0.0.1", 8000), req, protocol.MessageType.CHUNK_REQ
                )
                # The client learns its assigned ID before the first flush.
                logger.set_node_name("client-2")
                logger.log(
                    "recv",
                    ("127.0.0.1", 9000),
                    req,
                    protocol.MessageType.CHUNK_REQ,
                )
                logger.close()
            finally:
                if old is None:
                    os.environ.pop("P2P_CASP_PACKET_LOG_DIR", None)
                else:
                    os.environ["P2P_CASP_PACKET_LOG_DIR"] = old

            path = Path(tmp) / "packets-client-2.jsonl"
            self.assertTrue(path.exists())
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(rows), 2)
            self.assertEqual([row["node"] for row in rows], ["client-2", "client-2"])
            self.assertEqual([row["direction"] for row in rows], ["send", "recv"])
            for row in rows:
                self.assertEqual(row["msg_type"], "CHUNK_REQ")
                self.assertEqual(row["peer_id"], 7)
                self.assertEqual(row["sequence_number"], 123)
                self.assertEqual(row["payload_length"], 2)
                self.assertEqual(row["size"], len(req))
                self.assertIn("timestamp_delta_ms", row)

    def test_protocol_header_unpack_reads_leave_header(self):
        packet = protocol.encode_packet(
            protocol.MessageType.LEAVE, peer_id=3, sequence_number=9
        )
        self.assertEqual(len(packet), protocol.HEADER.size)
        unpacked = metrics.protocol_header_unpack(packet)
        self.assertEqual(unpacked[0], protocol.PROTO_ID)
        self.assertEqual(unpacked[2], 9)
        self.assertEqual(unpacked[3], 3)
        self.assertEqual(unpacked[4], 0)


if __name__ == "__main__":
    unittest.main()
