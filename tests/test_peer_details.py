import math
import unittest

import protocol
from peer_details import peer_details


class PeerDetailsTests(unittest.TestCase):
    def test_unmeasured_peer_is_not_fastest(self):
        peer = peer_details("127.0.0.1", 9000, id=2)
        self.assertTrue(math.isinf(peer.latest_rtt))
        self.assertTrue(math.isinf(peer.mean_rtt_ms()))
        self.assertTrue(math.isinf(peer.selection_score(200.0)))
        self.assertEqual(peer.loss_rate(), 0.0)

    def test_rtt_samples_mean_ack_and_loss_counters(self):
        peer = peer_details("127.0.0.1", 9000, id=2)
        peer.record_heartbeat_sent()
        peer.record_heartbeat_ack(0.010)
        peer.record_heartbeat_sent()
        peer.record_heartbeat_ack(0.030)
        self.assertAlmostEqual(peer.mean_rtt_ms(), 20.0)
        self.assertAlmostEqual(peer.latest_rtt, 0.030)
        self.assertEqual(peer.heartbeats_sent, 2)
        self.assertEqual(peer.heartbeats_acked, 2)
        self.assertEqual(peer.loss_rate(), 0.0)

        peer.record_heartbeat_sent()
        peer.record_heartbeat_sent()
        peer.record_heartbeat_lost()
        self.assertEqual(peer.heartbeats_sent, 4)
        self.assertEqual(peer.heartbeats_lost, 1)
        self.assertAlmostEqual(peer.loss_rate(), 1 / 3)
        # Selection score combines latency with the loss penalty.
        self.assertAlmostEqual(peer.selection_score(300.0), 20.0 + 100.0)

    def test_selection_score_prefers_low_latency_and_low_loss(self):
        fast_clean = peer_details("127.0.0.1", 9001, id=2)
        fast_clean.record_heartbeat_ack(0.010)
        slow_clean = peer_details("127.0.0.1", 9002, id=3)
        slow_clean.record_heartbeat_ack(0.100)
        fast_lossy = peer_details("127.0.0.1", 9003, id=4)
        fast_lossy.record_heartbeat_ack(0.005)
        fast_lossy.record_heartbeat_lost()
        self.assertLess(
            fast_clean.selection_score(200.0), slow_clean.selection_score(200.0)
        )
        self.assertLess(
            slow_clean.selection_score(200.0), fast_lossy.selection_score(200.0)
        )

    def test_record_round_trip_keeps_wire_fields_only(self):
        peer = peer_details("127.0.0.1", 9000, latest_bitmap=7, id=2, done=True)
        peer.record_heartbeat_ack(0.02)
        peer.record_heartbeat_lost()
        record = peer.to_record()
        self.assertEqual(record.peer_id, 2)
        self.assertEqual(record.ip, "127.0.0.1")
        self.assertEqual(record.port, 9000)
        self.assertEqual(record.bitmap, 7)
        self.assertTrue(record.done)

        restored = peer_details.from_record(record)
        self.assertEqual(restored.id, 2)
        self.assertEqual(restored.address, ("127.0.0.1", 9000))
        self.assertEqual(restored.latest_bitmap, 7)
        self.assertTrue(restored.done)
        # RTT/loss state is local-only and must not leak across the wire.
        self.assertTrue(math.isinf(restored.latest_rtt))
        self.assertEqual(restored.heartbeats_acked, 0)
        self.assertEqual(restored.heartbeats_lost, 0)

    def test_records_accept_protocol_peer_record(self):
        # Typed wire record stays compatible with the local peer state object.
        record = protocol.PeerRecord(
            peer_id=5, ip="127.0.0.1", port=9010, bitmap=protocol.set_bit(0, 7), done=False
        )
        peer = peer_details.from_record(record)
        self.assertEqual(peer.id, 5)
        self.assertEqual(peer.latest_bitmap, 1 << 7)


if __name__ == "__main__":
    unittest.main()
