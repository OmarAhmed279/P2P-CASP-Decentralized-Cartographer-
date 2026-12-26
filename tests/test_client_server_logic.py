import os
import threading
import time
import unittest

import client
import protocol
import server
from peer_details import peer_details


class FakeSocket:
    """Minimal UDP-like socket used to test client logic without networking."""

    def __init__(self):
        self.sent = []

    def sendto(self, data, address):
        self.sent.append((bytes(data), address))
        return len(data)


class ClientSelectionAndLeaveTests(unittest.TestCase):
    def setUp(self):
        # Keep packet logging disabled for unit tests.
        self._old_log_dir = os.environ.pop("P2P_CASP_PACKET_LOG_DIR", None)
        self.client = client.Client("127.0.0.1", 8000)
        self.client.id = 1
        self.now = time.perf_counter()

    def tearDown(self):
        if self._old_log_dir is not None:
            os.environ["P2P_CASP_PACKET_LOG_DIR"] = self._old_log_dir

    def _add_peer(self, peer_id, rtt, bitmap=0, done=False, heard_age=0.0):
        peer = peer_details("127.0.0.1", 9000 + peer_id, latest_bitmap=bitmap, id=peer_id, done=done)
        if rtt is not None:
            peer.record_heartbeat_ack(rtt)
        else:
            peer.latest_rtt = float("inf")
        self.client.peers_list[peer_id] = peer
        self.client.last_heard[peer_id] = self.now - heard_age
        return peer

    def test_eligible_peers_exclude_self_stale_and_unmeasured(self):
        self._add_peer(1, 0.001)  # self, must never be selected
        self._add_peer(2, 0.010)
        self._add_peer(3, 0.020, heard_age=client.PEER_LIVENESS_TIMEOUT_SECONDS + 1.0)
        self._add_peer(4, None)
        eligible = {p.id for p in self.client._eligible_peers(self.now)}
        self.assertEqual(eligible, {2})

    def test_completed_peer_is_selectable_while_recently_heard(self):
        # A fast peer that finished lingers and still serves its chunks.
        self._add_peer(3, 0.005, done=True, heard_age=0.1)
        self._add_peer(4, 0.200, done=False)
        eligible = self.client._eligible_peers(self.now)
        self.assertEqual({p.id for p in eligible}, {3, 4})
        self.assertEqual(min(eligible, key=self.client._peer_score).id, 3)

    def test_peer_score_includes_heartbeat_loss(self):
        clean = self._add_peer(2, 0.020)
        lossy = self._add_peer(3, 0.010)
        lossy.record_heartbeat_lost()
        self.assertLess(self.client._peer_score(clean), self.client._peer_score(lossy))

    def test_leave_notifies_every_peer_and_server_twice_then_shuts_down(self):
        self._add_peer(2, 0.010)
        self._add_peer(3, 0.010)
        self.client.linger_until = time.perf_counter() + 1.0
        sock = FakeSocket()
        self.client._send_leave_and_shutdown(sock)
        self.assertTrue(self.client.shutdown_event.is_set())
        self.assertIsNone(self.client.linger_until)
        targets = [addr for _, addr in sock.sent]
        self.assertEqual(len(targets), 6)  # 2 rounds * (2 peers + server)
        for peer_id in (2, 3):
            self.assertEqual(targets.count(("127.0.0.1", 9000 + peer_id)), 2)
        self.assertEqual(targets.count(("127.0.0.1", 8000)), 2)
        for raw, _ in sock.sent:
            pkt = protocol.decode_packet(raw)
            self.assertEqual(pkt.msg_type, protocol.MessageType.LEAVE)
            self.assertEqual(pkt.peer_id, 1)

    def test_request_loop_prunes_expired_ttl_entries(self):
        # Regression for 5% loss deadlock: five expired requests filled
        # chunks_req and the old loop broke before it could retry them.
        full_bitmap = (1 << protocol.NUM_CHUNKS) - 1
        self._add_peer(2, 0.002, bitmap=full_bitmap)
        self.client.remaining_chunks = set(range(6))
        now = time.perf_counter()
        self.client.chunks_req = {
            chunk_id: now - client.CHUNK_REQUEST_TTL_SECONDS - 1.0
            for chunk_id in range(5)
        }
        sock = FakeSocket()
        thread = threading.Thread(target=self.client.request, args=(sock,), daemon=True)
        thread.start()
        # Let the loop complete its first iteration, then stop it.
        deadline = time.monotonic() + 2.0
        while len(sock.sent) < 5 and time.monotonic() < deadline:
            time.sleep(0.005)
        self.client.shutdown_event.set()
        thread.join(timeout=2.0)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(sock.sent), 5)
        requested_chunks = {
            protocol.decode_packet(raw).body for raw, _ in sock.sent
        }
        self.assertEqual(requested_chunks, {0, 1, 2, 3, 4})
        self.assertEqual(set(self.client.chunks_req), {0, 1, 2, 3, 4})


class ServerLogicTests(unittest.TestCase):
    def _make_server(self):
        payload = b"x" * (protocol.NUM_CHUNKS * protocol.CHUNK_SIZE)
        manifest = b"m" * protocol.MANIFEST_SIZE
        return server.Server(8000, payload, manifest)

    def test_verify_manifest_requires_exact_digest(self):
        srv = self._make_server()
        self.assertTrue(srv.verify_client_manifest(b"m" * 32))
        self.assertFalse(srv.verify_client_manifest(b"n" * 32))
        self.assertFalse(srv.verify_client_manifest("m" * 32))
        self.assertFalse(srv.verify_client_manifest(None))

    def test_peak_one_second_window_uses_sliding_bytes(self):
        srv = self._make_server()
        srv._send_history.extend(
            [
                (10.00, 100),
                (10.50, 150),
                (10.90, 50),
                (11.60, 200),
            ]
        )
        # 10.00..11.00 includes 100+150+50=300; 10.50..11.50 includes 200.
        self.assertEqual(srv._peak_1s_outbound_bytes(), 300)

    def test_metrics_snapshot_reports_outbound_and_completion_fields(self):
        srv = self._make_server()
        sock = FakeSocket()
        pkt = protocol.encode_packet(
            protocol.MessageType.CHUNK_DATA,
            peer_id=0,
            sequence_number=1,
            body=protocol.ChunkData(0, b"a" * protocol.CHUNK_SIZE),
        )
        # Bypass waiting by consuming the initial burst token capacity.
        self.assertTrue(
            srv._send_packet(
                sock,
                pkt,
                ("127.0.0.1", 9000),
                protocol.MessageType.CHUNK_DATA,
                chunk_payload_bytes=protocol.CHUNK_SIZE,
            )
        )
        before = time.perf_counter()
        srv._shutdown_at = before + 1.0
        srv.metrics.record_chunk_source  # keep attribute access explicit
        snap = srv.metrics_snapshot()
        self.assertEqual(snap["sent_packets"], 1)
        self.assertEqual(snap["bytes_sent"], len(pkt))
        self.assertEqual(snap["chunk_payload_bytes_sent"], protocol.CHUNK_SIZE)
        self.assertAlmostEqual(snap["peak_1s_outbound_kbps"], len(pkt) * 8 / 1000.0)
        self.assertGreater(snap["outbound_kbps"], 0)
        self.assertLess(snap["outbound_kbps"], 50.0)
        self.assertEqual(snap["registered_peers"], 0)
        self.assertEqual(snap["completed_peers"], 0)
        self.assertEqual(snap["left_peers"], 0)


if __name__ == "__main__":
    unittest.main()
