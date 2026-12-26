import hashlib
import itertools
import math
import socket
import threading
import time

import protocol
from metrics import PacketLogger, TrafficMetrics
from peer_details import peer_details as pd


# Solution 2 validation against the PDF (dynamic RTT/loss selection and 500 ms
# chunk TTL). Keeping these as named constants makes the behaviour documented
# and testable instead of scattering magic numbers through the client.
HEARTBEAT_INTERVAL_SECONDS = 1.0
HEARTBEAT_TIMEOUT_SECONDS = 1.0
PEER_LIVENESS_TIMEOUT_SECONDS = 2.0
CHUNK_REQUEST_TTL_SECONDS = 0.5
MAX_CONCURRENT_CHUNK_REQUESTS = 5
LOSS_PENALTY_MS = 200.0
MAP_COMPLETE_RETRY_SECONDS = 0.5
# Solution 2 validation: while waiting for PEER_LIST, a stream of unrelated
# packets (for example CHUNK_DATA the server pushed after registering the JOIN)
# must not keep resetting the socket timeout and starve the JOIN retry. Cap the
# wait between JOIN transmissions with this deadline.
JOIN_RETRY_SECONDS = 0.5
# Solution 2 validation: advertise chunk availability 4x per second. The PDF
# requires custom bitmap signaling; 0.25 s keeps newly received chunks visible
# to peers quickly enough for the < 5 s baseline while signaling overhead stays
# small (44-byte CHUNK_BITMAP datagrams vs 64-byte chunk payloads).
BITMAP_INTERVAL_SECONDS = 0.25
# Solution 2 validation: after COMPLETE_ACK a finished client lingers for this
# long before LEAVE, continuing to answer CHUNK_REQ and advertising its final
# bitmap. Without the linger, a chunk seeded only to that client could vanish
# from the swarm when it exits, forcing the rate-limited server to reseed it.
LEAVE_LINGER_SECONDS = 0.75

_CLIENT_INSTANCE_COUNTER = itertools.count(1)


# ctypes is no longer needed because timestamps use regular integers.
# Solution 2 change: pickle was removed from network payloads; messages are now
# typed objects encoded/decoded by protocol.encode_packet()/decode_packet().
def _disable_udp_connreset(sock: socket.socket) -> None:
    """Avoid Windows ICMP port-unreachable errors surfacing as recvfrom errors."""
    # On Windows a previous sendto to a closed peer makes the next recvfrom raise
    # ConnectionResetError (WSAECONNRESET). Turning off SIO_UDP_CONNRESET keeps
    # the UDP listener alive on both Windows and Linux.
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        try:
            sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        except OSError:
            pass


#TODO: check overall file again, make sure timestamps are always delta(self.server_time)!!
# Solution 2 resolves the TODO above: encode_packet() stamps every packet with
# session_ms(); the client no longer keeps or passes self.server_time.
class Client:
    def __init__(self, ip: str, port: int):
        self.SERVER_IP = ip
        self.SERVER_PORT = port
        self.id = -1
        self.bitmap = 0
        self.peers_list: dict[int, pd] = {}
        self.rtt_list: list[pd] = []
        self.chunks: dict[int, bytes] = {}
        self.remaining_chunks = set(range(protocol.NUM_CHUNKS))
        # Keyed by (peer_id, sequence_number) so a delayed ACK cannot complete
        # the wrong heartbeat measurement.
        self.ping_sent: dict[tuple[int, int], float] = {}
        self.shutdown_event = threading.Event()
        self.chunks_req: dict[int, float] = {}
        self.last_heard: dict[int, float] = {}
        # Solution 2 validation: the PDF requires continuous RTT measurement.
        # 1 s gives several samples inside a short (< 5 s) baseline run.
        self.RTT_WAIT: float = HEARTBEAT_INTERVAL_SECONDS
        self.HEARTBEAT_TIMEOUT = HEARTBEAT_TIMEOUT_SECONDS
        self.PEER_TIMEOUT = PEER_LIVENESS_TIMEOUT_SECONDS
        self.CHUNK_TTL = CHUNK_REQUEST_TTL_SECONDS
        # Old line removed: self.server_time = -1  #TODO: check if this is needed, if not remove it
        # Solution 2 removes server_time because encode_packet() stamps each packet.
        # Solution 2 addition: per-sender 16-bit sequence counter (one per worker).
        self._seq_counter = itertools.count()
        # Prevents sending MAP_COMPLETE more than once per completed bitmap.
        self.map_complete_sent = False
        # Solution 2 validation: MAP_COMPLETE/COMPLETE_ACK can be lost over UDP.
        # complete_pending keeps retransmitting MAP_COMPLETE until an ACK arrives
        # so a 5% loss run cannot deadlock after the map is assembled.
        self.complete_pending = False
        self.complete_acknowledged = False
        # Set after a valid COMPLETE_ACK; the request loop sends LEAVE and stops
        # all threads once this deadline passes.
        self.linger_until: float | None = None
        self.last_map_complete_sent = 0.0
        # Solution 2 validation: keep every measured peer object for final
        # mean_rtt_per_peer metrics even after peers complete, linger and LEAVE.
        self._peer_archive: dict[int, pd] = {}
        self.manifest_digest: bytes | None = None
        self.start_time: float | None = None
        self.completion_time_ms: float | None = None
        # A lock protects containers shared by the listen, request, rtt and
        # bitmap threads (UDP can wake them concurrently).
        self._state_lock = threading.RLock()
        # PDF metrics + optional JSONL packet logging (Solution 2 addition).
        instance_index = next(_CLIENT_INSTANCE_COUNTER)
        self.metrics = TrafficMetrics(f"client-{instance_index}")
        self.logger = PacketLogger(f"client-{instance_index}")

    def next_seq(self) -> int:
        # Sequence numbers are uint16 in the header; wrap around after 65535.
        return next(self._seq_counter) & 0xFFFF

    def _send_packet(
        self,
        client_socket: socket.socket,
        packet: bytes,
        address: tuple[str, int],
        msg_type: protocol.MessageType,
        chunk_payload_bytes: int = 0,
    ) -> bool:
        """Solution 2 validation: count/log every sent datagram in one place.

        Keeping sendto() calls here guarantees the metrics and JSONL packet log
        include all sends, and prevents a transient send error from killing a
        worker thread.
        """
        self.metrics.record_sent(msg_type, len(packet), chunk_payload_bytes)
        self.logger.log("send", address, packet, msg_type)
        try:
            client_socket.sendto(packet, address)
            return True
        except OSError as exc:
            # Solution 2 fix: Windows/Linux transient UDP send errors are logged
            # and retried by the normal timers instead of terminating a thread.
            print(f"CLIENT ID = {self.id}: socket send error to {address}: {exc}")
            return False

    def _record_received(
        self,
        address: tuple[str, int],
        raw_bytes: bytes,
        msg_type: protocol.MessageType | None,
        chunk_payload_bytes: int = 0,
    ) -> None:
        """Log a received datagram and update the PDF byte/chunk counters."""
        self.logger.log("recv", address, raw_bytes, msg_type)
        if msg_type is None:
            self.metrics.record_invalid_received(len(raw_bytes))
        else:
            self.metrics.record_received(
                msg_type, len(raw_bytes), chunk_payload_bytes
            )

    def _mark_heard(self, peer_id: int) -> None:
        """Record that a valid packet from peer_id just arrived."""
        with self._state_lock:
            if peer_id != self.id and peer_id in self.peers_list:
                self.last_heard[peer_id] = time.perf_counter()

    # Solution 2 addition: PEER_LIST and PEER_UPDATE now carry typed PeerRecords.
    # Convert each record back into the client's local peer_details object.
    def _merge_peer_record(self, record: protocol.PeerRecord) -> None:
        # Ignore our own record if the server ever echoes it back.
        if record.peer_id == self.id:
            return
        with self._state_lock:
            if record.peer_id in self.peers_list:
                peer = self.peers_list[record.peer_id]
                peer.address = (record.ip, record.port)
                peer.latest_bitmap = record.bitmap
                peer.done = record.done
            else:
                peer = pd.from_record(record)
                self.peers_list[record.peer_id] = peer
            self._peer_archive[record.peer_id] = peer

    def _replace_peers_from_records(
        self, records: list[protocol.PeerRecord]
    ) -> None:
        """Install the authoritative PEER_LIST registry safely."""
        new_peers = {rec.peer_id: pd.from_record(rec) for rec in records}
        with self._state_lock:
            self.peers_list = new_peers
            for peer_id, peer in new_peers.items():
                self._peer_archive[peer_id] = peer

    def _eligible_peers(self, now: float | None = None) -> list[pd]:
        """Return non-self, recently-heard peers with an RTT sample.

        Solution 2 validation: peer selection uses BOTH measured latency and
        heartbeat loss (peer_details.selection_score) and excludes peers whose
        heartbeat/activity records have gone stale, which lets the remaining
        clients keep working after a peer is killed (churn scenario).

        A completed peer is still selectable while it is recently heard: it
        lingers for LEAVE_LINGER_SECONDS after COMPLETE_ACK specifically so
        peers can pull its last chunks (or pull them just before it exits).
        Liveness, not the done flag, decides whether a source is usable.
        """
        now = time.perf_counter() if now is None else now
        with self._state_lock:
            peers = list(self.peers_list.values())
            heard = dict(self.last_heard)
        eligible = []
        for peer in peers:
            if peer.id == self.id:
                continue
            if now - heard.get(peer.id, float("-inf")) > self.PEER_TIMEOUT:
                continue
            # An unmeasured RTT is +inf, so do not let it masquerade as fastest.
            if not math.isfinite(peer.latest_rtt):
                continue
            eligible.append(peer)
        return eligible

    def _peer_score(self, peer: pd) -> float:
        """Lower is better: mean RTT plus a penalty for heartbeat loss."""
        return peer.selection_score(LOSS_PENALTY_MS)

    def compute_manifest_hash(self) -> bytes:
        with self._state_lock:
            missing = [
                i for i in range(protocol.NUM_CHUNKS) if i not in self.chunks
            ]
            chunks_snapshot = dict(self.chunks)
        if missing:
            raise ValueError(
                f"Missing chunks: {missing[:10]} (total missing: {len(missing)})"
            )

        combined_digests = b"".join(
            hashlib.sha256(chunks_snapshot[i]).digest()
            for i in range(protocol.NUM_CHUNKS)
        )
        # Solution 2 change: return the raw 32-byte SHA-256 digest, matching the
        # fixed 32-byte MAP_COMPLETE wire body (previously this was a hex string).
        return hashlib.sha256(combined_digests).digest()

    def _send_map_complete(self, client_socket: socket.socket) -> None:
        """Send (or retransmit) MAP_COMPLETE with the cached 32-byte digest."""
        if self.manifest_digest is None:
            self.manifest_digest = self.compute_manifest_hash()
        # Solution 2 validation: every retransmission gets a fresh sequence
        # number; body stays the raw SHA-256 digest (32 bytes on the wire).
        complete_packet = protocol.encode_packet(
            protocol.MessageType.MAP_COMPLETE,
            peer_id=self.id,
            sequence_number=self.next_seq(),
            body=self.manifest_digest,
        )
        self.last_map_complete_sent = time.perf_counter()
        self._send_packet(
            client_socket,
            complete_packet,
            (self.SERVER_IP, self.SERVER_PORT),
            protocol.MessageType.MAP_COMPLETE,
        )

    def _send_leave_and_shutdown(self, client_socket: socket.socket) -> None:
        """Announce graceful departure to server/peers, then stop all threads.

        Two LEAVE datagrams per destination make a single dropped LEAVE (5%
        loss) unlikely to force peers/server to wait for the liveness timeout.
        """
        with self._state_lock:
            targets = [
                peer.address
                for peer in self.peers_list.values()
                if peer.id != self.id
            ]
        targets.append((self.SERVER_IP, self.SERVER_PORT))
        for _ in range(2):
            leave_packet = protocol.encode_packet(
                protocol.MessageType.LEAVE,
                peer_id=self.id,
                sequence_number=self.next_seq(),
            )
            for addr in targets:
                self._send_packet(
                    client_socket,
                    leave_packet,
                    addr,
                    protocol.MessageType.LEAVE,
                )
            time.sleep(0.02)
        self.linger_until = None
        self.shutdown_event.set()

    def launch_startup_thread(self):
        startup_thread = threading.Thread(target=self.start_client)
        startup_thread.start()
        return startup_thread

    def start_client(self):
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Solution 2 validation: a short 0.25 s timeout bounds both JOIN retry
        # latency and listener shutdown lag (listen() wakes at least this often).
        client_socket.settimeout(0.25)
        _disable_udp_connreset(client_socket)
        server_addr = (self.SERVER_IP, self.SERVER_PORT)
        self.start_time = time.perf_counter()

        # Solution 2: protocol.py builds the JOIN header and empty body together.
        #client hasn't been assigned an id yet so id = 999
        join_packet = protocol.encode_packet(
            protocol.MessageType.JOIN,
            peer_id=999,  # placeholder: client has not been assigned an id yet
            sequence_number=self.next_seq(),
        )

        # Send JOIN until the server returns the authoritative peer registry.
        #TODO for ABDO: JOIN is only sent once
        # Solution 2 intentionally retries JOIN on timeout because UDP may drop it.
        while True:
            self._send_packet(
                client_socket,
                join_packet,
                server_addr,
                protocol.MessageType.JOIN,
            )
            print(
                f"CLIENT ID = {self.id}: sent JOIN message to SERVER:"
                f"({self.SERVER_IP}:{self.SERVER_PORT})! ({time.ctime(time.time())})\n"
            )
            got_registry = False
            join_deadline = time.perf_counter() + JOIN_RETRY_SECONDS
            while True:
                # If the server's PEER_LIST was dropped under 5% loss, unrelated
                # packets can keep recvfrom() returning; still retry JOIN on time.
                if time.perf_counter() >= join_deadline:
                    break
                try:
                    # Solution 2 fix: 1200 bytes truncated legal 1212-byte datagrams.
                    # MAX_PACKET_SIZE = 12-byte header + 1200-byte payload limit.
                    msg, address = client_socket.recvfrom(protocol.MAX_PACKET_SIZE)
                except socket.timeout:
                    # Retry JOIN; the server resends the registry for known addresses.
                    break
                except OSError:
                    # Ignore transient Windows/Linux UDP errors and keep listening.
                    continue

                # Doing try except here because unpack_packet can raise a ProtocolError if the packet is invalid. We want to catch that and continue listening for valid packets.
                # Solution 2: unpack_packet was replaced by decode_packet, which
                # validates and decodes the whole header + typed body together.
                try:
                    pkt = protocol.decode_packet(msg)
                except protocol.ProtocolError as exc:
                    self._record_received(address, msg, None)
                    print(
                        f"CLIENT ID = {self.id}: dropped invalid packet from "
                        f"{address}: {exc}"
                    )
                    continue
                self._record_received(address, msg, pkt.msg_type)

                if pkt.msg_type == protocol.MessageType.PEER_LIST:
                    # PEER_LIST body is now list[PeerRecord], not a pickled dict.
                    self._replace_peers_from_records(pkt.body)
                    if not self.peers_list:
                        continue
                    # The server allocates IDs in order, so the highest ID is ours.
                    self.id = max(self.peers_list.keys())
                    # Rename metric/log files now that the server assigned an ID.
                    self.logger.set_node_name(f"client-{self.id}")
                    self.metrics.role = f"client-{self.id}"
                    print(
                        f"CLIENT ID = {self.id}: received a PEER LIST from SERVER! "
                        f"({time.ctime(time.time())})\n{self.peers_list}"
                    )
                    got_registry = True
                    break
                # PEER_UPDATE or other messages may arrive before the registry; ignore.

            if got_registry:
                break

        req_thread = threading.Thread(target=self.request, args=(client_socket,))
        rtt_thread = threading.Thread(target=self.rtt_measurement, args=(client_socket,))
        bitmap_adv_thread = threading.Thread(target=self.bitmap_adv, args=(client_socket,))
        listen_thread = threading.Thread(target=self.listen, args=(client_socket,))
        rtt_thread.start()
        bitmap_adv_thread.start()
        listen_thread.start()
        req_thread.start()

        rtt_thread.join()
        bitmap_adv_thread.join()
        listen_thread.join()
        req_thread.join()
        client_socket.close()

        print(
            f"CLIENT ID = {self.id} ID = {self.id}: Shutting down, I am finished! "
            f"({time.ctime(time.time())})\n"
        )
        # Flush/close the optional JSONL packet log for this node.
        self.logger.close()

    def request(self, client_socket):
        # doneTODO for ABDO : this one just for loops nonstop and it will "flood" and req all chunks again and again
        # Solution 2 keeps the shutdown_event + 0.01 s wait so the loop can stop cleanly.
        while not self.shutdown_event.is_set():
            if self.shutdown_event.wait(timeout=0.01):
                break
            # Solution 2 validation: retry MAP_COMPLETE until COMPLETE_ACK arrives.
            if (
                self.complete_pending
                and time.perf_counter() - self.last_map_complete_sent
                >= MAP_COMPLETE_RETRY_SECONDS
            ):
                self._send_map_complete(client_socket)

            now = time.perf_counter()
            # After a valid COMPLETE_ACK, keep serving peers until the linger
            # deadline, then send LEAVE and stop this client.
            if self.linger_until is not None and now >= self.linger_until:
                self._send_leave_and_shutdown(client_socket)
                break
            with self._state_lock:
                # Solution 2 fix: forget timed-out requests once their 500 ms
                # TTL expires. Leaving expired entries in chunks_req filled the
                # concurrency limit permanently under 5% loss; once 5 requests
                # were dropped, every request-loop iteration broke before it
                # could retry and all clients stalled with missing chunks.
                expired_requests = [
                    chunk_id
                    for chunk_id, sent_at in self.chunks_req.items()
                    if now - sent_at >= self.CHUNK_TTL
                ]
                for chunk_id in expired_requests:
                    self.chunks_req.pop(chunk_id, None)
                remaining_snapshot = list(self.remaining_chunks)
                in_flight = set(self.chunks_req)
            eligible_peers = self._eligible_peers(now)
            for chunk_id in list(remaining_snapshot): #TODO: only iterate on the remaining chunks
                if len(in_flight) >= MAX_CONCURRENT_CHUNK_REQUESTS:
                    break
                if chunk_id in in_flight:
                    # Request is still inside its 500 ms TTL; wait for data or
                    # for the TTL cleanup above to make it eligible again.
                    continue
                # Find peers that have this chunk
                available_peers = [
                    peer for peer in eligible_peers
                    if protocol.has(peer.latest_bitmap, chunk_id)
                ]
                if not available_peers:
                    continue

                # Select the peer with the lowest RTT
                # Solution 2 validation: selection score = mean RTT + loss
                # penalty, so low-latency/low-loss peers are preferred.
                selected_peer = min(available_peers, key=self._peer_score)
                # Send chunk request
                # Solution 2: CHUNK_REQ body is the raw chunk_id (2 bytes) through
                # encode_packet(), replacing pickle.dumps(chunk_id) + manual header.
                req_packet = protocol.encode_packet(
                    protocol.MessageType.CHUNK_REQ,
                    peer_id=self.id,
                    sequence_number=self.next_seq(),
                    body=chunk_id,
                )
                self.chunks_req[chunk_id] = time.perf_counter()
                in_flight.add(chunk_id)
                self._send_packet(
                    client_socket,
                    req_packet,
                    selected_peer.address,
                    protocol.MessageType.CHUNK_REQ,
                )
                print(
                    f"CLIENT ID = {self.id}: sent a REQUEST to {selected_peer.id} "
                    f"for {chunk_id}! ({time.ctime(time.time())})\n"
                )

    def rtt_measurement(self, client_socket):
        while not self.shutdown_event.is_set():
            now = time.perf_counter()
            # Solution 2 validation: expire heartbeats that never got an ACK and
            # count them as losses for the PDF's RTT/loss peer-selection metric.
            with self._state_lock:
                peers_snapshot = list(self.peers_list.values())
                peer_by_id = {peer.id: peer for peer in peers_snapshot}
                expired_keys = [
                    key for key, sent_at in self.ping_sent.items()
                    if now - sent_at >= self.HEARTBEAT_TIMEOUT
                ]
                for key in expired_keys:
                    self.ping_sent.pop(key, None)
            for peer_id, _seq in expired_keys:
                peer = peer_by_id.get(peer_id)
                if peer is not None:
                    peer.record_heartbeat_lost()

            others = [p for p in peers_snapshot if p.id != self.id]
            # Measure RTT to every known unfinished peer (PDF: continuously).
            for peer in others:
                if peer.done:
                    continue
                seq = self.next_seq()
                sent_at = time.perf_counter()
                with self._state_lock:
                    self.ping_sent[(peer.id, seq)] = sent_at
                peer.record_heartbeat_sent()
                # Solution 2: sequence number is stored with the send time so
                # HEARTBEAT_ACK can be matched even when replies arrive out of order.
                # Empty typed body; encode_packet() builds the full header.
                heartbeat = protocol.encode_packet(
                    protocol.MessageType.PEER_HEARTBEAT,
                    peer_id=self.id,
                    sequence_number=seq,
                )
                self._send_packet(
                    client_socket,
                    heartbeat,
                    peer.address,
                    protocol.MessageType.PEER_HEARTBEAT,
                )

            # Keep rtt_list as a ranked view of the alive/measured peers. The
            # request loop calls _eligible_peers() itself so a killed peer stops
            # being selected immediately when its liveness timeout expires.
            now_after = time.perf_counter()
            with self._state_lock:
                heard = dict(self.last_heard)
            alive = [
                p for p in others
                if not p.done
                and now_after - heard.get(p.id, float("-inf")) <= self.PEER_TIMEOUT
                and math.isfinite(p.latest_rtt)
            ]
            self.rtt_list = sorted(alive, key=self._peer_score)[:4]

            # Drop stale entries for heartbeats that were never acknowledged.
            # (They were already counted as losses above once timed out.)
            if self.shutdown_event.wait(self.RTT_WAIT):  # was 10
                break

    def bitmap_adv(self, client_socket):
        server_addr = (self.SERVER_IP, self.SERVER_PORT)
        while not self.shutdown_event.is_set():
            with self._state_lock:
                targets = [
                    p.address for p in list(self.peers_list.values())
                    if p.id != self.id
                ]
            targets.append(server_addr)
            # changed from msg = protocol.pack_bitmap(self.bitmap) to msg = protocol.pack_bitmap(self.bitmap) because the pack_bitmap function returns a bytes object, not an int
            # Solution 2 passes the int bitmap as the typed body; protocol.py's
            # CHUNK_BITMAP encoder calls pack_bitmap() and sets payload length to 32.
            bitmap_packet = protocol.encode_packet(
                protocol.MessageType.CHUNK_BITMAP,
                peer_id=self.id,
                sequence_number=self.next_seq(),
                body=self.bitmap,
            )
            # Send the same encoded datagram to all other peers and the server.
            for addr in targets:
                self._send_packet(
                    client_socket,
                    bitmap_packet,
                    addr,
                    protocol.MessageType.CHUNK_BITMAP,
                )
            if self.shutdown_event.wait(BITMAP_INTERVAL_SECONDS):
                break

    def listen(self, client_socket):
        while not self.shutdown_event.is_set():
            try:
                # Receive the full maximum datagram size, not just the payload MTU.
                msg, address = client_socket.recvfrom(protocol.MAX_PACKET_SIZE)
            except socket.timeout:
                continue
            except OSError:
                # Transient socket errors (notably Windows ConnectionResetError) are ignored.
                continue

            # same as above, doing try except here because unpack_packet can raise a ProtocolError if the packet is invalid. We want to catch that and continue listening for valid packets.
            # Solution 2: this single call validates header fields, exact payload
            # length, and the per-message body schema before dispatch.
            try:
                pkt = protocol.decode_packet(msg)
            except protocol.ProtocolError as exc:
                self._record_received(address, msg, None)
                print(f"CLIENT ID = {self.id}: dropped invalid packet from {address}: {exc}")
                continue

            chunk_payload_bytes = 0
            if pkt.msg_type == protocol.MessageType.CHUNK_DATA:
                chunk_payload_bytes = len(pkt.body.data)
            self._record_received(address, msg, pkt.msg_type, chunk_payload_bytes)

            # Solution 2 fix: heartbeat handling used an undefined local last_heard;
            # always update self.last_heard for a known non-self peer.
            if pkt.peer_id != self.id and pkt.peer_id in self.peers_list:
                self._mark_heard(pkt.peer_id)

            # Dispatch on the validated MessageType; pkt.body is already typed.
            match pkt.msg_type:
                case protocol.MessageType.CHUNK_BITMAP:
                    # CHUNK_BITMAP body is a validated 256-bit int.
                    with self._state_lock:
                        if pkt.peer_id in self.peers_list:
                            self.peers_list[pkt.peer_id].latest_bitmap = pkt.body

                case protocol.MessageType.PEER_HEARTBEAT:
                    # Empty body; echo the request's sequence number so the sender
                    # can correlate the HEARTBEAT_ACK with its ping_sent entry.
                    ack = protocol.encode_packet(
                        protocol.MessageType.HEARTBEAT_ACK,
                        peer_id=self.id,
                        sequence_number=pkt.sequence_number,
                    )
                    self._send_packet(
                        client_socket,
                        ack,
                        address,
                        protocol.MessageType.HEARTBEAT_ACK,
                    )
                    print(
                        f"CLIENT ID = {self.id}: received a HEARTBEAT from "
                        f"{pkt.peer_id}! ({time.ctime(time.time())})\n"
                    )

                case protocol.MessageType.CHUNK_DATA:
                    # CHUNK_DATA body is a typed ChunkData(chunk_id, 64-byte data).
                    chunk = pkt.body
                    chunk_id = chunk.chunk_id
                    # Duplicate suppression: only store a chunk not already in bitmap.
                    with self._state_lock:
                        is_duplicate = protocol.has(self.bitmap, chunk_id)
                        if not is_duplicate:
                            self.chunks[chunk_id] = chunk.data
                            self.bitmap = protocol.set_bit(self.bitmap, chunk_id)
                            self.remaining_chunks.discard(chunk_id)
                            self.chunks_req.pop(chunk_id, None)
                    if is_duplicate:
                        # Solution 2 validation: PDF duplicate_chunk_count metric
                        # counts redundant deliveries that were safely discarded.
                        self.metrics.record_duplicate_chunk()
                        print(
                            f"CLIENT ID = {self.id}: duplicate CHUNK: {chunk_id} from "
                            f"{'SERVER' if pkt.peer_id == 0 else pkt.peer_id} discarded!\n"
                        )
                    else:
                        # Solution 2 validation: p2p_transfer_ratio distinguishes
                        # chunks delivered by peer clients (peer_id != 0) from the
                        # restricted central seeder (peer_id == 0).
                        self.metrics.record_chunk_source(pkt.peer_id == 0)
                        print(
                            f"CLIENT ID = {self.id}: Received CHUNK: {chunk_id} from "
                            f"{pkt.peer_id if pkt.peer_id != 0 else 'SERVER'}! "
                            f"({time.ctime(time.time())})\n"
                        )

                    with self._state_lock:
                        map_complete = (
                            self.bitmap.bit_count() == protocol.NUM_CHUNKS
                            and not self.map_complete_sent
                        )
                        if map_complete:
                            self.map_complete_sent = True
                            self.complete_pending = True
                            self.complete_acknowledged = False
                            self.completion_time_ms = (
                                (time.perf_counter() - self.start_time) * 1000.0
                                if self.start_time is not None
                                else None
                            )
                    if map_complete:
                        if self.completion_time_ms is not None:
                            print(
                                f"CLIENT ID = {self.id}: MAP completed! "
                                f"({time.ctime(time.time())}) "
                                f"completion_time_ms={self.completion_time_ms:.2f}\n"
                            )
                        else:
                            print(
                                f"CLIENT ID = {self.id}: MAP completed! "
                                f"({time.ctime(time.time())})\n"
                            )
                        # MAP_COMPLETE body is the raw 32-byte manifest digest.
                        # Solution 2 validation: send now and let request() retry
                        # every 500 ms if the server ACK is dropped.
                        self.manifest_digest = None
                        self._send_map_complete(client_socket)

                case protocol.MessageType.PEER_LIST:
                    # Full registry: list[PeerRecord], one record per peer.
                    for record in pkt.body:
                        self._merge_peer_record(record)

                case protocol.MessageType.PEER_UPDATE:
                    # Single PeerRecord update, kept separate from PEER_LIST so the
                    # two payload schemas can no longer be confused.
                    record = pkt.body
                    print(
                        f"CLIENT ID = {self.id}: received a PEER UPDATE for "
                        f"{record.peer_id} from SERVER! ({time.ctime(time.time())})\n"
                    )
                    self._merge_peer_record(record)
                    print(
                        f"CLIENT ID = {self.id}: received an old PEER {record.peer_id} "
                        f"from SERVER! SETTING IT TO DONE={record.done}!"
                        f"({time.ctime(time.time())})\n"
                    )

                case protocol.MessageType.COMPLETE_ACK:
                    # COMPLETE_ACK body is a validated bool.
                    if pkt.body:
                        self.complete_pending = False
                        self.complete_acknowledged = True
                        # Linger briefly so peers can pull this client's final
                        # chunks before it sends LEAVE (see LEAVE_LINGER_SECONDS).
                        self.linger_until = time.perf_counter() + LEAVE_LINGER_SECONDS
                        print(
                            f"CLIENT ID = {self.id}: SERVER acknowledged MAP completion "
                            f"with a YES, LINGERING {LEAVE_LINGER_SECONDS:.2f}s to serve "
                            f"peers! ({time.ctime(time.time())})\n"
                        )
                    else:
                        print(
                            f"CLIENT ID = {self.id}: SERVER acknowledged MAP completion "
                            f"with a NO, RESTARTING! ({time.ctime(time.time())})\n"
                        )
                        # Reset local map state so the client can retry assembly.
                        with self._state_lock:
                            self.chunks.clear()
                            self.remaining_chunks = set(range(protocol.NUM_CHUNKS))
                            self.bitmap = 0
                            self.chunks_req.clear()
                            self.map_complete_sent = False
                            self.complete_pending = False
                            self.complete_acknowledged = False
                            self.linger_until = None
                            self.manifest_digest = None
                            self.last_map_complete_sent = 0.0
                            self.completion_time_ms = None

                case protocol.MessageType.CHUNK_REQ:
                    # CHUNK_REQ body is a validated int chunk id.
                    chunk_id = pkt.body
                    with self._state_lock:
                        has_chunk = protocol.has(self.bitmap, chunk_id)
                        chunk_bytes = self.chunks.get(chunk_id)
                        # Solution 2 validation: while lingering after completion
                        # keep serving as long as peers ask for chunks. Resetting
                        # the linger deadline per request lets fast clients 3 & 4
                        # outlast slow clients 1 & 2 in the asymmetric-delay run
                        # instead of leaving early and forcing server re-seeds.
                        if self.linger_until is not None:
                            self.linger_until = time.perf_counter() + LEAVE_LINGER_SECONDS
                    if has_chunk and chunk_bytes is not None:
                        # Reply with a typed CHUNK_DATA body via encode_packet().
                        chunk = protocol.ChunkData(chunk_id, chunk_bytes)
                        data_packet = protocol.encode_packet(
                            protocol.MessageType.CHUNK_DATA,
                            peer_id=self.id,
                            sequence_number=self.next_seq(),
                            body=chunk,
                        )
                        self._send_packet(
                            client_socket,
                            data_packet,
                            address,
                            protocol.MessageType.CHUNK_DATA,
                            chunk_payload_bytes=len(chunk_bytes),
                        )
                    print(
                        f"CLIENT ID = {self.id}: received a REQUEST from {pkt.peer_id} "
                        f"for CHUNK: {chunk_id}! ({time.ctime(time.time())})\n"
                    )

                case protocol.MessageType.HEARTBEAT_ACK:
                    # Solution 2: look up RTT by (peer_id, sequence_number) instead
                    # of a list position, which also avoids stale/mismatched lookups.
                    with self._state_lock:
                        sent = self.ping_sent.pop(
                            (pkt.peer_id, pkt.sequence_number), None
                        )
                        peer = self.peers_list.get(pkt.peer_id)
                    if sent is not None and peer is not None:
                        # Solution 2 validation: store RTT + ACK counters on the
                        # peer object so selection and mean_rtt_per_peer metrics
                        # are maintained by the dynamic peer selection algorithm.
                        peer.record_heartbeat_ack(time.perf_counter() - sent)
                        # Fixed undefined "last_heard" from main to self.last_heard.
                        self._mark_heard(pkt.peer_id)
                    # TODO for ABDO if the client doesnt reply the value wont change
                    # (a lost/unanswered heartbeat is now counted by rtt_measurement)

                case protocol.MessageType.LEAVE:
                    # Solution 2 validation: a peer that finished and lingered
                    # has now left; stop considering it as a chunk source. If a
                    # LEAVE is lost, the liveness timeout removes it instead.
                    with self._state_lock:
                        self.peers_list.pop(pkt.peer_id, None)
                        self.last_heard.pop(pkt.peer_id, None)
                        for key in [
                            key for key in self.ping_sent if key[0] == pkt.peer_id
                        ]:
                            self.ping_sent.pop(key, None)
                    print(
                        f"CLIENT ID = {self.id}: peer {pkt.peer_id} LEFT the swarm "
                        f"({time.ctime(time.time())})\n"
                    )

                case protocol.MessageType.ERROR:
                    print(
                        f"CLIENT ID = {self.id}: received ERROR code {pkt.body} "
                        f"from {address}"
                    )

    def metrics_snapshot(self) -> dict:
        """Return PDF metric values for this client (JSON-safe)."""
        snapshot = self.metrics.snapshot()
        with self._state_lock:
            # Use the archive so peers that already left gracefully still show
            # their mean RTT in the final experiment metrics.
            peers = list(self._peer_archive.values())
            if not peers:
                peers = list(self.peers_list.values())
        rtt_by_peer: dict[str, float | None] = {}
        loss_by_peer: dict[str, float] = {}
        for peer in peers:
            if peer.id == self.id:
                continue
            mean_ms = peer.mean_rtt_ms()
            rtt_by_peer[str(peer.id)] = round(mean_ms, 3) if math.isfinite(mean_ms) else None
            loss_by_peer[str(peer.id)] = round(peer.loss_rate(), 4)
        finite_rtts = [v for v in rtt_by_peer.values() if v is not None]
        snapshot.update(
            {
                "client_id": self.id,
                "completion_time_ms": self.completion_time_ms,
                "mean_rtt_per_peer_ms": rtt_by_peer,
                "mean_rtt_ms_overall": (
                    round(sum(finite_rtts) / len(finite_rtts), 3)
                    if finite_rtts
                    else None
                ),
                "heartbeat_loss_rate_per_peer": loss_by_peer,
                "map_complete_acknowledged": self.complete_acknowledged,
                "remaining_chunks": len(self.remaining_chunks),
            }
        )
        return snapshot


if __name__ == "__main__":
    client = Client("127.0.0.1", 8000)
    client.start_client()
