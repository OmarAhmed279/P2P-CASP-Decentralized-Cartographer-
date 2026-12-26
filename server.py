import hmac
import itertools
import socket
import threading
import time
from collections import Counter, defaultdict, deque

import protocol
from metrics import PacketLogger, TrafficMetrics
from peer_details import peer_details as pd


# PDF constraint: hard server outbound bandwidth limit is 50 kbps total.
# Token-bucket math: 5800 bytes/s * 8 = 46.4 kbps refill plus at most 195 bytes
# (2.5 chunks) of burst in any 1-second window gives a peak of
# (5800 + 195) * 8 / 1000 = 47.96 kbps, strictly below the 50 kbps cap.
# Control traffic (PEER_LIST/PEER_UPDATE/COMPLETE_ACK) shares this bucket too.
SERVER_OUTBOUND_RATE_BYTES_PER_SECOND = 5800.0
SERVER_OUTBOUND_BURST_BYTES = 195.0
# Server-side liveness: clients advertise CHUNK_BITMAP every 0.25 s, so 2 s of
# silence (8 missed advertisements) means a peer was killed/churned and should
# be dropped from seeding and registry state. Also applied to completed peers
# that died before their LEAVE arrived.
SERVER_PEER_TIMEOUT_SECONDS = 2.0
# A seed packet is retried only after this long if the peer still does not
# advertise the chunk; this recovers from 5% loss without excessive duplication.
SERVER_RESEND_AFTER_SECONDS = 1.0
# Solution 2 validation: asymmetric-delay routing. The server records how long
# each client takes between receiving PEER_LIST and sending its first
# CHUNK_BITMAP (one bootstrap control round trip). Seeding targets within this
# margin of the fastest bootstrap peer are preferred; delayed clients still
# receive chunks through P2P pulls from the unimpaired peers instead of being
# seeded directly, keeping >75% of P2P transfers on the low-latency peers.
SERVER_SEED_RESPONSIVENESS_WINDOW_SECONDS = 0.10


# ctypes is no longer needed because timestamps use regular integers.
# Solution 2: pickle was removed from network payloads; every send/recv now uses
# protocol.encode_packet()/decode_packet() with typed message bodies.
def _disable_udp_connreset(sock: socket.socket) -> None:
    """Avoid Windows ICMP port-unreachable errors surfacing as recvfrom errors."""
    # On Windows a previous sendto to a closed peer makes the next recvfrom raise
    # ConnectionResetError (WSAECONNRESET). Turning off SIO_UDP_CONNRESET keeps
    # both server loops alive on Windows and Linux.
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        try:
            sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        except OSError:
            pass


# The server introduces peers, seeds map chunks and checks completed maps.
# Most chunk exchanges happen directly between clients after registration.
class Server:
    SERVER_PORT = 8000

    def __init__(self, port: int, payload: bytes, manifest: bytes | str):
        self.SERVER_PORT = port
        self.payload = payload
        # The wire format carries a raw 32-byte SHA-256 digest; allow hex for convenience.
        if isinstance(manifest, str):
            manifest = bytes.fromhex(manifest)
        if not isinstance(manifest, (bytes, bytearray, memoryview)):
            raise ValueError("manifest must be 32 raw digest bytes or a hex string")
        manifest = bytes(manifest)
        if len(manifest) != protocol.MANIFEST_SIZE:
            raise ValueError(
                f"manifest must be exactly {protocol.MANIFEST_SIZE} bytes"
            )
        self.manifest = manifest
        self.peers_list: dict[int, pd] = {}
        self.id_counter = 0
        self.shutdown_event = threading.Event()
        # Solution 2 addition: sequence numbers for server-originated packets.
        self._seq_counter = itertools.count()
        # Solution 2 validation: track when each peer was last heard from so a
        # killed client (churn scenario) is dropped from seeding/shutdown logic.
        self.peer_last_seen: dict[int, float] = {}
        self._removed_stale_peers = 0
        self._left_peers = 0
        self._completed_peer_ids: set[int] = set()
        # Solution 2 validation: only peers that have sent CHUNK_BITMAP are
        # seeding targets. If a client's PEER_LIST is dropped, the server still
        # re-ACKs its JOIN retries but does not push chunks before the client
        # has entered its receive loop and advertised its (empty) inventory.
        self._bitmap_received: set[int] = set()
        # Solution 2 validation: bootstrap responsiveness tracking used to
        # pick low-latency seeding targets (see SERVER_SEED_RESPONSIVENESS_WINDOW).
        self._registry_sent_at: dict[int, float] = {}
        self._bootstrap_lag_seconds: dict[int, float] = {}
        # Solution 2 validation: shutdown waits until every registered peer has
        # either sent LEAVE after completion or timed out, not merely until the
        # last MAP_COMPLETE is seen. That keeps the server alive to re-ACK a
        # completed client whose COMPLETE_ACK was dropped (5% loss scenario).
        self._session_started = False
        # PDF metrics + optional JSONL packet logging (Solution 2 addition).
        self.metrics = TrafficMetrics("server")
        self.logger = PacketLogger("server")
        # Shared token bucket for every server send (PDF 50 kbps total cap).
        self._budget_lock = threading.Lock()
        self._budget_condition = threading.Condition(self._budget_lock)
        self._budget_tokens = SERVER_OUTBOUND_BURST_BYTES
        self._budget_last = time.perf_counter()
        # Control packets get priority over chunk seeding so JOIN/PEER_LIST
        # cannot be starved by a stream of rate-limited CHUNK_DATA packets.
        self._critical_waiters = 0
        self._started_at = self._budget_last
        self._shutdown_at: float | None = None
        # Solution 2 validation: bandwidth metrics cover the active outbound
        # window (first send -> shutdown), not the launcher's 5 s pre-roll sleep.
        # Every send is timestamped so metrics_snapshot() can also report the
        # peak 1-second window (which must stay <= 50 kbps by construction).
        self._first_send_at: float | None = None
        self._send_history: deque[tuple[float, int]] = deque()

    def next_seq(self) -> int:
        # Header sequence field is uint16; wrap modulo 65536.
        return next(self._seq_counter) & 0xFFFF

    def verify_client_manifest(self, client_manifest_digest: bytes):
        # Compare the client's final map digest with the server's expected digest.
        # Solution 2: both sides are raw 32-byte digests (no pickled hex string).
        if not isinstance(client_manifest_digest, (bytes, bytearray, memoryview)):
            return False
        return hmac.compare_digest(self.manifest, bytes(client_manifest_digest))

    def _refill_budget_locked(self, now: float) -> None:
        """Refill the token bucket; caller must hold _budget_lock."""
        elapsed = now - self._budget_last
        self._budget_tokens = min(
            SERVER_OUTBOUND_BURST_BYTES,
            self._budget_tokens
            + elapsed * SERVER_OUTBOUND_RATE_BYTES_PER_SECOND,
        )
        self._budget_last = now

    def _consume_outbound_budget(self, nbytes: int, *, critical: bool = False) -> bool:
        """Wait until nbytes fit in the shared 50 kbps outbound token bucket.

        Solution 2 validation: the PDF places a hard 50 kbps limit on the TOTAL
        server outbound bandwidth, so PEER_LIST, PEER_UPDATE, COMPLETE_ACK and
        CHUNK_DATA all pass through this single byte-based limiter. Critical
        control messages (JOIN replies, PEER_UPDATE, COMPLETE_ACK) get priority
        so rate-limited chunk traffic cannot starve registration or completion.
        Returns False only when shutdown interrupts a non-critical wait.
        """
        if critical:
            # Register as a priority waiter before waiting: seedloop packets
            # pause while any control packet is waiting for budget.
            with self._budget_condition:
                self._critical_waiters += 1
                self._budget_condition.notify_all()
            try:
                while True:
                    with self._budget_condition:
                        self._refill_budget_locked(time.perf_counter())
                        if self._budget_tokens >= nbytes:
                            self._budget_tokens -= nbytes
                            return True
                        wait = max(
                            0.001,
                            (nbytes - self._budget_tokens)
                            / SERVER_OUTBOUND_RATE_BYTES_PER_SECOND,
                        )
                    # Critical control packets are still delivered even after
                    # the seed loop has begun shutting down.
                    time.sleep(wait)
            finally:
                with self._budget_condition:
                    self._critical_waiters -= 1
                    self._budget_condition.notify_all()

        while not self.shutdown_event.is_set():
            with self._budget_condition:
                # Yield budget to waiting control traffic.
                if self._critical_waiters > 0:
                    self._budget_condition.wait(timeout=0.01)
                    continue
                self._refill_budget_locked(time.perf_counter())
                if self._budget_tokens >= nbytes:
                    self._budget_tokens -= nbytes
                    return True
                wait = max(
                    0.001,
                    (nbytes - self._budget_tokens)
                    / SERVER_OUTBOUND_RATE_BYTES_PER_SECOND,
                )
                self._budget_condition.wait(timeout=wait)
        return False

    def _send_packet(
        self,
        server_socket: socket.socket,
        packet: bytes,
        address: tuple[str, int],
        msg_type: protocol.MessageType,
        chunk_payload_bytes: int = 0,
        *,
        critical: bool = False,
    ) -> bool:
        """Count/log and rate-limit every server datagram before sending it."""
        if not self._consume_outbound_budget(len(packet), critical=critical):
            return False
        sent_at = time.perf_counter()
        with self._budget_lock:
            if self._first_send_at is None:
                self._first_send_at = sent_at
            self._send_history.append((sent_at, len(packet)))
        self.metrics.record_sent(msg_type, len(packet), chunk_payload_bytes)
        self.logger.log("send", address, packet, msg_type)
        try:
            server_socket.sendto(packet, address)
            return True
        except OSError as exc:
            # Solution 2 fix: transient socket errors must not kill mainloop.
            print(f"SERVER: socket send error to {address}: {exc}")
            return False

    def _peak_1s_outbound_bytes(self) -> int:
        """Return the largest number of outbound bytes sent in any 1 s window."""
        # Sliding window over the timestamped send history (sorted by time).
        window_start = 0
        window_bytes = 0
        peak_bytes = 0
        for index, (sent_at, nbytes) in enumerate(self._send_history):
            window_bytes += nbytes
            while sent_at - self._send_history[window_start][0] > 1.0:
                window_bytes -= self._send_history[window_start][1]
                window_start += 1
            if window_bytes > peak_bytes:
                peak_bytes = window_bytes
        return peak_bytes

    def metrics_snapshot(self) -> dict:
        """Return PDF metric values for the server (JSON-safe)."""
        snapshot = self.metrics.snapshot()
        end_time = self._shutdown_at or time.perf_counter()
        with self._budget_lock:
            active_start = self._first_send_at or self._started_at
            send_count = len(self._send_history)
            peak_1s_bytes = self._peak_1s_outbound_bytes()
        elapsed = max(end_time - active_start, 1e-9)
        snapshot.update(
            {
                "port": self.SERVER_PORT,
                "elapsed_seconds": elapsed,
                # PDF acceptance: server bandwidth stays <= 50 kbps.
                "outbound_kbps": snapshot["bytes_sent"] * 8.0 / elapsed / 1000.0,
                # Peak 1-second window is the strictest practical cap check.
                "peak_1s_outbound_kbps": peak_1s_bytes * 8.0 / 1000.0,
                "send_events": send_count,
                "registered_peers": len(self.peers_list),
                "total_registered_peers": self.id_counter,
                "completed_peers": len(self._completed_peer_ids),
                "left_peers": self._left_peers,
                "removed_stale_peers": self._removed_stale_peers,
            }
        )
        return snapshot

    def launch_startup_thread(self):
        # Start the server in the background so the launcher can start clients.
        startup_thread = threading.Thread(target=self.start_server)
        startup_thread.start()
        return startup_thread

    def start_server(self):
        # One UDP socket is shared by the receive loop and the seeding loop.
        #   incoming messages -> mainloop()   seed chunks -> seedloop()
        #changed it to self.server_time = protocol.now_ms() instead of using ctypes.c_int32(int(time.time() * 1000)) because we are using regular integers now instead of ctypes
        # Solution 2 goes further and removes self.server_time; encode_packet()
        # stamps each packet with protocol.session_ms().
        self._started_at = time.perf_counter()
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _disable_udp_connreset(server_socket)
        server_socket.bind(("", self.SERVER_PORT))
        server_socket.settimeout(0.5)
        print(f"SERVER: Listening on port {self.SERVER_PORT}. {(time.ctime(time.time()))}")
        main_thread = threading.Thread(target=self.mainloop, args=(server_socket,))
        seeding_thread = threading.Thread(target=self.seedloop, args=(server_socket,))
        # Both loops run concurrently. Wait for them before closing the socket.
        main_thread.start()
        seeding_thread.start()
        main_thread.join()
        seeding_thread.join()
        server_socket.close()
        if self._shutdown_at is None:
            self._shutdown_at = time.perf_counter()
        # Flush/close the optional JSONL packet log for the server node.
        self.logger.close()

    #95 chunks per second is 64 bytes * 95 * 8 bits / 1000 = 48.64 kilobits
    # Solution 2 keeps a byte-based token bucket under the PDF 50 kbps limit.
    def seedloop(self, server_socket):
        # Solution 2 validation: _send_packet() enforces the shared byte-based
        # token bucket (5800 B/s = 46.4 kbps, peak 1 s <= 47.96 kbps) across
        # every server datagram. (78 bytes = 12-byte header + 66-byte typed
        # CHUNK_DATA body.)

        # Seeding flow
        #   peer inventories -> count chunk availability -> choose a target
        #       -> send CHUNK_DATA -> remember what was sent -> repeat
        # sent_chunks records which chunks were sent to each peer in this loop.
        # Solution 2 validation: map chunk_id -> send time so a lost seed packet
        # can be retried after SERVER_RESEND_AFTER_SECONDS without duplicates.
        sent_chunks: dict[int, dict[int, float]] = defaultdict(dict)
        # Solution 2 validation: a chunk seeded once is not immediately copied to
        # a second client; the other clients pull it through P2P. This keeps the
        # restricted seeder from duplicating its own seeds before bitmaps arrive
        # and lets all 256 unique chunks leave the server within the baseline SLA.
        global_seed_sent: dict[int, float] = {}
        active_peers: list[pd] = []

        # Old limiter comments kept for history:
        # The current limiter sends a batch of 95 chunks, then sleeps.
        # Its count covers chunks, not header or serialized-message bytes.
        # Solution 2 replaced that with the token bucket above, which charges
        # len(packet) (full wire bytes) per send.
        while not self.shutdown_event.is_set():
            now = time.perf_counter()

            # Solution 2 validation: expire peers that stopped advertising.
            # A hard-killed client is removed so it cannot keep the seed loop or
            # shutdown check waiting forever. Completed clients keep advertising
            # while they linger to serve peers, then LEAVE; if LEAVE is lost the
            # same timeout removes them so the server can still terminate.
            stale_ids = [
                peer.id for peer in list(self.peers_list.values())
                if now - self.peer_last_seen.get(peer.id, float("-inf"))
                > SERVER_PEER_TIMEOUT_SECONDS
            ]
            for peer_id in stale_ids:
                self.peers_list.pop(peer_id, None)
                self.peer_last_seen.pop(peer_id, None)
                self._bitmap_received.discard(peer_id)
                self._registry_sent_at.pop(peer_id, None)
                self._bootstrap_lag_seconds.pop(peer_id, None)
                sent_chunks.pop(peer_id, None)
                self._removed_stale_peers += 1
            if stale_ids:
                print(f"SERVER: removed inactive peer(s): {stale_ids}")

            peers = list(self.peers_list.values())
            # Active peers are clients that have not reported completion and
            # have advertised at least one CHUNK_BITMAP (so are really listening).
            active_peers = [
                peer for peer in peers
                if not peer.done and peer.id in self._bitmap_received
            ]

            # Solution 2 validation: dynamic seeding-target selection. Among
            # active peers, keep those whose bootstrap control round trip is
            # within 100 ms of the fastest measured peer, so clients 1 & 2 in
            # the asymmetric-delay scenario do not receive direct server seeds
            # when fast clients 3 & 4 are available. Peers without a bootstrap
            # sample (or when every sample is missing) remain eligible, and any
            # excluded peer still gets every chunk through P2P CHUNK_REQ.
            seed_targets = active_peers
            lag_samples = [
                self._bootstrap_lag_seconds[peer.id]
                for peer in active_peers
                if peer.id in self._bootstrap_lag_seconds
            ]
            if lag_samples:
                cutoff = (
                    min(lag_samples)
                    + SERVER_SEED_RESPONSIVENESS_WINDOW_SECONDS
                )
                responsive = [
                    peer for peer in active_peers
                    if peer.id not in self._bootstrap_lag_seconds
                    or self._bootstrap_lag_seconds[peer.id] <= cutoff
                ]
                if responsive:
                    seed_targets = responsive

            # Once a peer advertises a chunk, forget that seed entry so the
            # resend window only applies to chunks still missing on that peer.
            for peer in peers:
                delivered = [
                    chunk_id
                    for chunk_id in sent_chunks[peer.id]
                    if protocol.has(peer.latest_bitmap, chunk_id)
                ]
                for chunk_id in delivered:
                    del sent_chunks[peer.id][chunk_id]

            if self._session_started and not self.peers_list:
                # Every peer has left or been pruned; both loops can stop.
                if self._removed_stale_peers:
                    print(
                        "SERVER: All clients finished or timed out! Shutting down "
                        "server... (inactive peers were removed)"
                    )
                else:
                    print("SERVER: All clients finished! Shutting down server...")
                self._shutdown_at = time.perf_counter()
                self.shutdown_event.set()
                break

            if not active_peers:
                # All remaining registered peers are done/lingering: stay alive
                # to re-ACK dropped COMPLETE_ACKs and to process their LEAVE.
                time.sleep(0.02)
                continue

            # Pick the peer with the fewest chunks as the next seeding target.
            poorest_client = min(
                active_peers, key=lambda peer: peer.latest_bitmap.bit_count()
            )

            # Count how many peers advertise each chunk. A lower count means
            # the chunk is rarer across the current peer inventories.
            # Example: counts [2, 0, 1] favor chunk 1, then 2, then 0.
            bit_counts = Counter()
            for peer in peers:
                for pos in range(protocol.NUM_CHUNKS):
                    if (peer.latest_bitmap >> pos) & 1:
                        bit_counts[pos] += 1

            def recently_sent(peer_id: int, chunk_id: int) -> bool:
                sent_at = sent_chunks[peer_id].get(chunk_id)
                return (
                    sent_at is not None
                    and now - sent_at < SERVER_RESEND_AFTER_SECONDS
                )

            def globally_recent(chunk_id: int) -> bool:
                # True while this chunk was seeded to any client inside the
                # retry window; prevents seeding the same chunk to several
                # peers before their next CHUNK_BITMAP advertisement arrives.
                sent_at = global_seed_sent.get(chunk_id)
                return (
                    sent_at is not None
                    and now - sent_at < SERVER_RESEND_AFTER_SECONDS
                )

            # Prefer rare chunks, excluding chunks seeded to any peer inside the
            # retry window (they either arrived and will be advertised, or were
            # lost and become eligible for a retry when the window expires).
            # Seeding each unique chunk once lets all 256 chunks leave the
            # server in ~3.5 s; completed clients linger briefly so their last
            # chunks propagate to peers before they LEAVE.
            #
            # Solution 2 validation: the restricted seeder only considers chunks
            # that NO known peer holds yet (bit_counts == 0). Once any peer has
            # advertised a chunk, propagating it is the swarm's job; reseeding it
            # just because another peer still lacks it would duplicate server
            # copies, waste the 50 kbps budget and inflate duplicate metrics.
            # If a holder is killed/pruned, bit_counts drops back to 0 and the
            # server automatically re-seeds that chunk (churn recovery).
            sorted_chunks = [
                chunk for chunk in sorted(range(protocol.NUM_CHUNKS), key=lambda x: bit_counts[x])
                if bit_counts[chunk] == 0 and not globally_recent(chunk)
            ]
            if not sorted_chunks:
                # All candidate chunks were seeded recently; wait for the retry
                # window (or for the peer's next CHUNK_BITMAP) instead of clearing
                # the send history and creating duplicates.
                time.sleep(0.01)
                continue

            target = None
            # Try peers with fewer chunks first. Pick a missing candidate
            # that this peer has not already been sent in the current list.
            for peer in sorted(seed_targets, key=lambda p: p.latest_bitmap.bit_count()):
                for chunk in sorted_chunks:
                    if (
                        not (peer.latest_bitmap >> chunk) & 1
                        and not recently_sent(peer.id, chunk)
                    ):
                        target = (peer, chunk)
                        break
                if target:
                    break

            if target is None:
                time.sleep(0.01)
                continue

            peer, chunk = target
            # Convert the chunk index into a byte offset in the full map.
            # Example: chunk 3 starts at byte 3 * CHUNK_SIZE.
            start = chunk * protocol.CHUNK_SIZE
            chunk_bytes = self.payload[start:start + protocol.CHUNK_SIZE]
            if len(chunk_bytes) != protocol.CHUNK_SIZE:
                # Guard against a mis-sized synthetic payload instead of crashing.
                print("SERVER: payload is smaller than the configured map grid")
                self._shutdown_at = time.perf_counter()
                self.shutdown_event.set()
                break
            # Solution 2: typed ChunkData body replaces pickle.dumps((chunk, data)).
            chunk_data = protocol.ChunkData(
                chunk_id=chunk,
                data=chunk_bytes,
            )
            # encode_packet() computes header fields and the 66-byte body together.
            packet = protocol.encode_packet(
                protocol.MessageType.CHUNK_DATA,
                peer_id=0,  # peer_id 0 identifies the server as sender
                sequence_number=self.next_seq(),
                body=chunk_data,
            )
            if not self._send_packet(
                server_socket,
                packet,
                peer.address,
                protocol.MessageType.CHUNK_DATA,
                chunk_payload_bytes=len(chunk_bytes),
            ):
                break
            # Remember send time for the retry window; _send_packet already
            # charged the full datagram size to the shared token bucket.
            seeded_at = time.perf_counter()
            sent_chunks[peer.id][chunk] = seeded_at
            global_seed_sent[chunk] = seeded_at
            print(f"SERVER: sent chunk {chunk} to poorest client {peer.id}")

    def mainloop(self, server_socket):
        # Receive flow (old):
        #   UDP datagram -> decode header -> dispatch by message type
        # Receive flow (Solution 2):
        #   UDP datagram -> decode_packet() -> dispatch by message type
        #       JOIN         -> register and share peer information
        #       CHUNK_BITMAP -> update the peer's inventory
        #       MAP_COMPLETE -> compare digests and acknowledge
        while not self.shutdown_event.is_set():
            try:
                # Solution 2 fix: receive the full 1212-byte max datagram, not 1200.
                message, address = server_socket.recvfrom(protocol.MAX_PACKET_SIZE)
            except socket.timeout:
                continue
            except OSError as exc:
                # Solution 2: catch Windows ConnectionResetError and other transient
                # UDP receive errors instead of letting them kill the server loop.
                print(f"SERVER: socket receive error: {exc}")
                continue

            # Doing try except here because unpack_packet can raise a ProtocolError if the packet is invalid. We want to catch that and continue listening for valid packets.
            # Solution 2: decode_packet validates both header and typed body schema.
            try:
                pkt = protocol.decode_packet(message)
            except protocol.ProtocolError as exc:
                self.logger.log("recv", address, message, None)
                self.metrics.record_invalid_received(len(message))
                print(f"SERVER: dropped invalid packet from {address}: {exc}")
                continue
            chunk_payload_bytes = 0
            if pkt.msg_type == protocol.MessageType.CHUNK_DATA:
                chunk_payload_bytes = len(pkt.body.data)
            self.logger.log("recv", address, message, pkt.msg_type)
            self.metrics.record_received(
                pkt.msg_type, len(message), chunk_payload_bytes
            )
            if pkt.peer_id in self.peers_list:
                self.peer_last_seen[pkt.peer_id] = time.perf_counter()
            print("SERVER: received a message from client!")

            match pkt.msg_type:
                case protocol.MessageType.JOIN:
                    # Assign a new ID to a previously unseen address. Tell the
                    # existing peers about the newcomer, then send the registry
                    # to the newcomer so it can contact the others directly.
                    print("SERVER: peer has joined the server!")
                    existing = next(
                        (peer for peer in self.peers_list.values() if peer.address == address),
                        None,
                    )
                    if existing is None:
                        # Increment first so IDs start at 1; the client picks max ID.
                        self.id_counter = self.id_counter + 1
                        self._session_started = True
                        new_peer = pd(address[0], address[1], id=self.id_counter)
                        self.peer_last_seen[self.id_counter] = time.perf_counter()

                        # Tell existing peers about the newcomer.
                        # Solution 2: PEER_UPDATE has one typed PeerRecord body and is
                        # distinct from PEER_LIST's full list[PeerRecord] body.
                        update_body = new_peer.to_record()
                        for peer in list(self.peers_list.values()):
                            # Re-encode per send so each packet gets a fresh sequence
                            # number and timestamp (old code reused one header).
                            update_packet = protocol.encode_packet(
                                protocol.MessageType.PEER_UPDATE,
                                peer_id=0,
                                sequence_number=self.next_seq(),
                                body=update_body,
                            )
                            self._send_packet(
                                server_socket,
                                update_packet,
                                peer.address,
                                protocol.MessageType.PEER_UPDATE,
                                critical=True,
                            )

                        self.peers_list[self.id_counter] = new_peer
                    else:
                        self.peer_last_seen[existing.id] = time.perf_counter()

                    # Send the newcomer (or retrying client) the full peer registry.
                    # The registry is typed list[PeerRecord], serialized by protocol.py;
                    # this replaces the old manual pack_header/pickle payload logic.
                    registry = [peer.to_record() for peer in self.peers_list.values()]
                    registry_packet = protocol.encode_packet(
                        protocol.MessageType.PEER_LIST,
                        peer_id=0,
                        sequence_number=self.next_seq(),
                        body=registry,
                    )
                    # Remember when PEER_LIST was sent to this peer so the first
                    # CHUNK_BITMAP can be converted into a bootstrap-lag sample.
                    registry_peer = next(
                        (peer for peer in self.peers_list.values() if peer.address == address),
                        None,
                    )
                    self._send_packet(
                        server_socket,
                        registry_packet,
                        address,
                        protocol.MessageType.PEER_LIST,
                        critical=True,
                    )
                    if registry_peer is not None and registry_peer.id not in self._bitmap_received:
                        self._registry_sent_at[registry_peer.id] = time.perf_counter()
                    print("SERVER: peers list was sent!")

                case protocol.MessageType.MAP_COMPLETE:
                    # A client sends its final digest after assembling the map.
                    # A matching digest marks that peer as done.
                    #   client -> MAP_COMPLETE -> server
                    #   client <- COMPLETE_ACK <- server
                    if pkt.peer_id not in self.peers_list:
                        print(f"SERVER: MAP_COMPLETE from unknown peer {pkt.peer_id}")
                        continue
                    # Solution 2: decode_packet() already verified this is a 32-byte
                    # raw digest body; old code pickle.loads(payload) here.
                    manifest = pkt.body
                    is_valid = self.verify_client_manifest(manifest)
                    peer = self.peers_list[pkt.peer_id]
                    if is_valid:
                        was_done = peer.done
                        self._completed_peer_ids.add(pkt.peer_id)
                        print(f"SERVER: Client {pkt.peer_id} has completed the map!")
                        peer.done = True
                        # Notify every unfinished peer of the updated PeerRecord via
                        # PEER_UPDATE (typed single record, not overloaded PEER_LIST).
                        # Only announce once; retransmitted MAP_COMPLETE (lost ACK)
                        # only needs another COMPLETE_ACK.
                        if not was_done:
                            update_body = peer.to_record()
                            for other in list(self.peers_list.values()):
                                if other.id == pkt.peer_id or other.done:
                                    continue
                                update_packet = protocol.encode_packet(
                                    protocol.MessageType.PEER_UPDATE,
                                    peer_id=0,
                                    sequence_number=self.next_seq(),
                                    body=update_body,
                                )
                                self._send_packet(
                                    server_socket,
                                    update_packet,
                                    other.address,
                                    protocol.MessageType.PEER_UPDATE,
                                    critical=True,
                                )

                    # COMPLETE_ACK body is a validated bool (1 byte on the wire).
                    # changed this since we using int instead of ctypes.c_int32 now
                    ack_packet = protocol.encode_packet(
                        protocol.MessageType.COMPLETE_ACK,
                        peer_id=0,
                        sequence_number=self.next_seq(),
                        body=is_valid,
                    )
                    self._send_packet(
                        server_socket,
                        ack_packet,
                        address,
                        protocol.MessageType.COMPLETE_ACK,
                        critical=True,
                    )

                case protocol.MessageType.CHUNK_BITMAP:
                    # Save the advertised bitset so the seeding loop can see
                    # which chunks this peer already has.
                    # Solution 2: pkt.body is already a validated 256-bit int.
                    if pkt.peer_id in self.peers_list:
                        self.peers_list[pkt.peer_id].latest_bitmap = pkt.body
                        if pkt.peer_id not in self._bitmap_received:
                            sent_at = self._registry_sent_at.pop(pkt.peer_id, None)
                            if sent_at is not None:
                                self._bootstrap_lag_seconds[pkt.peer_id] = max(
                                    0.0, time.perf_counter() - sent_at
                                )
                        self._bitmap_received.add(pkt.peer_id)

                case protocol.MessageType.LEAVE:
                    # Solution 2 validation: a completed client leaves only after
                    # lingering to serve its last chunks; removing it here lets
                    # the server shut down promptly instead of waiting for the
                    # liveness timeout. The registration is gone, so a re-JOIN
                    # would allocate a fresh ID.
                    departed = self.peers_list.pop(pkt.peer_id, None)
                    self.peer_last_seen.pop(pkt.peer_id, None)
                    self._bitmap_received.discard(pkt.peer_id)
                    self._registry_sent_at.pop(pkt.peer_id, None)
                    self._bootstrap_lag_seconds.pop(pkt.peer_id, None)
                    if departed is not None:
                        self._left_peers += 1
                        print(
                            f"SERVER: peer {pkt.peer_id} left after completing; "
                            f"{len(self.peers_list)} peer(s) remain"
                        )

                case _:
                    # Other valid message types are not handled by the server.
                    pass


if __name__ == "__main__":
    payload = b"\x00" * (protocol.NUM_CHUNKS * protocol.CHUNK_SIZE)
    server = Server(Server.SERVER_PORT, payload, b"\x00" * protocol.MANIFEST_SIZE)
    server.start_server()
