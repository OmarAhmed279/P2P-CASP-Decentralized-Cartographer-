import hashlib
import itertools
import socket
import threading
import time

import protocol
from peer_details import peer_details as pd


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
        self.RTT_WAIT: int = 2
        # Old line removed: self.server_time = -1  #TODO: check if this is needed, if not remove it
        # Solution 2 removes server_time because encode_packet() stamps each packet.
        # Solution 2 addition: per-sender 16-bit sequence counter (one per worker).
        self._seq_counter = itertools.count()
        # Prevents sending MAP_COMPLETE more than once per completed bitmap.
        self.map_complete_sent = False

    def next_seq(self) -> int:
        # Sequence numbers are uint16 in the header; wrap around after 65535.
        return next(self._seq_counter) & 0xFFFF

    def compute_manifest_hash(self) -> bytes:
        missing = [i for i in range(protocol.NUM_CHUNKS) if i not in self.chunks]
        if missing:
            raise ValueError(
                f"Missing chunks: {missing[:10]} (total missing: {len(missing)})"
            )

        combined_digests = b"".join(
            hashlib.sha256(self.chunks[i]).digest()
            for i in range(protocol.NUM_CHUNKS)
        )
        # Solution 2 change: return the raw 32-byte SHA-256 digest, matching the
        # fixed 32-byte MAP_COMPLETE wire body (previously this was a hex string).
        return hashlib.sha256(combined_digests).digest()

    # Solution 2 addition: PEER_LIST and PEER_UPDATE now carry typed PeerRecords.
    # Convert each record back into the client's local peer_details object.
    def _merge_peer_record(self, record: protocol.PeerRecord) -> None:
        # Ignore our own record if the server ever echoes it back.
        if record.peer_id == self.id:
            return
        if record.peer_id in self.peers_list:
            peer = self.peers_list[record.peer_id]
            peer.address = (record.ip, record.port)
            peer.latest_bitmap = record.bitmap
            peer.done = record.done
        else:
            self.peers_list[record.peer_id] = pd.from_record(record)

    def launch_startup_thread(self):
        startup_thread = threading.Thread(target=self.start_client)
        startup_thread.start()
        return startup_thread

    def start_client(self):
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client_socket.settimeout(0.5)
        _disable_udp_connreset(client_socket)
        server_addr = (self.SERVER_IP, self.SERVER_PORT)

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
            client_socket.sendto(join_packet, server_addr)
            print(
                f"CLIENT ID = {self.id}: sent JOIN message to SERVER:"
                f"({self.SERVER_IP}:{self.SERVER_PORT})! ({time.ctime(time.time())})\n"
            )
            got_registry = False
            while True:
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
                    print(
                        f"CLIENT ID = {self.id}: dropped invalid packet from "
                        f"{address}: {exc}"
                    )
                    continue

                if pkt.msg_type == protocol.MessageType.PEER_LIST:
                    # PEER_LIST body is now list[PeerRecord], not a pickled dict.
                    self.peers_list = {
                        rec.peer_id: pd.from_record(rec) for rec in pkt.body
                    }
                    if not self.peers_list:
                        continue
                    # The server allocates IDs in order, so the highest ID is ours.
                    self.id = max(self.peers_list.keys())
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

    def request(self, client_socket):
        # doneTODO for ABDO : this one just for loops nonstop and it will "flood" and req all chunks again and again
        # Solution 2 keeps the shutdown_event + 0.01 s wait so the loop can stop cleanly.
        while not self.shutdown_event.is_set():
            if self.shutdown_event.wait(timeout=0.01):
                break
            for chunk_id in list(self.remaining_chunks): #TODO: only iterate on the remaining chunks
                if len(self.chunks_req) > 4:
                    continue
                if chunk_id in self.chunks_req:
                    # PDF: chunk TTL is 500 ms before asking another peer.
                    if time.perf_counter() - self.chunks_req[chunk_id] < 0.5:
                        continue
                # Find peers that have this chunk
                available_peers = [
                    peer for peer in self.rtt_list
                    if protocol.has(peer.latest_bitmap, chunk_id) and peer.done == False
                ]
                if not available_peers:
                    continue

                # Select the peer with the lowest RTT
                selected_peer = min(available_peers, key=lambda peer: peer.latest_rtt)
                # Send chunk request
                # Solution 2: CHUNK_REQ body is the raw chunk_id (2 bytes) through
                # encode_packet(), replacing pickle.dumps(chunk_id) + manual header.
                req_packet = protocol.encode_packet(
                    protocol.MessageType.CHUNK_REQ,
                    peer_id=self.id,
                    sequence_number=self.next_seq(),
                    body=chunk_id,
                )
                client_socket.sendto(req_packet, selected_peer.address)
                self.chunks_req[chunk_id] = time.perf_counter()
                print(
                    f"CLIENT ID = {self.id}: sent a REQUEST to {selected_peer.id} "
                    f"for {chunk_id}! ({time.ctime(time.time())})\n"
                )

    def rtt_measurement(self, client_socket):
        while not self.shutdown_event.is_set():
            others = [p for p in list(self.peers_list.values()) if p.id != self.id]
            now = time.perf_counter()
            # Peers not heard from for 3 heartbeat intervals are excluded from RTT choice.
            alive = [
                p for p in others
                if (now - self.last_heard.get(p.id, now)) < self.RTT_WAIT * 3
            ]
            self.rtt_list = sorted(alive, key=lambda p: p.latest_rtt)[:4]
            for peer in others:
                # Solution 2: sequence number is stored with the send time so
                # HEARTBEAT_ACK can be matched even when replies arrive out of order.
                seq = self.next_seq()
                self.ping_sent[(peer.id, seq)] = time.perf_counter()
                # Empty typed body; encode_packet() builds the full header.
                heartbeat = protocol.encode_packet(
                    protocol.MessageType.PEER_HEARTBEAT,
                    peer_id=self.id,
                    sequence_number=seq,
                )
                client_socket.sendto(heartbeat, peer.address)

            # Drop stale entries for heartbeats that were never acknowledged.
            cutoff = now - self.RTT_WAIT * 3
            self.ping_sent = {
                key: sent for key, sent in self.ping_sent.items() if sent >= cutoff
            }
            if self.shutdown_event.wait(self.RTT_WAIT):  # was 10
                break

    def bitmap_adv(self, client_socket):
        server_addr = (self.SERVER_IP, self.SERVER_PORT)
        while not self.shutdown_event.is_set():
            targets = [
                p.address for p in list(self.peers_list.values()) if p.id != self.id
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
                client_socket.sendto(bitmap_packet, addr)
            if self.shutdown_event.wait(0.5):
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
                print(f"CLIENT ID = {self.id}: dropped invalid packet from {address}: {exc}")
                continue

            # Solution 2 fix: heartbeat handling used an undefined local last_heard;
            # always update self.last_heard for a known non-self peer.
            if pkt.peer_id != self.id and pkt.peer_id in self.peers_list:
                self.last_heard[pkt.peer_id] = time.perf_counter()

            # Dispatch on the validated MessageType; pkt.body is already typed.
            match pkt.msg_type:
                case protocol.MessageType.CHUNK_BITMAP:
                    # CHUNK_BITMAP body is a validated 256-bit int.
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
                    client_socket.sendto(ack, address)
                    print(
                        f"CLIENT ID = {self.id}: received a HEARTBEAT from "
                        f"{pkt.peer_id}! ({time.ctime(time.time())})\n"
                    )

                case protocol.MessageType.CHUNK_DATA:
                    # CHUNK_DATA body is a typed ChunkData(chunk_id, 64-byte data).
                    chunk = pkt.body
                    chunk_id = chunk.chunk_id
                    # Duplicate suppression: only store a chunk not already in bitmap.
                    if not protocol.has(self.bitmap, chunk_id):
                        self.chunks[chunk_id] = chunk.data
                        self.bitmap = protocol.set_bit(self.bitmap, chunk_id)
                        self.remaining_chunks.discard(chunk_id)
                        self.chunks_req.pop(chunk_id, None)
                        print(
                            f"CLIENT ID = {self.id}: Received CHUNK: {chunk_id} from "
                            f"{pkt.peer_id if pkt.peer_id != 0 else 'SERVER'}! "
                            f"({time.ctime(time.time())})\n"
                        )

                    if (
                        self.bitmap.bit_count() == protocol.NUM_CHUNKS
                        and not self.map_complete_sent
                    ):
                        print(f"CLIENT ID = {self.id}: MAP completed! ({time.ctime(time.time())})\n")
                        # MAP_COMPLETE body is the raw 32-byte manifest digest.
                        manifest = protocol.encode_manifest(self.compute_manifest_hash())
                        complete_packet = protocol.encode_packet(
                            protocol.MessageType.MAP_COMPLETE,
                            peer_id=self.id,
                            sequence_number=pkt.sequence_number,
                            body=manifest,
                        )
                        self.map_complete_sent = True
                        client_socket.sendto(
                            complete_packet, (self.SERVER_IP, self.SERVER_PORT)
                        )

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
                        print(
                            f"CLIENT ID = {self.id}: SERVER acknowledged MAP completion "
                            f"with a YES, QUITTING! ({time.ctime(time.time())})\n"
                        )
                        self.shutdown_event.set()
                    else:
                        print(
                            f"CLIENT ID = {self.id}: SERVER acknowledged MAP completion "
                            f"with a NO, RESTARTING! ({time.ctime(time.time())})\n"
                        )
                        # Reset local map state so the client can retry assembly.
                        self.chunks.clear()
                        self.remaining_chunks = set(range(protocol.NUM_CHUNKS))
                        self.bitmap = 0
                        self.chunks_req.clear()
                        self.map_complete_sent = False

                case protocol.MessageType.CHUNK_REQ:
                    # CHUNK_REQ body is a validated int chunk id.
                    chunk_id = pkt.body
                    if protocol.has(self.bitmap, chunk_id):
                        # Reply with a typed CHUNK_DATA body via encode_packet().
                        chunk = protocol.ChunkData(chunk_id, self.chunks[chunk_id])
                        data_packet = protocol.encode_packet(
                            protocol.MessageType.CHUNK_DATA,
                            peer_id=self.id,
                            sequence_number=self.next_seq(),
                            body=chunk,
                        )
                        client_socket.sendto(data_packet, address)
                    print(
                        f"CLIENT ID = {self.id}: received a REQUEST from {pkt.peer_id} "
                        f"for CHUNK: {chunk_id}! ({time.ctime(time.time())})\n"
                    )

                case protocol.MessageType.HEARTBEAT_ACK:
                    # Solution 2: look up RTT by (peer_id, sequence_number) instead
                    # of a list position, which also avoids stale/mismatched lookups.
                    sent = self.ping_sent.pop(
                        (pkt.peer_id, pkt.sequence_number), None
                    )
                    if sent is not None and pkt.peer_id in self.peers_list:
                        self.peers_list[pkt.peer_id].latest_rtt = (
                            time.perf_counter() - sent
                        ) # TODO for ABDO if the client doesnt reply the value wont change
                        # Fixed undefined "last_heard" from main to self.last_heard.
                        self.last_heard[pkt.peer_id] = time.perf_counter()

                case protocol.MessageType.LEAVE:
                    pass

                case protocol.MessageType.ERROR:
                    print(
                        f"CLIENT ID = {self.id}: received ERROR code {pkt.body} "
                        f"from {address}"
                    )


if __name__ == "__main__":
    client = Client("127.0.0.1", 8000)
    client.start_client()
