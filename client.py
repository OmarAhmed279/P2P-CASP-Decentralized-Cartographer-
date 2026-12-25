import hashlib
import itertools
import socket
import threading
import time

import protocol
from peer_details import peer_details as pd


def _disable_udp_connreset(sock: socket.socket) -> None:
    """Avoid Windows ICMP port-unreachable errors surfacing as recvfrom errors."""
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        try:
            sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        except OSError:
            pass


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
        self.ping_sent: dict[tuple[int, int], float] = {}
        self.shutdown_event = threading.Event()
        self.chunks_req: dict[int, float] = {}
        self.last_heard: dict[int, float] = {}
        self.RTT_WAIT: int = 2
        self._seq_counter = itertools.count()
        self.map_complete_sent = False

    def next_seq(self) -> int:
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
        return hashlib.sha256(combined_digests).digest()

    def _merge_peer_record(self, record: protocol.PeerRecord) -> None:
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

        join_packet = protocol.encode_packet(
            protocol.MessageType.JOIN,
            peer_id=999,  # placeholder: client has not been assigned an id yet
            sequence_number=self.next_seq(),
        )

        # Send JOIN until the server returns the authoritative peer registry.
        while True:
            client_socket.sendto(join_packet, server_addr)
            print(
                f"CLIENT ID = {self.id}: sent JOIN message to SERVER:"
                f"({self.SERVER_IP}:{self.SERVER_PORT})! ({time.ctime(time.time())})\n"
            )
            got_registry = False
            while True:
                try:
                    msg, address = client_socket.recvfrom(protocol.MAX_PACKET_SIZE)
                except socket.timeout:
                    # Retry JOIN; the server resends the registry for known addresses.
                    break
                except OSError:
                    continue

                try:
                    pkt = protocol.decode_packet(msg)
                except protocol.ProtocolError as exc:
                    print(
                        f"CLIENT ID = {self.id}: dropped invalid packet from "
                        f"{address}: {exc}"
                    )
                    continue

                if pkt.msg_type == protocol.MessageType.PEER_LIST:
                    self.peers_list = {
                        rec.peer_id: pd.from_record(rec) for rec in pkt.body
                    }
                    if not self.peers_list:
                        continue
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
        while not self.shutdown_event.is_set():
            if self.shutdown_event.wait(timeout=0.01):
                break
            for chunk_id in list(self.remaining_chunks):
                if len(self.chunks_req) > 4:
                    continue
                if chunk_id in self.chunks_req:
                    # PDF: chunk TTL is 500 ms before asking another peer.
                    if time.perf_counter() - self.chunks_req[chunk_id] < 0.5:
                        continue
                available_peers = [
                    peer for peer in self.rtt_list
                    if protocol.has(peer.latest_bitmap, chunk_id) and peer.done == False
                ]
                if not available_peers:
                    continue

                selected_peer = min(available_peers, key=lambda peer: peer.latest_rtt)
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
            alive = [
                p for p in others
                if (now - self.last_heard.get(p.id, now)) < self.RTT_WAIT * 3
            ]
            self.rtt_list = sorted(alive, key=lambda p: p.latest_rtt)[:4]
            for peer in others:
                seq = self.next_seq()
                self.ping_sent[(peer.id, seq)] = time.perf_counter()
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
            if self.shutdown_event.wait(self.RTT_WAIT):
                break

    def bitmap_adv(self, client_socket):
        server_addr = (self.SERVER_IP, self.SERVER_PORT)
        while not self.shutdown_event.is_set():
            targets = [
                p.address for p in list(self.peers_list.values()) if p.id != self.id
            ]
            targets.append(server_addr)
            bitmap_packet = protocol.encode_packet(
                protocol.MessageType.CHUNK_BITMAP,
                peer_id=self.id,
                sequence_number=self.next_seq(),
                body=self.bitmap,
            )
            for addr in targets:
                client_socket.sendto(bitmap_packet, addr)
            if self.shutdown_event.wait(0.5):
                break

    def listen(self, client_socket):
        while not self.shutdown_event.is_set():
            try:
                msg, address = client_socket.recvfrom(protocol.MAX_PACKET_SIZE)
            except socket.timeout:
                continue
            except OSError:
                continue

            try:
                pkt = protocol.decode_packet(msg)
            except protocol.ProtocolError as exc:
                print(f"CLIENT ID = {self.id}: dropped invalid packet from {address}: {exc}")
                continue

            if pkt.peer_id != self.id and pkt.peer_id in self.peers_list:
                self.last_heard[pkt.peer_id] = time.perf_counter()

            match pkt.msg_type:
                case protocol.MessageType.CHUNK_BITMAP:
                    if pkt.peer_id in self.peers_list:
                        self.peers_list[pkt.peer_id].latest_bitmap = pkt.body

                case protocol.MessageType.PEER_HEARTBEAT:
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
                    chunk = pkt.body
                    chunk_id = chunk.chunk_id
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
                    for record in pkt.body:
                        self._merge_peer_record(record)

                case protocol.MessageType.PEER_UPDATE:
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
                        self.chunks.clear()
                        self.remaining_chunks = set(range(protocol.NUM_CHUNKS))
                        self.bitmap = 0
                        self.chunks_req.clear()
                        self.map_complete_sent = False

                case protocol.MessageType.CHUNK_REQ:
                    chunk_id = pkt.body
                    if protocol.has(self.bitmap, chunk_id):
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
                    sent = self.ping_sent.pop(
                        (pkt.peer_id, pkt.sequence_number), None
                    )
                    if sent is not None and pkt.peer_id in self.peers_list:
                        self.peers_list[pkt.peer_id].latest_rtt = (
                            time.perf_counter() - sent
                        )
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
