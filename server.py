import hmac
import itertools
import socket
import threading
import time
from collections import Counter, defaultdict

import protocol
from peer_details import peer_details as pd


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
        self.manifest = manifest
        self.peers_list: dict[int, pd] = {}
        self.id_counter = 0
        self.shutdown_event = threading.Event()
        # Solution 2 addition: sequence numbers for server-originated packets.
        self._seq_counter = itertools.count()

    def next_seq(self) -> int:
        # Header sequence field is uint16; wrap modulo 65536.
        return next(self._seq_counter) & 0xFFFF

    def verify_client_manifest(self, client_manifest_digest: bytes):
        # Compare the client's final map digest with the server's expected digest.
        # Solution 2: both sides are raw 32-byte digests (no pickled hex string).
        return hmac.compare_digest(self.manifest, client_manifest_digest)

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

    #95 chunks per second is 64 bytes * 95 * 8 bits / 1000 = 48.64 kilobits
    # Solution 2 keeps a byte-based token bucket under the PDF 50 kbps limit.
    def seedloop(self, server_socket):
        # Token bucket: 6000 bytes/s = 48 kbps of 78-byte CHUNK_DATA packets,
        # leaving headroom under the PDF's 50 kbps hard outbound limit for control packets.
        # (78 bytes = 12-byte header + 66-byte typed CHUNK_DATA body.)
        rate_bytes_per_second = 6000.0
        packet_bytes = protocol.HEADER_SIZE + protocol.CHUNK_DATA_SIZE  # 78 bytes
        burst_bytes = packet_bytes * 2
        tokens = float(packet_bytes)
        last_refill = time.perf_counter()

        # Seeding flow
        #   peer inventories -> count chunk availability -> choose a target
        #       -> send CHUNK_DATA -> remember what was sent -> repeat
        # sent_chunks records which chunks were sent to each peer in this loop.
        sent_chunks = defaultdict(list)
        active_peers: list[pd] = []

        # Old limiter comments kept for history:
        # The current limiter sends a batch of 95 chunks, then sleeps.
        # Its count covers chunks, not header or serialized-message bytes.
        # Solution 2 replaced that with the token bucket above, which charges
        # len(packet) (full wire bytes) per send.
        while not self.shutdown_event.is_set():
            now = time.perf_counter()
            # Refill tokens according to elapsed real time, capped at burst size.
            tokens = min(burst_bytes, tokens + (now - last_refill) * rate_bytes_per_second)
            last_refill = now
            if tokens < packet_bytes:
                wait = (packet_bytes - tokens) / rate_bytes_per_second
                time.sleep(max(0.001, min(wait, 0.02)))
                continue

            peers = list(self.peers_list.values())
            # Active peers are clients that have not reported completion.
            active_peers = [peer for peer in peers if peer.done == False]

            if len(self.peers_list) > 0 and not active_peers:
                # Once every registered peer is marked done, stop both loops.
                print("SERVER: All clients finished! Shutting down server...")
                self.shutdown_event.set()
                break

            if not active_peers:
                time.sleep(0.05)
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

            # Prefer rare chunks, excluding those already sent to the peer
            # used to build this candidate list.
            sorted_chunks = [
                chunk for chunk in sorted(range(protocol.NUM_CHUNKS), key=lambda x: bit_counts[x])
                if chunk not in sent_chunks[poorest_client.id]
            ]
            if not sorted_chunks:
                sent_chunks[poorest_client.id].clear()
                continue

            target = None
            # Try peers with fewer chunks first. Pick a missing candidate
            # that this peer has not already been sent in the current list.
            for peer in sorted(active_peers, key=lambda p: p.latest_bitmap.bit_count()):
                for chunk in sorted_chunks:
                    if not (peer.latest_bitmap >> chunk) & 1 and chunk not in sent_chunks[peer.id]:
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
            # Solution 2: typed ChunkData body replaces pickle.dumps((chunk, data)).
            chunk_data = protocol.ChunkData(
                chunk_id=chunk,
                data=self.payload[start:start + protocol.CHUNK_SIZE],
            )
            # encode_packet() computes header fields and the 66-byte body together.
            packet = protocol.encode_packet(
                protocol.MessageType.CHUNK_DATA,
                peer_id=0,  # peer_id 0 identifies the server as sender
                sequence_number=self.next_seq(),
                body=chunk_data,
            )
            server_socket.sendto(packet, peer.address)
            # Charge the full datagram size (header + body), not only chunk bytes.
            tokens -= len(packet)
            sent_chunks[peer.id].append(chunk)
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
                print(f"SERVER: dropped invalid packet from {address}: {exc}")
                continue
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
                        new_peer = pd(address[0], address[1], id=self.id_counter)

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
                            server_socket.sendto(update_packet, peer.address)

                        self.peers_list[self.id_counter] = new_peer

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
                    server_socket.sendto(registry_packet, address)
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
                    if is_valid:
                        print(f"SERVER: Client {pkt.peer_id} has completed the map!")
                        self.peers_list[pkt.peer_id].done = True
                        # Notify every unfinished peer of the updated PeerRecord via
                        # PEER_UPDATE (typed single record, not overloaded PEER_LIST).
                        update_body = self.peers_list[pkt.peer_id].to_record()
                        for peer in list(self.peers_list.values()):
                            if peer.id == pkt.peer_id or peer.done:
                                continue
                            update_packet = protocol.encode_packet(
                                protocol.MessageType.PEER_UPDATE,
                                peer_id=0,
                                sequence_number=self.next_seq(),
                                body=update_body,
                            )
                            server_socket.sendto(update_packet, peer.address)

                    # COMPLETE_ACK body is a validated bool (1 byte on the wire).
                    # changed this since we using int instead of ctypes.c_int32 now
                    ack_packet = protocol.encode_packet(
                        protocol.MessageType.COMPLETE_ACK,
                        peer_id=0,
                        sequence_number=self.next_seq(),
                        body=is_valid,
                    )
                    server_socket.sendto(ack_packet, address)

                case protocol.MessageType.CHUNK_BITMAP:
                    # Save the advertised bitset so the seeding loop can see
                    # which chunks this peer already has.
                    # Solution 2: pkt.body is already a validated 256-bit int.
                    if pkt.peer_id in self.peers_list:
                        self.peers_list[pkt.peer_id].latest_bitmap = pkt.body

                case _:
                    # Other valid message types are not handled by the server.
                    pass


if __name__ == "__main__":
    server = Server(Server.SERVER_PORT, b"", b"\x00" * protocol.MANIFEST_SIZE)
    server.start_server()
