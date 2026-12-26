# ctypes is no longer needed because timestamps use regular integers.
import socket
import pickle
import time
import hmac
from collections import Counter, defaultdict
import threading
import protocol
from peer_details import peer_details as pd

# The server introduces peers, seeds map chunks and checks completed maps.
# Most chunk exchanges happen directly between clients after registration.
class Server:
    SERVER_PORT = 8000
    peers_list: dict[int, pd] = {}
    payload = 0
    id_counter = 0
    sequence_number = 0
    shutdown_event = threading.Event()
    server_time = 0

    def __init__(self, port: int, payload: bytes, manifest: str):
        self.SERVER_PORT = port
        self.payload = payload
        self.manifest = manifest

    def verify_client_manifest(self, client_manifest_hex: str):
        # Compare the client's final map digest with the server's expected digest.
        is_valid = hmac.compare_digest(self.manifest, client_manifest_hex)
        return is_valid

    def launch_startup_thread(self):
        # Start the server in the background so the launcher can start clients.
        startup_thread = threading.Thread(target=self.start_server)
        startup_thread.start()
        return startup_thread

    def start_server(self):
        # One UDP socket is shared by the receive loop and the seeding loop.
        #   incoming messages -> mainloop()   seed chunks -> seedloop()
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.server_time = protocol.now_ms()  #changed it to self.server_time = protocol.now_ms() instead of using ctypes.c_int32(int(time.time() * 1000)) because we are using regular integers now instead of ctypes
        server_socket.bind(('', self.SERVER_PORT))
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

    def seedloop(self, server_socket):
        # Seeding flow
        #   peer inventories -> count chunk availability -> choose a target
        #       -> send CHUNK_DATA -> remember what was sent -> repeat
        # sent_chunks records which chunks were sent to each peer in this loop.
        sent_chunks = defaultdict(list)
        active_peers = []
        not_sent_for = 0

        while not self.shutdown_event.is_set():
            # The current limiter sends a batch of 95 chunks, then sleeps.
            # Its count covers chunks, not header or serialized-message bytes.

            if not_sent_for > 5:
                print("SERVER: haven't sent for 5 iterations, sleeping for a second.")
                time.sleep(1)
                not_sent_for = 0
            else:
                iteration_time = time.time_ns()
                peers = list(self.peers_list.values())

                # Active peers are clients that have not reported completion.
                if len(self.peers_list) > 0:
                    active_peers = [peer for peer in peers if peer.done == False]

                if len(self.peers_list) > 0 and not active_peers:
                    # Once every registered peer is marked done, stop both loops.
                    print("SERVER: All clients finished! Shutting down server...")
                    for peer in self.peers_list.values():
                        for i in range(3):
                            header = protocol.pack_header(1, protocol.MessageType.LEAVE, 0, 0, 0, timestamp_delta= protocol.delta(self.server_time))
                            server_socket.sendto(header , peer.address)
                            time.sleep(0.1)
                    self.shutdown_event.set()
                    break

                if not active_peers:
                    time.sleep(1)
                    continue

                active_ids = [peer.id for peer in active_peers]
                print(f"SERVER: current ACTIVE PEERS: {active_ids}")

                poorest_client = min(
                    active_peers,
                    key=lambda peer: peer.latest_bitmap.bit_count()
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
                sorted_chunks = [chunk for chunk in sorted(range(protocol.NUM_CHUNKS), key=lambda x: bit_counts[x]) if chunk not in sent_chunks[poorest_client.id]]

                if not sorted_chunks:
                    sent_chunks[poorest_client.id].clear()
                    not_sent_for = not_sent_for + 1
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
                    not_sent_for = not_sent_for + 1
                    continue

                peer, chunk = target
                # Convert the chunk index into a byte offset in the full map.
                # Example: chunk 3 starts at byte 3 * CHUNK_SIZE.
                start = chunk * protocol.CHUNK_SIZE
                msg = pickle.dumps((chunk, self.payload[start:start + protocol.CHUNK_SIZE]))
                header = protocol.pack_header(1, protocol.MessageType.CHUNK_DATA, 0, 0, len(msg), timestamp_delta= protocol.delta(self.server_time))
                server_socket.sendto(header + msg, peer.address)
                sent_chunks[peer.id].append(chunk)
                print(f"SERVER: sent chunk {chunk} to poorest client {peer.id}")
                print(f"{time.time_ns() - iteration_time} nanoseconds elapsed")
                #50kbps is 6250 byteps
                #6250  -> 1sec
                #payload -> ?sec
                time.sleep(len(header + msg) / 6250)
                

    def mainloop(self, server_socket):
        # Receive flow
        #   UDP datagram -> decode header -> dispatch by message type
        #       JOIN         -> register and share peer information
        #       CHUNK_BITMAP -> update the peer's inventory
        #       MAP_COMPLETE -> compare digests and acknowledge
        while not self.shutdown_event.is_set():
            try:
                message, address = server_socket.recvfrom(1200)
            except socket.timeout:
                continue
            except OSError as exc:
                print(f"SERVER: socket error: {exc}")
                continue
            # Doing try except here because unpack_packet can raise a ProtocolError if the packet is invalid. We want to catch that and continue listening for valid packets.
            try:
                (protocol_id, version, message_type, sequence_number,
                peer_id, payload_length, timestamp), payload = protocol.unpack_packet(message)
            except protocol.ProtocolError as exc:
                print(f"SERVER: dropped invalid packet from {address}: {exc}")
                continue
            print("SERVER: received a message from client!")

            match message_type:
                case protocol.MessageType.JOIN:
                    # Assign a new ID to a previously unseen address. Tell the
                    # existing peers about the newcomer, then send the registry
                    # to the newcomer so it can contact the others directly.
                    print("SERVER: peer has joined the server!")
                    notexist =not any(peer.address == address for peer in self.peers_list.values())
                    if notexist:
                        self.id_counter = self.id_counter + 1
                        new_peer = pd(address[0], address[1], id=self.id_counter)
                        msg = pickle.dumps(new_peer)
                        header = protocol.pack_header(1, protocol.MessageType.PEER_LIST, sequence_number, 0, len(msg), timestamp_delta=protocol.delta(self.server_time)) # changed this since we using int instead of ctypes.c_int32 now
                        for peer in self.peers_list.values():
                            server_socket.sendto((header + msg), peer.address)
                        self.peers_list[self.id_counter] = new_peer


                    msg = pickle.dumps(self.peers_list)
                    header = protocol.pack_header(1, protocol.MessageType.PEER_LIST, sequence_number, 0, len(msg), timestamp_delta=protocol.delta(self.server_time))
                    server_socket.sendto((header + msg), address)
                    print("SERVER: peers list was sent!")
                    
                case protocol.MessageType.MAP_COMPLETE:
                    # A client sends its final digest after assembling the map.
                    # A matching digest marks that peer as done.
                    #   client -> MAP_COMPLETE -> server
                    #   client <- COMPLETE_ACK <- server
                    manifest = pickle.loads(payload)
                    is_valid = self.verify_client_manifest(manifest)
                    if is_valid:
                        payload = pickle.dumps(is_valid)
                        print(f"SERVER: Client {peer_id} has completed the map!")
                        self.peers_list[peer_id].done = True
                        for peer in self.peers_list.values():
                            if not self.peers_list[peer.id].done:
                                msg = pickle.dumps(self.peers_list[peer_id])
                                header = protocol.pack_header(1, protocol.MessageType.PEER_LIST, sequence_number, 0, len(msg), timestamp_delta= protocol.delta(self.server_time))
                                server_socket.sendto(header + msg, peer.address)
                    else:
                        payload = pickle.dumps(is_valid)

                    header = protocol.pack_header(1, protocol.MessageType.COMPLETE_ACK, sequence_number, 0, len(payload), timestamp_delta= protocol.delta(self.server_time))
                    server_socket.sendto(header + payload, address)
                    
                case protocol.MessageType.CHUNK_BITMAP:
                    # Save the advertised bitset so the seeding loop can see 
                    # which chunks this peer already has.
                    bitmap = protocol.unpack_bitmap(payload)
                    if peer_id in self.peers_list:
                        self.peers_list[peer_id].latest_bitmap = bitmap

if __name__ == "__main__":
    server = Server(Server.SERVER_PORT)
    server.start_server()
