# ctypes is no longer needed because timestamps use regular integers.
import socket
import pickle
import time
import hmac
from collections import Counter, defaultdict
import threading
import protocol
from peer_details import peer_details as pd
from payload import generate_synthetic_payload 

# The server introduces peers, seeds map chunks and checks completed maps.
# Most chunk exchanges happen directly between clients after registration.
class Server:
    SERVER_PORT = 8000
    payload = 0
    sequence_number = 0
    server_time = 0

    def __init__(self, port: int, payload: bytes, manifest: str):
        self.SERVER_PORT = port
        self.payload = payload
        self.manifest = manifest
        self.peers_list: dict[int, pd] = {}
        self.id_counter = 0
        self.shutdown_event = threading.Event()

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
        # sent_chunks records the last send time for each peer/chunk so missing chunks can be retried. 
        sent_chunks = defaultdict(dict) # map peer_id -> chunk_id -> last_sent_time. This is used to avoid sending the same chunk to the same peer too frequently.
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
                for peer in peers:  
                    for chunk in list(sent_chunks[peer.id]):  
                        if protocol.has(peer.latest_bitmap, chunk):  
                            sent_chunks[peer.id].pop(chunk, None)  # clean up sent_chunks for chunks that the peer has received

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

                # Prefer rare chunks; the per-peer retry check below decides when a missing chunk can be resent. 
                sorted_chunks = sorted(range(protocol.NUM_CHUNKS), key=lambda x: bit_counts[x]) #sorted_chunks is a list of chunk indices sorted by their rarity across all peers. Chunks that are less common (rarer) will appear earlier in the list, making them more likely to be sent first.

                target = None
                # Try peers with fewer chunks first. Pick a missing candidate
                # that is missing and either new or due for retry. 
                for peer in sorted(active_peers, key=lambda p: p.latest_bitmap.bit_count()):
                    for chunk in sorted_chunks:
                        last_sent = sent_chunks[peer.id].get(chunk) #last_sent is the last time this chunk was sent to this peer. If it hasn't been sent before, last_sent will be None.
                        if not protocol.has(peer.latest_bitmap, chunk) and (last_sent is None or time.monotonic() - last_sent >= 1): # this checks if the peer does not have the chunk and either it has never been sent before or it has been at least 1 seconds since it was last sent to this peer.
                            target = (peer, chunk)
                            break
                    if target:
                        break

                if target is None:
                    not_sent_for = not_sent_for + 1
                    time.sleep(0.05)  # Sleep briefly to avoid busy waiting when no chunks are available to send.
                    continue

                peer, chunk = target
                # Convert the chunk index into a byte offset in the full map.
                # Example: chunk 3 starts at byte 3 * CHUNK_SIZE.
                start = chunk * protocol.CHUNK_SIZE
                msg = pickle.dumps((chunk, self.payload[start:start + protocol.CHUNK_SIZE]))
                header = protocol.pack_header(1, protocol.MessageType.CHUNK_DATA, 0, 0, len(msg), timestamp_delta= protocol.delta(self.server_time))
                server_socket.sendto(header + msg, peer.address)
                sent_chunks[peer.id][chunk] = time.monotonic() # Record the send time for this chunk to this peer so it won't be resent too quickly.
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
                    print("SERVER: peer has joined the server!")

                    # Check whether this client has already joined.
                    assigned_id = next(
                        (
                            peer.id
                            for peer in self.peers_list.values()
                            if peer.address == address
                        ),
                        None
                    )

                    # Assign an ID only if this is a new client.
                    if assigned_id is None:
                        self.id_counter += 1

                        new_peer = pd(
                            address[0],
                            address[1],
                            id=self.id_counter
                        )

                        assigned_id = new_peer.id

                        # Notify existing peers about the newcomer.
                        msg = pickle.dumps(new_peer)

                        header = protocol.pack_header(
                            1,
                            protocol.MessageType.PEER_LIST,
                            sequence_number,
                            0,
                            len(msg),
                            timestamp_delta=protocol.delta(self.server_time)
                        )

                        for peer in self.peers_list.values():
                            server_socket.sendto(header + msg, peer.address)

                        self.peers_list[assigned_id] = new_peer

                    # Send the complete peer registry to the joining client.
                    msg = pickle.dumps(self.peers_list)

                    header = protocol.pack_header(
                        1,
                        protocol.MessageType.PEER_LIST,
                        sequence_number,
                        assigned_id,  # Tell the client its own assigned ID!
                        len(msg),
                        timestamp_delta=protocol.delta(self.server_time)
                    )

                    server_socket.sendto(header + msg, address)

                    print(f"SERVER: sent peer list to client {assigned_id}!")

                    
                case protocol.MessageType.MAP_COMPLETE:
                    # A client sends its final digest after assembling the map.
                    # A matching digest marks that peer as done.
                    #   client -> MAP_COMPLETE -> server
                    #   client <- COMPLETE_ACK <- server
                    if peer_id not in self.peers_list:
                        print(f"SERVER: ignored MAP_COMPLETE from unknown peer {peer_id}") # this should not happen, but if it does, we ignore the message.
                        continue 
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
                    try:  
                        bitmap = protocol.unpack_bitmap(payload)
                    except (ValueError, TypeError) as exc: # checking for ValueError and TypeError because unpack_bitmap can raise these exceptions if the payload is malformed or not a valid bitmap. We want to catch those and continue listening for valid packets.
                        print(f"SERVER: dropped malformed bitmap from peer {peer_id}: {exc}") 
                        continue 
                    if peer_id in self.peers_list:
                        self.peers_list[peer_id].latest_bitmap = bitmap

if __name__ == "__main__":
    payload, manifest = generate_synthetic_payload(size_bytes=16384)  #64*64 grid, each cell is (r,g,b,a), each color needs 2^8 bits, so each cell is 32 bits or 4 bytes, 64*64 cells * 4 bytes = 16,384 bytes
    server = Server(Server.SERVER_PORT, payload, manifest)  
    server.start_server()  
