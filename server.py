# ctypes is no longer needed because timestamps use regular integers.
import socket
import pickle
import time
import hmac
from collections import Counter, defaultdict
import threading
import protocol
from peer_details import peer_details as pd
from payload import chunk_digest, generate_synthetic_payload  #i changed this sai

# The server introduces peers, seeds map chunks and checks completed maps.
# Most chunk exchanges happen directly between clients after registration.
class Server:
    SERVER_PORT = 8000
    payload = 0
    sequence_number = 0
    server_time = 0
    extra_bytes = 0
    def __init__(self, port: int, payload: bytes, manifest: str):
        self.SERVER_PORT = port
        self.payload = payload
        self.manifest = manifest
        self.peers_list: dict[int, pd] = {}  
        self.id_counter = 0  
        self.shutdown_event = threading.Event()  
        self.peer_last_seen = {}  
        self.peer_lock = threading.RLock()  
        self.PEER_TIMEOUT = 2.0 

    def expire_dead_peers(self, server_socket): #to expire dead peers, we check the last time we saw each peer and compare it to the current time. If the difference is greater than PEER_TIMEOUT, we mark the peer as done and remove it from the peer_last_seen dictionary. We also notify remaining peers that this peer has left.
        now = time.monotonic() 
        expired = []  
        with self.peer_lock:  
            for peer_id, last_seen in list(self.peer_last_seen.items()):  
                peer = self.peers_list.get(peer_id)  
                if peer is not None and not peer.done and now - last_seen >= self.PEER_TIMEOUT:  
                    peer.done = True  
                    peer.latest_bitmap = 0  # its chunks are gone, so they can be seeded again
                    self.peer_last_seen.pop(peer_id, None)
                    expired.append(peer_id)  
            targets_by_peer = {peer_id: [peer.address for peer in self.peers_list.values() if peer.id != peer_id and not peer.done] for peer_id in expired} #this creates a dictionary where the keys are the expired peer IDs and the values are lists of addresses of remaining peers that are not done. This is used to notify remaining peers about the expired peers.
        for peer_id, targets in targets_by_peer.items():  
            protocol.log(f"SERVER: peer {peer_id} timed out; notifying remaining peers")  
            header = protocol.pack_header(1, protocol.MessageType.LEAVE, 0, peer_id, 0, timestamp_delta=protocol.delta(self.server_time))  
            for target in targets:  
                try: 
                    server_socket.sendto(header, target)
                    
                except OSError as exc: # checking for OSError because sendto can raise this exception if the socket is closed or there is a network error. We want to catch those and continue notifying other peers.
                    protocol.log(f"SERVER: could not notify peer at {target}: {exc}")
        return len(expired)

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
        protocol.log(f"SERVER: Listening on port {self.SERVER_PORT}. {(time.ctime(time.time()))}")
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
        last_seed = {}  # chunk -> when it was last sent to anyone
        active_peers = []
        not_sent_for = 0

        while not self.shutdown_event.is_set():
            # The current limiter sends a batch of 95 chunks, then sleeps.
            # Its count covers chunks, not header or serialized-message bytes.

            if not_sent_for > 5:
                protocol.log("SERVER: haven't sent for 5 iterations, eepy")
                time.sleep(0.1)
                not_sent_for = 0
            else:
                iteration_time = time.time_ns()
                self.expire_dead_peers(server_socket)
                with self.peer_lock:
                    peers = list(self.peers_list.values())
                for peer in peers:  
                    for chunk in list(sent_chunks[peer.id]):  
                        if protocol.has(peer.latest_bitmap, chunk):  
                            sent_chunks[peer.id].pop(chunk, None)  # clean up sent_chunks for chunks that the peer has received

                # Active peers are clients that have not reported completion.
                if peers: 
                    active_peers = [peer for peer in peers if not peer.done]

                if peers and not active_peers: 
                    # Once every registered peer is marked done, stop both loops.
                    protocol.log("SERVER: All clients finished! Shutting down server...")
                    for i in range(3):
                        for peer in peers:
                            header = protocol.pack_header(1, protocol.MessageType.LEAVE, 0, 0, 0, timestamp_delta=protocol.delta(self.server_time))
                            server_socket.sendto(header, peer.address)
                        time.sleep(0.1)
                    self.shutdown_event.set()
                    break

                if not active_peers:
                    time.sleep(0.1)
                    continue

                active_ids = [peer.id for peer in active_peers]
                protocol.log(f"SERVER: current ACTIVE PEERS: {active_ids}")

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
                # only seed chunks that no client has yet; the clients share the rest themselves
                sorted_chunks = [c for c in sorted_chunks if bit_counts[c] == 0 and time.monotonic() - last_seed.get(c, -9) >= 1]

                target = None
                # Try peers with fewer chunks first. Pick a missing candidate
                # that is missing and either new or due for retry. 
                for peer in sorted(active_peers, key=lambda p: p.latest_bitmap.bit_count(),reverse=True):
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
                chunk_bytes = self.payload[start:start + protocol.CHUNK_SIZE]  #i changed this sai
                digest = chunk_digest(chunk_bytes)  #i changed this sai
                msg = protocol.pack_chunk_data(chunk, chunk_bytes, digest)  # struct: 73 bytes instead of ~93 with pickle
                header = protocol.pack_header(1, protocol.MessageType.CHUNK_DATA, 0, 0, len(msg), timestamp_delta= protocol.delta(self.server_time))
                server_socket.sendto(header + msg, peer.address)
                sent_chunks[peer.id][chunk] = time.monotonic() # Record the send time for this chunk to this peer so it won't be resent too quickly.
                last_seed[chunk] = time.monotonic()
                protocol.log(f"SERVER: sent chunk {chunk} to poorest client {peer.id}")
                protocol.log(f"{time.time_ns() - iteration_time} nanoseconds elapsed")
                #50kbps is 6250 byteps
                #6250  -> 1sec
                #payload -> ?sec
                # Pay for this chunk plus any control packets mainloop sent since the last chunk.
                # Take the counter BEFORE sleeping, so bytes added during the sleep aren't lost.
                extra = self.extra_bytes
                self.extra_bytes -= extra
                time.sleep((len(header + msg) + extra) / 6000)
                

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
                protocol.log(f"SERVER: socket error: {exc}")
                continue
            # Doing try except here because unpack_packet can raise a ProtocolError if the packet is invalid. We want to catch that and continue listening for valid packets.
            try:
                (protocol_id, version, message_type, sequence_number,
                peer_id, payload_length, timestamp), payload = protocol.unpack_packet(message)
            except protocol.ProtocolError as exc:
                protocol.log(f"SERVER: dropped invalid packet from {address}: {exc}")
                continue
            protocol.log("SERVER: received a message from client!")

            match message_type:
                
                case protocol.MessageType.JOIN:
                    protocol.log("SERVER: peer has joined the server!")

                    with self.peer_lock: 
                        assigned_id = next((peer.id for peer in self.peers_list.values() if peer.address == address), None)  #this checks if the joining peer is already registered by looking for a peer with the same address in the peers_list. If found, assigned_id will be set to that peer's ID; otherwise, it will be None.
                        is_new_peer = assigned_id is None  
                        was_inactive = False 
                        if is_new_peer:  
                            self.id_counter += 1  
                            new_peer = pd(address[0], address[1], id=self.id_counter) 
                            assigned_id = new_peer.id  
                            self.peers_list[assigned_id] = new_peer  
                        else:  
                            new_peer = self.peers_list[assigned_id] 
                            was_inactive = new_peer.done  
                            new_peer.done = False  
                        self.peer_last_seen[assigned_id] = time.monotonic()  
                        existing_peers = [peer for peer in self.peers_list.values() if peer.id != assigned_id] 
                        peer_registry = dict(self.peers_list)  
                    if is_new_peer or was_inactive: 
                        peer_payload = pickle.dumps(new_peer)  
                        peer_header = protocol.pack_header(1, protocol.MessageType.PEER_LIST, sequence_number, 0, len(peer_payload), timestamp_delta=protocol.delta(self.server_time)) 
                        for peer in existing_peers:  
                            server_socket.sendto(peer_header + peer_payload, peer.address) 
                            self.extra_bytes += len(peer_header + peer_payload) 
                    msg = pickle.dumps(peer_registry)  

                    header = protocol.pack_header(
                        1,
                        protocol.MessageType.PEER_LIST,
                        sequence_number,
                        assigned_id,  # Tell the client its own assigned ID!
                        len(msg),
                        timestamp_delta=protocol.delta(self.server_time)
                    )

                    server_socket.sendto(header + msg, address)
                    self.extra_bytes += len(header + msg) 

                    protocol.log(f"SERVER: sent peer list to client {assigned_id}!")

                case protocol.MessageType.LEAVE:  
                    with self.peer_lock: 
                        leaving_peer = self.peers_list.get(peer_id) 
                        if leaving_peer is None:
                            continue  
                        leaving_peer.done = True  
                        self.peer_last_seen.pop(peer_id, None) 
                        targets = [peer.address for peer in self.peers_list.values() if peer.id != peer_id and not peer.done] #this creates a list of addresses of remaining peers that are not done, excluding the leaving peer. This is used to notify remaining peers about the leaving peer.
                    leave_header = protocol.pack_header(1, protocol.MessageType.LEAVE, sequence_number, peer_id, 0, timestamp_delta=protocol.delta(self.server_time))  
                    for target in targets:  
                        server_socket.sendto(leave_header, target)  #this notifies all remaining peers that the peer with peer_id has left the network.
                        self.extra_bytes += len(leave_header) 
                    
                case protocol.MessageType.MAP_COMPLETE:
                    # A client sends its final digest after assembling the map.
                    # A matching digest marks that peer as done.
                    #   client -> MAP_COMPLETE -> server
                    #   client <- COMPLETE_ACK <- server
                    with self.peer_lock:
                        known_peer = peer_id in self.peers_list
                        if known_peer:  
                            self.peer_last_seen[peer_id] = time.monotonic()
                    if not known_peer: 
                        protocol.log(f"SERVER: ignored MAP_COMPLETE from unknown peer {peer_id}") # this should not happen, but if it does, we ignore the message.
                        continue 
                    manifest = pickle.loads(payload)
                    is_valid = self.verify_client_manifest(manifest)
                    if is_valid:
                        payload = pickle.dumps(is_valid)
                        protocol.log(f"SERVER: Client {peer_id} has completed the map!")
                        with self.peer_lock:
                            completed_peer = self.peers_list[peer_id]
                            completed_peer.done = True

                    else:
                        payload = pickle.dumps(is_valid)

                    header = protocol.pack_header(1, protocol.MessageType.COMPLETE_ACK, sequence_number, 0, len(payload), timestamp_delta= protocol.delta(self.server_time))
                    server_socket.sendto(header + payload, address)
                    self.extra_bytes += len(header + payload) 
                    
                case protocol.MessageType.CHUNK_BITMAP:
                    # Save the advertised bitset so the seeding loop can see 
                    # which chunks this peer already has.
                    try:  
                        bitmap = protocol.unpack_bitmap(payload)
                    except (ValueError, TypeError) as exc: # checking for ValueError and TypeError because unpack_bitmap can raise these exceptions if the payload is malformed or not a valid bitmap. We want to catch those and continue listening for valid packets.
                        protocol.log(f"SERVER: dropped malformed bitmap from peer {peer_id}: {exc}") 
                        continue 
                    with self.peer_lock:  
                        if peer_id in self.peers_list:  
                            self.peers_list[peer_id].latest_bitmap = bitmap  
                            self.peer_last_seen[peer_id] = time.monotonic() # this updates the last seen time for this peer whenever it sends a CHUNK_BITMAP message, indicating that the peer is still active and communicating with the server.

if __name__ == "__main__":
    payload, manifest = generate_synthetic_payload(size_bytes=16384)  #64*64 grid, each cell is (r,g,b,a), each color needs 2^8 bits, so each cell is 32 bits or 4 bytes, 64*64 cells * 4 bytes = 16,384 bytes
    server = Server(Server.SERVER_PORT, payload, manifest)  
    server.start_server()