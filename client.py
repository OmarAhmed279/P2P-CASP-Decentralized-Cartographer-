# ctypes is no longer needed because timestamps use regular integers.
import socket
import pickle
import threading
import hashlib
from collections import deque

import protocol
from payload import chunk_digest  #i changed this sai
from peer_details import peer_details as pd
import time

class Client: #TODO: check overall file again, make sure timestamps are always delta(self.server_time)!!
    def __init__(self, ip: str, port: int):
        self.SERVER_IP = ip
        self.SERVER_PORT = port
        self.id = -1
        self.bitmap = 0
        self.peers_list: dict[int, pd] = {}
        self.rtt_list: list[pd] = []
        self.chunks = {}
        self.duplicate_count = 0  #i changed this sai
        self.valid_chunk_data_count = 0  #i changed this sai
        self.remaining_chunks = set(range(protocol.NUM_CHUNKS))
        # Outstanding heartbeat probes: (peer_id, sequence_number) -> send time.
        self.ping_sent = {}
        # Keep the most recent 20 completed heartbeat outcomes per peer.
        # True means ACK received; False means the probe timed out.
        self.heartbeat_results = {}
        self.heartbeat_lock = threading.Lock()
        self.heartbeat_sequence = 0
        self.shutdown_event = threading.Event()
        self.done_event = threading.Event()
        self.server_time = -1  #TODO: check if this is needed, if not remove it 
        self.chunks_req = {}
        self.last_heard = {}
        self.RTT_WAIT: float = 0.5 #it was 2 before which made discovering dead pear last for 6 seconds 
        self.last_req_time = time.perf_counter()
        self.completion_time = None

    def get_packet_loss(self, peer_id):
        """Return the recent heartbeat loss ratio for a peer (0.0 to 1.0)."""
        with self.heartbeat_lock:
            results = list(self.heartbeat_results.get(peer_id, ()))

        if not results:
            return 1.0

        lost = sum(1 for acknowledged in results if not acknowledged)
        return lost / len(results)

    def get_peer_score(self, peer):
        """Lower is better: combine average RTT with recent heartbeat loss."""
        with self.heartbeat_lock:
            results = list(self.heartbeat_results.get(peer.id, ()))

        # Do not select a peer until it has returned at least one heartbeat ACK.
        if not results or not any(results) or peer.latest_rtt == float("inf"):
            return float("inf")

        loss_rate = sum(1 for acknowledged in results if not acknowledged) / len(results)

        # A peer with 100% loss in its measured window is not selectable.
        if loss_rate >= 1.0:
            return float("inf")

        return peer.latest_rtt / (1.0 - loss_rate)

    def compute_manifest_hash(self):
        missing = [i for i in range(protocol.NUM_CHUNKS) if i not in self.chunks]
        if missing:
            raise ValueError(f"Missing chunks: {missing[:10]} (total missing: {len(missing)})")

        combined_digests = b"".join(
            hashlib.sha256(self.chunks[i]).digest()
            for i in range(protocol.NUM_CHUNKS)
        )
        return hashlib.sha256(combined_digests).hexdigest()

    def launch_startup_thread(self):
        startup_thread = threading.Thread(target=self.start_client)
        startup_thread.start()
        return startup_thread
    
    def start_client(self):
        tries =0
        self.start_time = time.perf_counter()

        client_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client_socket.settimeout(0.5)


        while True:
            try:
                msg = protocol.pack_header(1, protocol.MessageType.JOIN, 0, 999, 0, timestamp_delta= protocol.delta(self.server_time))  #client hasn't been assigned an id yet so id = 999
                client_socket.sendto(msg, (self.SERVER_IP, self.SERVER_PORT))
                protocol.log(f"CLIENT ID = {self.id}: sent JOIN message to SERVER:({self.SERVER_IP}:{self.SERVER_PORT})! ({time.ctime(time.time())})\n")
                msg, address = client_socket.recvfrom(1200)
            except socket.timeout:
                if tries <10:
                    tries+=1
                    continue
                else:
                    client_socket.close()
                    return
            protocol.log(f"CLIENT ID = {self.id}: received a message from SERVER! ({time.ctime(time.time())})\n")

            # Doing try except here because unpack_packet can raise a ProtocolError if the packet is invalid. We want to catch that and continue listening for valid packets.
            try:
                (protocol_id, version, message_type, sequence_number,peer_id, payload_length, timestamp), payload = protocol.unpack_packet(msg)
            except protocol.ProtocolError as exc:
                protocol.log(f"CLIENT ID = {self.id}: dropped invalid packet from {address}: {exc}")
                continue
            
            if message_type == protocol.MessageType.PEER_LIST:
                received = pickle.loads(payload)
            
                # Startup requires the complete peer registry.
                if not isinstance(received, dict) or not received:
                    continue

                # The server provides this client's assigned ID
                # in the Peer_ID field of the response header.
                assigned_id = peer_id

                # Validate that the assigned ID exists in the registry.
                if assigned_id not in received:
                    protocol.log("CLIENT: invalid assigned ID received from SERVER!")
                    continue

                self.peers_list = received
                self.id = assigned_id

                protocol.log(
                    f"CLIENT ID = {self.id}: received a PEER LIST "
                    f"from SERVER! ({time.ctime(time.time())})\n"
                    f"{self.peers_list}"
                )

                break

            else:
                continue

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
        
        protocol.log(f"CLIENT ID = {self.id} ID = {self.id}: Shutting down, I am finished! ({time.ctime(time.time())})\n")

    def request(self, client_socket):
        while True:             # doneTODO for ABDO : this one just for loops nonstop and it will "flood" and req all chunks again and again
            if self.done_event.wait(timeout=0.01):
                break
            for chunk_id in list(self.remaining_chunks): #TODO: only iterate on the remaining chunks
                if  len(self.chunks_req) > 4 and chunk_id not in self.chunks_req:
                    continue
                if chunk_id in self.chunks_req.keys():
                    if time.perf_counter() - self.chunks_req[chunk_id] < 0.5:
                        continue
                # Find peers that have this chunk
                available_peers = [
                    peer for peer in self.rtt_list
                    if protocol.has(peer.latest_bitmap, chunk_id)
                ]

                if not available_peers:
                    continue

                # Select the peer with the best combined RTT/loss score.
                selected_peer = min(
                    available_peers,
                    key=self.get_peer_score
                )
                if self.get_peer_score(selected_peer) == float("inf"):
                    continue

                # Send chunk request
                payload = pickle.dumps(chunk_id)

                header = protocol.pack_header(1, protocol.MessageType.CHUNK_REQ, 0, self.id, len(payload), timestamp_delta= protocol.delta(self.server_time))


                client_socket.sendto(
                    header + payload,
                    selected_peer.address
                )
                self.chunks_req[chunk_id] = time.perf_counter()


                protocol.log(
                    f"CLIENT ID = {self.id}: sent a REQUEST to peer "
                    f"{selected_peer.id} for chunk {chunk_id} "
                    f"(RTT={selected_peer.latest_rtt * 1000:.2f} ms, "
                    f"loss={self.get_packet_loss(selected_peer.id) * 100:.1f}%, "
                    f"score={self.get_peer_score(selected_peer) * 1000:.2f} ms) "
                    f"({time.ctime(time.time())})\n"
                )

            if self.bitmap.bit_count() == protocol.NUM_CHUNKS and not self.shutdown_event.is_set():
                protocol.log(f"CLIENT ID = {self.id}: MAP completed! ({time.ctime(time.time())})\n")
                payload = pickle.dumps(self.compute_manifest_hash())
                header = protocol.pack_header(1, protocol.MessageType.MAP_COMPLETE, 0, self.id, len(payload), timestamp_delta= protocol.delta(self.server_time))
                client_socket.sendto((header + payload), (self.SERVER_IP, self.SERVER_PORT))
                self.done_event.wait(0.5) #same as time.sleep(0.5) but wont continue if the event occured
                    
    def rtt_measurement(self, client_socket):
        # A probe is considered lost only after it has remained unanswered
        # for three heartbeat intervals.
        probe_timeout = self.RTT_WAIT * 3

        while not self.shutdown_event.is_set():
            others = [
                peer for peer in list(self.peers_list.values())
                if peer.id != self.id and not peer.done # this is to avoid sending heartbeats to peers that are done, since they won't respond and will be considered dead, which will cause the client to not be able to find any peers to request chunks from
            ]
            now = time.perf_counter()

            # Convert expired outstanding probes into packet-loss samples.
            with self.heartbeat_lock:
                expired = [
                    key for key, sent_time in self.ping_sent.items()
                    if now - sent_time >= probe_timeout
                ]
                for key in expired:
                    self.ping_sent.pop(key, None)
                    peer_id, _sequence = key
                    self.heartbeat_results.setdefault(
                        peer_id, deque(maxlen=20)
                    ).append(False)

            # Keep recently responsive peers, ranked by combined quality.
            alive = [
                peer for peer in others
                if peer.id in self.last_heard
                and now - self.last_heard[peer.id] < probe_timeout
            ]
            self.rtt_list = sorted(
                alive,
                key=self.get_peer_score
            )[:4]

            # Send a uniquely numbered heartbeat to every other peer.
            for peer in others:
                sequence = self.heartbeat_sequence
                self.heartbeat_sequence = (self.heartbeat_sequence + 1) % 65536

                with self.heartbeat_lock:
                    self.ping_sent[(peer.id, sequence)] = time.perf_counter()

                header = protocol.pack_header(
                    1,
                    protocol.MessageType.PEER_HEARTBEAT,
                    sequence,
                    self.id,
                    0,
                    timestamp_delta=protocol.delta(self.server_time)
                )
                try:
                    client_socket.sendto(header, peer.address)
                except OSError as exc:
                    # Treat an immediate local send failure as a lost probe.
                    with self.heartbeat_lock:
                        self.ping_sent.pop((peer.id, sequence), None)
                        self.heartbeat_results.setdefault(
                            peer.id, deque(maxlen=20)
                        ).append(False)
                    protocol.log(f"CLIENT ID = {self.id}: heartbeat send to peer "f"{peer.id} failed: {exc}")

            if self.shutdown_event.wait(self.RTT_WAIT):
                break

    def bitmap_adv(self, client_socket):
        server_addr = (self.SERVER_IP, self.SERVER_PORT)
        while not self.shutdown_event.is_set():
            if self.done_event.is_set() and time.perf_counter() - self.last_req_time > 5:
                self.shutdown_event.set()
            targets = [p.address for p in list(self.peers_list.values()) if p.id != self.id]
            targets.append(server_addr)
            msg = protocol.pack_bitmap(self.bitmap) # changed from msg = protocol.pack_bitmap(self.bitmap) to msg = protocol.pack_bitmap(self.bitmap) because the pack_bitmap function returns a bytes object, not an int
            head = protocol.pack_header(1, protocol.MessageType.CHUNK_BITMAP, 0, self.id, len(msg), protocol.delta(self.server_time))
            for addr in targets:
                client_socket.sendto(head + msg, addr)
            if self.shutdown_event.wait(0.2):
                break

    def listen(self, client_socket):
        while not self.shutdown_event.is_set():
            try:
                msg, address = client_socket.recvfrom(1200)
            except socket.error:
                continue
            
            # same as above, doing try except here because unpack_packet can raise a ProtocolError if the packet is invalid. We want to catch that and continue listening for valid packets.
            try:
                (protocol_id, version, message_type, sequence_number, peer_id, payload_length, timestamp), payload = protocol.unpack_packet(msg)
            except protocol.ProtocolError as exc:
                protocol.log(f"CLIENT ID = {self.id}: dropped invalid packet from {address}: {exc}")
                continue

            match message_type:
                case protocol.MessageType.CHUNK_BITMAP:
                    if peer_id in self.peers_list:
                        try:  
                            self.peers_list[peer_id].latest_bitmap = protocol.unpack_bitmap(payload)
                        except (ValueError, TypeError): 
                            continue

                case protocol.MessageType.PEER_HEARTBEAT:
                    # Echo the sequence number so the sender can match this ACK
                    # to the exact heartbeat probe.
                    header = protocol.pack_header(
                        1,
                        protocol.MessageType.HEARTBEAT_ACK,
                        sequence_number,
                        self.id,
                        0,
                        timestamp_delta=protocol.delta(self.server_time)
                    )
                    client_socket.sendto(header, address)
                    protocol.log(f"CLIENT ID = {self.id}: received a HEARTBEAT from {peer_id}! ({time.ctime(time.time())})\n")

                case protocol.MessageType.CHUNK_DATA:
                    try:  #i changed this sai
                        chunk_id, chunk, received_digest = pickle.loads(payload)  #i changed this sai
                    except (pickle.UnpicklingError, EOFError, ValueError, TypeError):  #i changed this sai
                        continue  #i changed this sai
                    if not isinstance(chunk_id, int) or isinstance(chunk_id, bool) or not 0 <= chunk_id < protocol.NUM_CHUNKS:  #i changed this sai
                        continue  #i changed this sai
                    if not isinstance(chunk, bytes) or len(chunk) != protocol.CHUNK_SIZE or received_digest != chunk_digest(chunk):  #i changed this sai
                        continue  #i changed this sai
                    self.valid_chunk_data_count += 1  #i changed this sai
                    if protocol.has(self.bitmap, chunk_id):  #i changed this sai
                        self.duplicate_count += 1  #i changed this sai
                        self.chunks_req.pop(chunk_id, None)  #i changed this sai
                        continue  #i changed this sai
                    self.chunks[chunk_id] = chunk  #i changed this sai
                    self.bitmap = protocol.set_bit(self.bitmap, chunk_id)  #i changed this sai
                    if self.bitmap.bit_count() == protocol.NUM_CHUNKS and self.completion_time is None:  #i changed this sai
                        self.completion_time = time.perf_counter() - self.start_time  #i changed this sai
                    self.remaining_chunks.discard(chunk_id)  #i changed this sai
                    self.chunks_req.pop(chunk_id, None)  #i changed this sai
                    protocol.log(f"CLIENT ID = {self.id}: Received CHUNK: {chunk_id} from {peer_id if peer_id != 0 else 'SERVER'}! ({time.ctime(time.time())})\n")  #i changed this sai


                case protocol.MessageType.PEER_LIST:
                    peer = pickle.loads(payload)
                    if isinstance(peer, dict): 
                        continue  
                    if peer.id in self.peers_list:
                        self.peers_list[peer.id].done = peer.done
                        self.peers_list[peer.id].latest_bitmap = peer.latest_bitmap
                        protocol.log(f"CLIENT ID = {self.id}: received an old PEER {peer.id} from SERVER! SETTING IT TO DONE!({time.ctime(time.time())})\n")
                    else:
                        self.peers_list[peer.id] = peer
                        protocol.log(f"CLIENT ID = {self.id}: received a new PEER {peer.id} from SERVER! ({time.ctime(time.time())})\n")
                    self.last_heard[peer.id] = time.perf_counter() # this is used to track when we last heard from each peer, for RTT and liveness checks

                case protocol.MessageType.COMPLETE_ACK:
                    is_valid = pickle.loads(payload)
                    if is_valid:
                        protocol.log(f"CLIENT ID = {self.id}: SERVER acknowledged MAP completion with a YES! ({time.ctime(time.time())})\n")
                        self.done_event.set()
                        self.last_req_time = time.perf_counter()
                    else:
                        protocol.log(f"CLIENT ID = {self.id}: SERVER acknowledged MAP completion with a NO, RESTARTING! ({time.ctime(time.time())})\n")
                        self.chunks.clear()
                        self.remaining_chunks = set(range(protocol.NUM_CHUNKS))
                        self.bitmap = 0
                        self.chunks_req.clear()

                case protocol.MessageType.CHUNK_REQ:
                    self.last_req_time = time.perf_counter()
                    chunk_id = pickle.loads(payload)
                    if protocol.has(self.bitmap, chunk_id):
                        chunk = self.chunks[chunk_id]
                        digest = chunk_digest(chunk) 
                        payload = pickle.dumps((chunk_id, chunk, digest)) 
                        header = protocol.pack_header(1, protocol.MessageType.CHUNK_DATA, sequence_number,self.id, len(payload), timestamp_delta= protocol.delta(self.server_time))
                        client_socket.sendto(header + payload, address)
                    protocol.log(f"CLIENT ID = {self.id}: received a REQUEST from {peer_id} for CHUNK: {chunk_id}! ({time.ctime(time.time())})\n")
                    

                case protocol.MessageType.HEARTBEAT_ACK:
                    key = (peer_id, sequence_number)
                    now = time.perf_counter()

                    with self.heartbeat_lock:
                        sent = self.ping_sent.pop(key, None)
                        if sent is not None:
                            self.heartbeat_results.setdefault(
                                peer_id, deque(maxlen=20)
                            ).append(True)

                    # Ignore duplicate, delayed, or unmatched ACKs.
                    if sent is not None and peer_id in self.peers_list:
                        current_rtt = now - sent
                        peer = self.peers_list[peer_id]

                        # Smooth RTT to avoid ranking peers on one noisy sample.
                        if peer.latest_rtt == float("inf"):
                            peer.latest_rtt = current_rtt
                        else:
                            peer.latest_rtt = (
                                0.7 * peer.latest_rtt + 0.3 * current_rtt
                            )

                        self.last_heard[peer_id] = now

                case protocol.MessageType.LEAVE:
                    if peer_id == 0:  # 0 means the server is shutting down, so we should shut down too
                        self.shutdown_event.set() 
                    else:  
                        self.peers_list.pop(peer_id, None) # remove the peer from the peers_list
                        self.last_heard.pop(peer_id, None) # remove the peer from the last_heard dictionary
                        self.rtt_list = [peer for peer in self.rtt_list if peer.id != peer_id]  
                        with self.heartbeat_lock: 
                            self.heartbeat_results.pop(peer_id, None)  
                            for probe in [probe for probe in self.ping_sent if probe[0] == peer_id]:  
                                self.ping_sent.pop(probe, None)  
                        protocol.log(f"CLIENT ID = {self.id}: removed departed peer {peer_id}")  # this is to clean up any state associated with the departed peer, so we don't keep trying to send heartbeats or requests to it.

if __name__ == "__main__":
    client = Client('127.0.0.1', 8000)
    client.start_client()

