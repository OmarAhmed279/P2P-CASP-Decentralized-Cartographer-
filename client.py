# ctypes is no longer needed because timestamps use regular integers.
import socket
import pickle
import threading
import hashlib

import protocol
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
        self.remaining_chunks = set(range(protocol.NUM_CHUNKS))
        self.ping_sent = {}
        self.shutdown_event = threading.Event()
        self.server_time = -1  #TODO: check if this is needed, if not remove it 
        self.chunks_req = {}
        self.last_heard = {}
        self.RTT_WAIT :int =2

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

        client_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client_socket.settimeout(0.5)


        while True:
            try:
                msg = protocol.pack_header(1, protocol.MessageType.JOIN, 0, 999, 0, timestamp_delta= protocol.delta(self.server_time))  #client hasn't been assigned an id yet so id = 999
                client_socket.sendto(msg, (self.SERVER_IP, self.SERVER_PORT))

                #TODO for ABDO: JOIN is only sent once 
                print(f"CLIENT ID = {self.id}: sent JOIN message to SERVER:({self.SERVER_IP}:{self.SERVER_PORT})! ({time.ctime(time.time())})\n")
                msg, address = client_socket.recvfrom(1200)
            except socket.timeout:
                if tries <10:
                    tries+=1
                    continue
                else:
                    client_socket.close()
                    return
            print(f"CLIENT ID = {self.id}: received a message from SERVER! ({time.ctime(time.time())})\n")

            # Doing try except here because unpack_packet can raise a ProtocolError if the packet is invalid. We want to catch that and continue listening for valid packets.
            try:
                (protocol_id, version, message_type, sequence_number,peer_id, payload_length, timestamp), payload = protocol.unpack_packet(msg)
            except protocol.ProtocolError as exc:
                print(f"CLIENT ID = {self.id}: dropped invalid packet from {address}: {exc}")
                continue
            if message_type == protocol.MessageType.PEER_LIST:
                received = pickle.loads(payload)

                # Startup needs the full peer registry, which is a dictionary.
                # Ignore single-peer announcements and keep waiting.
                if not isinstance(received, dict) or not received:
                      continue

                self.peers_list = received
                self.id = max(self.peers_list.keys())
                print(
                  f"CLIENT ID = {self.id}: received a PEER LIST from SERVER! "
                  f"({time.ctime(time.time())})\n{self.peers_list}"
                 )
                break
            elif message_type == protocol.MessageType.RESTART:
                print(f"CLIENT ID = {self.id}: received a RESTART from SERVER! ({time.ctime(time.time())})\n")
                self.chunks.clear()
                self.remaining_chunks = set(range(protocol.NUM_CHUNKS))
                self.bitmap = 0
                self.chunks_req.clear()
                self.shutdown_event.clear()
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
        
        print(f"CLIENT ID = {self.id} ID = {self.id}: Shutting down, I am finished! ({time.ctime(time.time())})\n")

    def request(self, client_socket):
        while True:             # doneTODO for ABDO : this one just for loops nonstop and it will "flood" and req all chunks again and again
            if self.shutdown_event.wait(timeout=0.01):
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
                    if protocol.has(peer.latest_bitmap, chunk_id) and peer.done == False
                ]

                if not available_peers:
                    continue

                # Select the peer with the lowest RTT
                selected_peer = min(
                    available_peers,
                    key=lambda peer: peer.latest_rtt
                )

                # Send chunk request
                payload = pickle.dumps(chunk_id)

                header = protocol.pack_header(1, protocol.MessageType.CHUNK_REQ, 0, self.id, len(payload), timestamp_delta= protocol.delta(self.server_time))


                client_socket.sendto(
                    header + payload,
                    selected_peer.address
                )
                self.chunks_req[chunk_id] = time.perf_counter()


                print(f"CLIENT ID = {self.id}: sent a REQUEST to {selected_peer.id} for {chunk_id}! ({time.ctime(time.time())})\n")

    def rtt_measurement(self, client_socket):
        while not self.shutdown_event.is_set():
            others = [p for p in list(self.peers_list.values()) if p.id != self.id ]
            now =time.perf_counter()
            alive = [p for p in others if  ( now -self.last_heard.get(p.id , now))  <self.RTT_WAIT *3]
            self.rtt_list = sorted(alive, key=lambda p: p.latest_rtt)[:4]
            for peer in others:

                self.ping_sent[peer.id] = time.perf_counter()
                head = protocol.pack_header(1, protocol.MessageType.PEER_HEARTBEAT, 0, self.id, 0, timestamp_delta= protocol.delta(self.server_time))
                client_socket.sendto(head, peer.address)
            if self.shutdown_event.wait(self.RTT_WAIT):  # was 10
                break

    def bitmap_adv(self, client_socket):
        server_addr = (self.SERVER_IP, self.SERVER_PORT)
        while not self.shutdown_event.is_set():
            targets = [p.address for p in list(self.peers_list.values()) if p.id != self.id]
            targets.append(server_addr)
            msg = protocol.pack_bitmap(self.bitmap) # changed from msg = protocol.pack_bitmap(self.bitmap) to msg = protocol.pack_bitmap(self.bitmap) because the pack_bitmap function returns a bytes object, not an int
            head = protocol.pack_header(1, protocol.MessageType.CHUNK_BITMAP, 0, self.id, len(msg), protocol.delta(self.server_time))
            for addr in targets:
                client_socket.sendto(head + msg, addr)
            if self.shutdown_event.wait(0.5):
                break

    def listen(self, client_socket):
        while not self.shutdown_event.is_set():
            try:
                msg, address = client_socket.recvfrom(1200)
            except socket.error:
                continue
            
            # same as above, doing try except here because unpack_packet can raise a ProtocolError if the packet is invalid. We want to catch that and continue listening for valid packets.
            try:
                (protocol_id, version, message_type, sequence_number,
                peer_id, payload_length, timestamp), payload = protocol.unpack_packet(msg)
            except protocol.ProtocolError as exc:
                print(f"CLIENT ID = {self.id}: dropped invalid packet from {address}: {exc}")
                continue

            match message_type:
                case protocol.MessageType.CHUNK_BITMAP:
                    if peer_id in self.peers_list:
                        self.peers_list[peer_id].latest_bitmap = protocol.unpack_bitmap(payload)

                case protocol.MessageType.PEER_HEARTBEAT:
                    header = protocol.pack_header(1, protocol.MessageType.HEARTBEAT_ACK, 0, self.id, 0, protocol.delta(self.server_time))
                    client_socket.sendto(header, address)
                    print(f"CLIENT ID = {self.id}: received a HEARTBEAT from {peer_id}! ({time.ctime(time.time())})\n")

                case protocol.MessageType.CHUNK_DATA:
                    chunk_id, chunk = pickle.loads(payload)

                    if not protocol.has(self.bitmap, chunk_id):
                        self.chunks[chunk_id] = chunk
                        self.bitmap = protocol.set_bit(self.bitmap, chunk_id)
                        self.remaining_chunks.discard(chunk_id)
                        if chunk_id in self.chunks_req.keys():
                            self.chunks_req.pop(chunk_id)
                        print(f"CLIENT ID = {self.id}: Received CHUNK: {chunk_id} from {peer_id if peer_id != 0 else 'SERVER'}! ({time.ctime(time.time())})\n")

                    if self.bitmap.bit_count() == protocol.NUM_CHUNKS:
                        print(f"CLIENT ID = {self.id}: MAP completed! ({time.ctime(time.time())})\n")
                        payload = pickle.dumps(self.compute_manifest_hash())
                        header = protocol.pack_header(1, protocol.MessageType.MAP_COMPLETE, sequence_number, self.id, len(payload), timestamp_delta= protocol.delta(self.server_time))
                        client_socket.sendto((header + payload), (self.SERVER_IP, self.SERVER_PORT))

                case protocol.MessageType.PEER_LIST:
                    peer = pickle.loads(payload)
                    if peer.id in self.peers_list:
                        self.peers_list[peer.id].done = peer.done
                        self.peers_list[peer.id].latest_bitmap = peer.latest_bitmap
                        print(f"CLIENT ID = {self.id}: received an old PEER {peer.id} from SERVER! SETTING IT TO DONE!({time.ctime(time.time())})\n")
                    else:
                        self.peers_list[peer.id] = peer
                        print(f"CLIENT ID = {self.id}: received a new PEER {peer.id} from SERVER! ({time.ctime(time.time())})\n")

                case protocol.MessageType.COMPLETE_ACK:
                    is_valid = pickle.loads(payload)
                    if is_valid:
                        print(f"CLIENT ID = {self.id}: SERVER acknowledged MAP completion with a YES, QUITTING! ({time.ctime(time.time())})\n")
                        self.shutdown_event.set()
                    else:
                        print(f"CLIENT ID = {self.id}: SERVER acknowledged MAP completion with a NO, RESTARTING! ({time.ctime(time.time())})\n")
                        self.chunks.clear()
                        self.remaining_chunks = set(range(protocol.NUM_CHUNKS))
                        self.bitmap = 0
                        self.chunks_req.clear()
                        self.shutdown_event.clear()
                
                case protocol.MessageType.CHUNK_REQ:
                    chunk_id = pickle.loads(payload)
                    if protocol.has(self.bitmap, chunk_id):
                        chunk = self.chunks[chunk_id]
                        payload = pickle.dumps((chunk_id, chunk))
                        header = protocol.pack_header(1, protocol.MessageType.CHUNK_DATA, sequence_number,self.id, len(payload), timestamp_delta= protocol.delta(self.server_time))
                        client_socket.sendto(header + payload, address)
                    print(f"CLIENT ID = {self.id}: received a REQUEST from {peer_id} for CHUNK: {chunk_id}! ({time.ctime(time.time())})\n")
                    
                #restart doesnt reset bitmap or chunks_req
                case protocol.MessageType.RESTART:
                    print(f"CLIENT ID = {self.id}: received a RESTART from SERVER! ({time.ctime(time.time())})\n")
                    self.chunks.clear()
                    self.remaining_chunks = set(range(protocol.NUM_CHUNKS))
                    self.bitmap = 0
                    self.chunks_req.clear()
                    self.shutdown_event.clear()
                    

                case protocol.MessageType.HEARTBEAT_ACK:
                    sent = self.ping_sent.get(peer_id)
                    if sent is not None and peer_id in self.peers_list:
                        self.peers_list[peer_id].latest_rtt = time.perf_counter() - sent # TODO for ABDO if the client doesnt reply the value wont change 
                        self.last_heard[peer_id] = time.perf_counter()

if __name__ == "__main__":
    client = Client('127.0.0.1', 8000)
    client.start_client()
