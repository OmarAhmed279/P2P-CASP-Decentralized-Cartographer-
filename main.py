import hashlib
import server
import client
import time

def main():
    payload, manifest = generate_synthetic_payload(size_bytes=16384) #64*64 grid, each cell is (r,g,b,a), each color needs 2^8 bits, so each cell is 32 bits or 4 bytes, 64*64 cells * 4 bytes = 16,384 bytes
    # Solution 2: manifest is now a raw 32-byte SHA-256 digest (was a hex string)
    # so it can be passed straight to protocol.encode_packet() for MAP_COMPLETE.
    main_server = server.Server(8000, payload, manifest)
    server_thread = main_server.launch_startup_thread()

    clients = [
        client.Client('127.0.0.1', 8000),
        client.Client('127.0.0.1', 8000),
        client.Client('127.0.0.1', 8000),
        client.Client('127.0.0.1', 8000),
    ]

    print("Starting clients...")
    time.sleep(5)
    start_time = time.time()

    threads = [c.launch_startup_thread() for c in clients]

    for t in threads:
        t.join()

    end_time = time.time()
    server_thread.join()


    total_time = end_time - start_time

    print(f"All clients finished! Total time taken: {total_time:.4f} seconds.")

def generate_synthetic_payload(
    size_bytes: int,
    chunk_size: int = 64,
    seed: int = 42) -> tuple[bytes, bytes]:
    """
    Generates a deterministic pseudo-random payload and its 32-byte SHA-256 manifest digest.
    """
    payload = bytearray()
    generated = 0
    state = seed

    while generated < size_bytes:
        hasher = hashlib.sha256(state.to_bytes(32, byteorder="big"))
        chunk_pool = hasher.digest()

        while len(chunk_pool) < chunk_size:
            hasher = hashlib.sha256(chunk_pool)
            chunk_pool += hasher.digest()

        bytes_to_add = min(chunk_size, size_bytes - generated)
        payload.extend(chunk_pool[:bytes_to_add])
        generated += bytes_to_add
        state += 1

    payload_bytes = bytes(payload)
    num_chunks = (len(payload_bytes) + chunk_size - 1) // chunk_size

    combined_digests = b"".join(
        hashlib.sha256(
            payload_bytes[i * chunk_size : (i + 1) * chunk_size]
        ).digest()
        for i in range(num_chunks)
    )
    # Solution 2 change: keep .digest() (raw 32 bytes), not .hexdigest(), because
    # the fixed MAP_COMPLETE wire body is exactly 32 raw digest bytes.
    manifest_hash = hashlib.sha256(combined_digests).digest()

    return payload_bytes, manifest_hash

if __name__ == "__main__":
    main()