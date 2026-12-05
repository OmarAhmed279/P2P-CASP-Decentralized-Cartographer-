import hashlib

import server
import client
import time

def main():
    payload = generate_synthetic_payload(size_bytes=16384) #64*64 grid, each cell is (r,g,b,a), each color needs 2^8 bits, so each cell is 32 bits or 4 bytes, 64*64 cells * 4 bytes = 16,384 bytes
    main_server = server.Server(8000, payload)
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

def generate_synthetic_payload(size_bytes: int, chunk_size: int = 64,
                               seed: int = 42) -> bytes:  # 5 seconds limit of uploading to 4 peers and the 50kbps limit
    """
    Generates a deterministic pseudo-random payload of a specific size.
    :param size_bytes: Total size of the payload to generate in bytes.
    :param chunk_size: Size of each generated chunk (default 1KB).
    :param seed: Integer seed to ensure determinism.
    """
    payload = bytearray()
    generated = 0
    state = seed

    while generated < size_bytes:
        hasher = hashlib.sha256(state.to_bytes(32, byteorder='big'))
        chunk_pool = hasher.digest()  # 123

        while len(chunk_pool) < chunk_size:
            hasher = hashlib.sha256(chunk_pool)
            chunk_pool += hasher.digest()

        bytes_to_add = min(chunk_size, size_bytes - generated)
        payload.extend(chunk_pool[:bytes_to_add])
        generated += bytes_to_add
        state += 1

    return bytes(payload)

if __name__ == "__main__":
    main()