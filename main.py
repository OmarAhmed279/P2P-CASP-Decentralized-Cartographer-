import server
import client
import time
from payload import generate_synthetic_payload 

def main():
    payload, manifest = generate_synthetic_payload(size_bytes=16384) #64*64 grid, each cell is (r,g,b,a), each color needs 2^8 bits, so each cell is 32 bits or 4 bytes, 64*64 cells * 4 bytes = 16,384 bytes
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
    start_time = time.perf_counter()

    threads = [c.launch_startup_thread() for c in clients]

    for t in threads:
        t.join()

    times = [c.completion_time for c in clients]
    print("completion times (s):", [round(t, 2) for t in times])
    print("slowest:", round(max(times), 2))
    end_time = time.perf_counter()
    server_thread.join()


    total_time = end_time - start_time

    print(f"All clients finished! Total time taken: {total_time:.4f} seconds.")
    duplicate_count = sum(c.duplicate_count for c in clients) # this is to calculate the total number of duplicate chunks received by all clients #i changed this sai
    valid_chunk_data_count = sum(c.valid_chunk_data_count for c in clients)  # this is to calculate the total number of valid CHUNK_DATA packets received by all clients #i changed this sai
    duplicate_percent = 100 * duplicate_count / max(valid_chunk_data_count, 1)  # this is to calculate the percentage of duplicate chunks received by all clients, avoiding division by zero #i changed this sai
    print(f"Duplicate chunks: {duplicate_count}; duplicate rate: {duplicate_percent:.2f}% of valid CHUNK_DATA packets.")  # this is to print the total number of duplicate chunks received by all clients and the percentage of duplicate chunks received by all clients #i changed this sai

if __name__ == "__main__":
    main()
