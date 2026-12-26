import hashlib
import json
import os
import time
from pathlib import Path

import client
import server


def main():
    seed = int(os.environ.get("P2P_CASP_SEED", "42"))
    payload, manifest = generate_synthetic_payload(size_bytes=16384, seed=seed) #64*64 grid, each cell is (r,g,b,a), each color needs 2^8 bits, so each cell is 32 bits or 4 bytes, 64*64 cells * 4 bytes = 16,384 bytes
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

    # Solution 2 validation: collect the PDF-required metrics from every node
    # and optionally export JSON when P2P_CASP_METRICS_JSON is set by a test
    # script. Nothing is written unless the environment variable is present.
    _write_metrics_if_requested(clients, main_server, total_time, seed)


def _write_metrics_if_requested(
    clients, main_server, total_time: float, seed: int
) -> None:
    """Build an experiment summary and write it when P2P_CASP_METRICS_JSON is set."""
    client_snapshots = [c.metrics_snapshot() for c in clients]
    server_snapshot = main_server.metrics_snapshot()

    completions = [
        snap["completion_time_ms"]
        for snap in client_snapshots
        if snap.get("completion_time_ms") is not None
    ]
    total_received_chunks = sum(
        snap["chunks_received_total"] for snap in client_snapshots
    )
    total_peer_chunks = sum(
        snap["chunks_received_from_peer"] for snap in client_snapshots
    )
    total_chunk_packets = sum(
        snap["chunk_packets_received"] for snap in client_snapshots
    )
    total_duplicates = sum(
        snap["duplicate_chunk_count"] for snap in client_snapshots
    )
    total_signaling_bytes = sum(
        snap["signaling_bytes_total"] for snap in client_snapshots
    )
    total_chunk_payload_bytes = sum(
        snap["chunk_payload_bytes_total"] for snap in client_snapshots
    )
    finite_rtts = [
        snap["mean_rtt_ms_overall"]
        for snap in client_snapshots
        if snap.get("mean_rtt_ms_overall") is not None
    ]
    # PDF metric mean_rtt_per_peer: preserve every pairwise mean RTT.
    mean_rtt_per_peer_ms = {}
    for snap in client_snapshots:
        cid = snap.get("client_id")
        for peer_id, value in (snap.get("mean_rtt_per_peer_ms") or {}).items():
            if value is not None:
                mean_rtt_per_peer_ms[f"client-{cid}->peer-{peer_id}"] = value

    summary = {
        "scenario": os.environ.get("P2P_CASP_SCENARIO", "baseline"),
        "seed": seed,
        "total_time_seconds": total_time,
        "completion_time_ms_max": max(completions) if completions else None,
        "p2p_transfer_ratio": (
            total_peer_chunks / total_received_chunks
            if total_received_chunks
            else 0.0
        ),
        "duplicate_chunk_count": total_duplicates,
        "duplicate_chunk_ratio": (
            total_duplicates / total_chunk_packets
            if total_chunk_packets
            else 0.0
        ),
        "signaling_overhead_ratio": (
            total_signaling_bytes / total_chunk_payload_bytes
            if total_chunk_payload_bytes
            else 0.0
        ),
        "mean_rtt_ms_overall": (
            sum(finite_rtts) / len(finite_rtts) if finite_rtts else None
        ),
        "mean_rtt_per_peer_ms": mean_rtt_per_peer_ms,
        "server_outbound_kbps": server_snapshot["outbound_kbps"],
        "clients": client_snapshots,
        "server": server_snapshot,
    }

    print(
        "METRICS: "
        f"completion_max_ms={summary['completion_time_ms_max']} "
        f"p2p_transfer_ratio={summary['p2p_transfer_ratio']:.3f} "
        f"duplicate_chunk_count={summary['duplicate_chunk_count']} "
        f"duplicate_ratio={summary['duplicate_chunk_ratio']:.4f} "
        f"signaling_overhead={summary['signaling_overhead_ratio']:.4f} "
        f"mean_rtt_ms={summary['mean_rtt_ms_overall']} "
        f"server_outbound_kbps={summary['server_outbound_kbps']:.2f}"
    )

    metrics_path = os.environ.get("P2P_CASP_METRICS_JSON")
    if metrics_path:
        path = Path(metrics_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(summary, indent=2), encoding="utf-8")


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
