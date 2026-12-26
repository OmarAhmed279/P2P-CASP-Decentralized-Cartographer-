# P2P-CASP: Decentralized Cartographer

![Python](https://img.shields.io/badge/Python-3.14%2B-blue)
![Transport](https://img.shields.io/badge/Transport-UDP-informational)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![Tests](https://img.shields.io/badge/unit%20tests-13%20passing-brightgreen)

A decentralized peer-to-peer map distribution system built on UDP. A lightweight server bootstraps the swarm, seeds missing map chunks, and validates final maps, while clients exchange the majority of chunks directly with each other using the custom **P2P-CASP** protocol.

The protocol is designed for unreliable networks: peers measure RTT and packet loss, verify chunk hashes, tolerate packet loss, and recover when a client leaves or crashes mid-transfer.

---

## Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Protocol Overview](#protocol-overview)
- [Getting Started](#getting-started)
- [Running the Scenarios](#running-the-scenarios)
- [Testing and Metrics](#testing-and-metrics)
- [Reference Results](#reference-results)
- [Project Structure](#project-structure)
- [Design Notes and Limitations](#design-notes-and-limitations)

---

## Features

- **Peer-to-peer chunk sharing** — clients request and serve chunks directly over UDP instead of downloading everything from the server.
- **Minimal server seeding** — the server only seeds chunks that no active peer currently advertises.
- **Content integrity** — each chunk carries an 8-byte SHA-256 digest; corrupted chunks are rejected. Completed maps are verified against the server's manifest hash.
- **Liveness and peer quality** — periodic heartbeats track RTT and recent packet-loss ratios for peer selection.
- **Churn recovery** — dead peers time out, their inventory is discarded, missing chunks are re-seeded, and remaining peers update their routing state.
- **Bandwidth-aware server** — seeding is rate-limited and accounts for control traffic sent by the server.
- **Built-in test and metrics harness** — scenario runner with CSV output for completion time, P2P ratio, duplicates, signaling overhead, RTT, and server bandwidth.
- **Zero third-party dependencies** — uses the Python standard library only.

---

## Architecture

```text
                         +----------------------------------+
                         |          Server (UDP)            |
                         |----------------------------------|
                         |  Peer registry and IDs           |
                         |  Missing-chunk seeding           |
                         |  Bandwidth throttling            |
                         |  Dead-peer timeout / LEAVE       |
                         |  Final manifest validation       |
                         +----------------+-----------------+
                                          |
               JOIN / PEER_LIST / BITMAP / HEARTBEAT / MAP_COMPLETE
                                          |
          +-------------------------------+-------------------------------+
          |                               |                               |
          v                               v                               v
   +--------------+    CHUNK_REQ    +--------------+    CHUNK_REQ    +--------------+
   |   Client 1   | <-------------> |   Client 2   | <-------------> |   Client N   |
   |              |   CHUNK_DATA    |              |   CHUNK_DATA    |              |
   +--------------+                 +--------------+                 +--------------+
          ^                               ^                               ^
          |                               |                               |
          +-------------------------------+-------------------------------+
                     Direct peer-to-peer chunk exchange over UDP
```

### Transfer Lifecycle

1. **Bootstrap** — each client sends `JOIN` and receives its assigned peer ID plus the peer registry (`PEER_LIST`).
2. **Discovery** — clients send heartbeats to peers, measure RTT, and advertise their chunk bitmaps.
3. **Seeding** — the server seeds chunks that no active client has yet, at a controlled rate.
4. **P2P exchange** — clients request missing chunks from peers advertising them and select the best peer by RTT and recent loss.
5. **Validation** — each received chunk is checked against its content digest. Once complete, the client sends its manifest hash in `MAP_COMPLETE`.
6. **Completion** — the server compares the manifest with its own and returns `COMPLETE_ACK`.
7. **Churn handling** — after a peer timeout, the server clears the dead peer's inventory, notifies remaining clients with `LEAVE`, and re-seeds any chunks that are no longer available.

---

## Protocol Overview

All messages use a fixed 12-byte network-order header followed by an optional payload.

### Header Layout

| Offset | Size | Field | Description |
|---:|---:|---|---|
| 0 | 1 B | Protocol ID | `0x67` |
| 1 | 1 B | Version / Message Type | 4-bit version and 4-bit message type |
| 2 | 2 B | Sequence Number | Used for requests and heartbeat matching |
| 4 | 2 B | Peer ID | Sender/assigned peer identifier |
| 6 | 2 B | Payload Length | Payload bytes following the header |
| 8 | 4 B | Timestamp Delta | Signed 32-bit timestamp offset in milliseconds |

### Chunk Data Payload

`CHUNK_DATA` uses a compact binary layout instead of pickle: **73 bytes** per chunk.

```text
+------------+----------------+---------------+
| chunk_id   | chunk data     | SHA-256 digest|
| 1 byte     | 64 bytes       | 8 bytes       |
+------------+----------------+---------------+
```

### Message Types

| Message | Purpose |
|---|---|
| `JOIN` | Register a client and request a peer ID |
| `PEER_LIST` | Return the peer registry or notify clients about peer updates |
| `PEER_HEARTBEAT` | Liveness probe used to measure RTT and loss |
| `HEARTBEAT_ACK` | Echo a heartbeat sequence number |
| `CHUNK_BITMAP` | Advertise which of the 256 chunks a client holds |
| `CHUNK_REQ` | Request a specific chunk from a peer |
| `CHUNK_DATA` | Deliver chunk data with its content digest |
| `MAP_COMPLETE` | Submit the completed map manifest hash |
| `COMPLETE_ACK` | Confirm whether the submitted manifest is valid |
| `LEAVE` | Notify peers that a client departed, or that the server is shutting down |
| `ERROR` | Reserved protocol error message type |

The map is **16,384 bytes**, split into **256 chunks of 64 bytes** (a 64 × 64 RGBA grid).

---

## Getting Started

### Requirements

- Python **3.14+**
- UDP networking on localhost or a LAN
- No external Python packages

### Clone and Run

```bash
git clone https://github.com/OmarAhmed279/P2P-CASP-Decentralized-Cartographer-.git
cd P2P-CASP-Decentralized-Cartographer-
python main.py
```

`main.py` starts the server on UDP port `8000`, launches four clients, and prints:

- per-client completion times
- slowest completion time
- total runtime
- duplicate chunk count and duplicate rate

Example output:

```text
Starting clients...
completion times (s): [4.49, 4.64, 4.64, 4.64]
slowest: 4.64
All clients finished! Total time taken: 4.6633 seconds.
Duplicate chunks: 0; duplicate rate: 0.00% of valid CHUNK_DATA packets.
```

---

## Running the Scenarios

The `metrics.py` harness starts the server and clients in one process, observes UDP traffic at the socket layer, and writes per-run metrics and RTT data to `results/`.

Use `--port` if port `8000` is already in use.

### 1. Baseline LAN

```bash
python metrics.py --runs 5 --scenario baseline
```

Checks all clients finish in under 5 seconds, server payload bandwidth stays at or below 50 kbps, and duplicate rate stays within 2%.

### 2. Moderate Loss (5%)

Cross-platform simulated loss:

```bash
python metrics.py --runs 5 --scenario loss5 --sim-loss 0.05
```

On Linux with `tc`/`netem`, configure 5% loss on the loopback interface and omit `--sim-loss`:

```bash
sudo tc qdisc add dev lo root netem loss 5%
python metrics.py --runs 5 --scenario loss5
sudo tc qdisc del dev lo root netem
```

Checks map completion without corruption and duplicate chunk rate at or below 2%.

### 3. Asymmetric Delay (clients 1 and 2)

Simulated 100 ms ± 20 ms delay on the impaired clients:

```bash
python metrics.py --runs 5 --scenario delay \
  --client-base-port 9001 --impaired 1,2 \
  --sim-delay 100 --sim-jitter 20
```

On Linux, the same scenario can be run against real `netem` filters by using fixed client ports (`--client-base-port 9001 --impaired 1,2`) and omitting the `--sim-*` flags.

Checks that unimpaired clients 3 and 4 serve more than 75% of P2P chunk transfers.

### 4. Peer Churn

```bash
python metrics.py --runs 5 --scenario churn --kill-client 2 --kill-at 0.5
```

Silences client 2 once it has received 50% of the map and checks that the remaining clients complete without deadlock.

### Metrics Output

Each run records:

| Metric | Description |
|---|---|
| `slowest_completion_ms` | Time until the slowest client assembles the full map |
| `p2p_transfer_ratio` | Fraction of unique chunk arrivals received from peers rather than the server |
| `unimpaired_served_pct` | Share of P2P chunks served by unimpaired clients (delay scenario) |
| `duplicate_chunk_count` / `duplicate_rate_pct` | Duplicate `CHUNK_DATA` packets received by clients |
| `signaling_overhead_pct` | Bitmap and heartbeat bytes as a percentage of chunk-data bytes |
| `mean_rtt_ms_all_pairs` | Mean heartbeat RTT across measured client pairs |
| `server_avg_kbps` / `server_peak_kbps` | Server application-level bandwidth over the run |
| `server_peak_kbps_incl_udp_ip` | Peak server bandwidth including estimated UDP/IP headers |

Results are saved as:

```text
results/metrics_<scenario>_<timestamp>.csv
results/rtt_<scenario>_<timestamp>.csv
```

---

## Testing and Metrics

Run the unit test suite:

```bash
python -m unittest discover -s tests -v
```

Current protocol test coverage includes header validation, packet size limits, unsupported versions, invalid message types, bitmap wire format, and bitmap range validation.

---

## Reference Results

The following results were collected from the built-in `metrics.py` simulator on Windows with Python 3.14.7, five runs per scenario. Absolute timings depend on the host machine.

| Scenario | Acceptance Criterion | Observed Result | Status |
|---|---|---|---|
| **Baseline LAN** | All 4 clients complete in < 5 s; server bandwidth ≤ 50 kbps | Slowest completion **4.52–4.57 s**; payload peak **43.3–44.7 kbps**; duplicates **0** | Pass |
| **Moderate Loss 5%** | Valid map; duplicate rate ≤ 2% | All maps valid; duplicates **0.00%**; slowest **5.77–6.17 s** | Pass |
| **Asymmetric Delay** | Clients 3 and 4 serve > 75% of P2P transfers | Unimpaired clients served **100%** of P2P transfers; all maps valid | Pass |
| **Peer Churn** | Remaining clients recover without deadlock | Remaining 3 clients completed in **4.49–4.59 s**; dead peer removed after timeout | Pass |

> Bandwidth acceptance uses application payload bytes, matching `metrics.py`. The harness also reports peak bandwidth including estimated UDP/IP headers, which is higher.

---

## Project Structure

```text
.
├── main.py                 # Launches the server and four clients
├── client.py               # Client threads: requests, heartbeats, bitmaps, listener
├── server.py               # Signaling, throttled seeding, timeout handling
├── protocol.py             # Packet headers, message types, chunk serialization, bitmaps
├── payload.py              # Synthetic map generation, chunk digests, manifest hash
├── peer_details.py         # Per-peer state (ID, address, bitmap, RTT)
├── metrics.py              # Scenario runner, socket tap, metrics CSV output
├── tests/
│   └── test_protocol.py    # Protocol and bitmap unit tests
├── pyproject.toml          # Project metadata (Python >= 3.14)
├── uv.lock
└── README.md
```

---

## Design Notes and Limitations

- **Transport** — UDP is intentionally used for low overhead; reliability is handled at the application layer through retries, peer requests, and server re-seeding.
- **Server throttling** — the server seeds at roughly 6 kB/s and includes control-message bytes in its pacing budget.
- **Seeding policy** — the server only sends chunks that are globally missing from active peer inventories, avoiding unnecessary duplicate transmissions during normal operation.
- **Loss and delay testing** — `metrics.py` provides cross-platform socket-level loss and delay simulation. Real `tc`/`netem` testing is recommended on Linux for final deployment validation.
- **Future improvements** — explicit RTT-aware peer filtering on the client request path, broader unit/integration test coverage for client and server behavior, and automated CI scenario runs.
