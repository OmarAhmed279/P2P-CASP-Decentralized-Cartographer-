# P2P-CASP Mini-RFC

**Protocol:** P2P Content-Addressable Chunk Streaming Protocol (P2P-CASP) ·
**Protocol_ID:** `0x67` (103) · **Version:** 1 · **Transport:** UDP only (RFC 768) ·
**Branch:** `solution-protocol-owning-payload`

## 1. Introduction

P2P-CASP distributes a 16 KiB synthetic map to four clients using a restricted
tracker/seeder server plus direct peer-to-peer UDP transfers. The map is a
64 × 64 grid of 4-byte RGBA cells (16,384 bytes) split into 256 independently
addressable 64-byte chunks generated deterministically from a seed. Clients
assemble chunks out of order, suppress duplicates, and prove completion by
sending the raw 32-byte SHA-256 manifest digest to the server, the sole
validator of `MAP_COMPLETE`.

A new protocol is needed because the task combines a tracker, a hard server
byte budget, availability bitmaps, RTT/loss peer scoring and unreliable UDP
with a 500 ms pull TTL. TCP BitTorrent does not fit the 50 kbps server cap or
timer model; plain request/response UDP lacks inventories and swarm routing.

**Assumptions/constraints.** Trusted nodes share a host or LAN; datagrams may
be lost, delayed, duplicated or reordered. Maximum payload is 1200 bytes
(maximum datagram 1212 bytes, avoiding IP fragmentation), server outbound is
≤ 50 kbps, at least 4 clients + 1 server are supported, and a client keeps at
most 5 concurrent chunk requests with a 500 ms TTL. Seeds make runs repeatable.

## 2. Protocol Architecture

Entities: **Server** (bootstrap tracker, restricted seeder, manifest
validator) and **Clients 1..N** (peers with 16-bit IDs). After registration
clients exchange bitmaps, heartbeats, requests and chunks directly; the server
is outside the P2P data path.

```
Client                         Server                         Other clients
  | JOIN (peer_id=999) ---------> |                                 |
  | <--------- PEER_LIST (all) -- |  allocate ID, PEER_UPDATE ----> |
  | CHUNK_BITMAP ---------------> |  (0.25 s)                     |
  | <--- CHUNK_DATA (<=47.96kbps) |                               |
  | <--------- CHUNK_BITMAP / PEER_HEARTBEAT / CHUNK_DATA -------> |
  | CHUNK_REQ (500 ms TTL) --------------------------------------> |
  | <------------------------------- CHUNK_DATA (64 B) ----------- |
  | MAP_COMPLETE (digest) ------> |                               |
  | <----------------- COMPLETE_ACK(true)                         |
  | (linger 0.75 s, serve requests; each request extends linger)   |
  | LEAVE (x2) -----------------> | peers & server                |
```

**Client FSM.**

```
       JOIN sent (retry every 0.5 s)
[INIT] ------------------------------> [JOINING]
                                           | PEER_LIST -> assigned id
                                           v
                                     [ACTIVE] <----------------+
                                      |  |                     |
                  all 256 bits set    |  | COMPLETE_ACK(false) |
                                      v  | (clear map state)   |
                              [COMPLETE_PENDING] ---------------+
                                      | COMPLETE_ACK(true)
                                      v
                                  [LINGER] -- idle 0.75 s --> [CLOSED]
                                      ^  (CHUNK_REQ resets deadline; LEAVE x2)
```

`ACTIVE` runs a listener, a request loop (0.01 s tick + TTL pruning), a 1 s
heartbeat loop and a 0.25 s bitmap advertiser. `LEAVE` or a 2 s liveness
timeout removes a peer from selection.

**Server FSM.**

```
[STARTUP] --bind--> [LISTENING]
   | JOIN: allocate id, PEER_UPDATE existing, PEER_LIST newcomer
   v
[ACTIVE_SESSION] --seedloop: prune stale peers, seed unique chunks--+
   |  MAP_COMPLETE -> validate digest -> COMPLETE_ACK; PEER_UPDATE  |
   |  no unreported peers remain                                     |
   v                                                                 |
[DRAINING] -- stays alive to re-ACK dropped COMPLETE_ACKs ---------+
   | every peer LEFT or stale (2 s) -> peers_list empty
   v
[CLOSED] -- shutdown_event set; both loops join
```

**Bootstrap routing bias.** The server measures bootstrap lag from sending
`PEER_LIST` to the peer's first `CHUNK_BITMAP`. Peers within 100 ms of the
fastest lag are preferred seeding targets, so in the delay scenario clients
3 & 4 are seeded directly and clients 1 & 2 pull through P2P. Liveness, not
`done`, gates sources.

## 3. Message Formats

Multi-byte fields are big-endian. Header packing:
`HEADER_FORMAT = "!BBHHHi"` (`struct.Struct`, 12 bytes total).

**Header (12 bytes ≤ 16-byte limit).**

| Field | Offset (B) | Size (B) | Struct | Description |
|---|---:|---:|---|---|
| `Protocol_ID` | 0 | 1 | `B` | Constant `0x67` (103) |
| `Version` \| `Message_Type` | 1 | 1 | `B` | High nibble version (1), low nibble type (0–11) |
| `Sequence_Num` | 2 | 2 | `H` | Per-sender sequence, wraps 65535; heartbeat ACKs echo it |
| `Peer_ID` | 4 | 2 | `H` | Sender ID; 0 = server, 999 = unassigned JOIN, 1..N = clients |
| `Payload_Length` | 6 | 2 | `H` | Payload bytes after header, 0..1200; must equal actual length |
| `Timestamp_Delta` | 8 | 4 | `i` | Signed int32 ms since sender process start (monotonic, wrapped) |
| **Total** | | **12** | | Header + payload, max datagram 1212 B |

Byte 1 is a bitfield: bits 7–4 `Version`, bits 3–0 `Message_Type` (`0x13` =
version 1, `CHUNK_BITMAP`). Decode rejects wrong `Protocol_ID`, unsupported
version, unknown type, length > 1200, length mismatch or invalid body schema.
Session-relative `Timestamp_Delta` fits int32 for decades and is comparable
across nodes without wall-clock dependence.

**Message types and payload formats.**

| Code | Name | Payload (B) | Packing / schema | Wire (B) |
|---:|---|---:|---|---:|
| 0 | `JOIN` | 0 | empty | 12 |
| 1 | `PEER_LIST` | 2 + 41n | `!H` count + n `PeerRecord`s (n ≤ 29) | ≤ 1203 |
| 2 | `PEER_HEARTBEAT` | 0 | empty; `Sequence_Num` = probe ID | 12 |
| 3 | `CHUNK_BITMAP` | 32 | 256-bit inventory, big-endian | 44 |
| 4 | `CHUNK_REQ` | 2 | `!H` chunk id (0–255) | 14 |
| 5 | `CHUNK_DATA` | 66 | `!H64s` chunk id + 64 data bytes | 78 |
| 6 | `MAP_COMPLETE` | 32 | raw SHA-256 manifest digest | 44 |
| 7 | `COMPLETE_ACK` | 1 | `!?` bool; only `0x00`/`0x01` accepted | 13 |
| 8 | `HEARTBEAT_ACK` | 0 | empty; echoes probe `Sequence_Num` | 12 |
| 9 | `LEAVE` | 0 | empty graceful departure | 12 |
| 10 | `ERROR` | 1 | `!B` error code 0–255 | 13 |
| 11 | `PEER_UPDATE` | 41 | one `PeerRecord` | 53 |

**`PeerRecord` (41 B, `!H4sH32sB`):** `peer_id` (2), IPv4 (4 raw bytes),
`port` (2), bitmap (32), `done` (1, only 0/1). RTT/loss counters are local
only, never sent on the wire.

**Bitmap encoding.** A 256-bit integer: chunk `c` is held iff
`(bitmap >> c) & 1 == 1`; set via `bitmap | (1 << c)`. Wire encoding is
`bitmap.to_bytes(32, "big")`; decode is `int.from_bytes(raw, "big")`. Chunk 0
is the LSB of the last wire byte, chunk 7 its MSB, chunk 255 the MSB of the
first byte. Bitmaps are sent every 250 ms to every peer and the server; all
256 bits set means the map is complete.

**Fragmentation rule.** One datagram = one complete logical message; no
fragmentation. 64-byte chunks are far below 1200 B and `PEER_LIST` is capped
at 29 records (2 + 29 × 41 = 1191 payload bytes).

## 4. Communication Procedures

1. **Join.** Client sends `JOIN` (`peer_id=999`) until `PEER_LIST` arrives,
   with a 0.5 s retry deadline so unrelated packets cannot starve retries.
   The server assigns the next ID to a new address, sends `PEER_UPDATE` to
   registered peers, and returns the registry in `PEER_LIST`; retries from a
   known address re-send the registry without a new ID. Client takes
   `max(peer_id)` as its ID.
2. **Heartbeats/RTT.** Every 1 s each client sends `PEER_HEARTBEAT` with a
   fresh sequence number to every unfinished peer; `HEARTBEAT_ACK` echoes it.
   Sender computes `rtt = now - ping_sent[(peer_id, seq)]`; probes unanswered
   after 1 s are counted lost.
3. **Availability/pulls.** For each missing chunk the request loop picks the
   lowest-score eligible peer advertising it via `CHUNK_BITMAP` and sends
   `CHUNK_REQ`, at most 5 in flight. A receiver answers `CHUNK_DATA` only if
   it still holds the chunk. Requests aged ≥ 500 ms are pruned and retried.
4. **Out-of-order/duplicates.** `CHUNK_DATA` is stored by chunk ID, setting
   its bitmap bit and clearing its request entry; if the bit was already set
   the chunk is discarded and counted duplicate.
5. **Completion.** With all 256 bits set, the client computes
   `SHA-256(concat(SHA-256(chunk_i) for i=0..255))`, sends `MAP_COMPLETE`
   with the 32-byte digest, and retries every 0.5 s until `COMPLETE_ACK`. The
   server uses `hmac.compare_digest`, marks a match done and broadcasts
   `PEER_UPDATE`. A `false` ACK resets client map state.
6. **Linger/shutdown.** On `true` ACK the client lingers 0.75 s serving
   `CHUNK_REQ`; each served request resets the deadline so fast clients 3 & 4
   outlast slow clients 1 & 2. When idle it sends `LEAVE` twice to all peers
   and the server, sets `shutdown_event` and joins threads. The server stays
   up until peers LEAVE or are pruned at 2 s, allowing re-ACK of dropped
   `COMPLETE_ACK`s.
7. **Churn/errors.** A hard-killed client sends no `LEAVE`; after 2 s silence
   peers exclude it via `last_heard` and the server drops it from
   registry/seeding. Chunks only it held become `bit_counts == 0` and are
   re-seeded; survivors continue without deadlock. Decode errors are counted
   and ignored; socket `OSError`s are logged and retried by timers.

## 5. Reliability & Performance Features

* **Timers.** Chunk TTL 500 ms then eligible again; `MAP_COMPLETE` every
  500 ms until ACK; `JOIN` deadline 500 ms; heartbeat every 1 s with 1 s loss
  timeout; server seed retry after 1 s if still absent from all bitmaps.
* **Peer score.** `score(p) = mean_rtt_ms(p) + 200.0 * loss_rate(p)`, where
  `mean_rtt_ms` averages samples (infinite if unmeasured) and
  `loss_rate = heartbeats_lost / (heartbeats_acked + heartbeats_lost)` (0 if
  unresolved). Lower is better; only finite-RTT peers heard within 2 s are
  eligible, so continuous RTT updates deprioritise dead or delayed peers.
* **Server throttle.** One shared token bucket charges every server datagram:
  refill 5800 B/s, capacity 195 B → at most 5995 B in any 1 s window =
  **47.96 kbps < 50 kbps**. `PEER_LIST`, `PEER_UPDATE` and `COMPLETE_ACK` are
  priority waiters served before seeding.
* **Restricted unique seeding.** Only chunks with `bit_counts == 0` (no known
  holder) and not globally seeded in the last 1 s are considered; the rarest
  is seeded once to the fewest-chunk responsive target. This sends 256 server
  chunks (25% of deliveries); the other 768 (75%) are P2P. Lost seeds retry
  after 1 s; a dead holder's chunks become eligible again.
* **Bitmaps, duplicates, liveness.** Bitmaps repeat every 250 ms (measured
  signaling ratio 0.18–0.55). Membership is checked before storing;
  duplicates are dropped and counted. Liveness timeout 2 s equals 8 missed
  advertisements, so a killed peer disappears without `LEAVE`.

**Measured results (5 seeds 42–46; median [min–max]; `artifacts/final5`).**

| Scenario | Completion max (ms) | p2p | Duplicates | Signaling | Server avg/peak kbps | Checks |
|---|---|---|---|---|---|---|
| Baseline | 3771 [3631–3886] | 0.750 | 0 / 0.000 | 0.180 [0.175–0.188] | 37.1 / 47.6 | all 4 < 5 s, ≤ 50 kbps |
| Loss 5% | 4976 [4588–5110] | 0.750 | 0 / 0.000 | 0.220 [0.200–0.231] | 29.1 / 47.6 | 4/4 digests valid, dup ≤ 2% |
| Delay 100±20 ms (C1,C2) | 12653 [12550–12848] | 0.750 | 0 / 0.000 | 0.530 [0.388–0.549] | 12.0 / 47.6 | C3+C4 serve 0.819 [0.786–0.863] P2P; 0.930 [0.913–0.949] of C1+C2 pulls |
| Churn kill C2 at 128 | 5572 [5561–5627] | 0.707 [0.691–0.719] | 0 / 0.000 | 0.241 [0.230–0.252] | 39.6 / 47.6 | 3 survivors complete, 1 stale removed |

All checks passed in 20/20 runs. Variance comes from OS scheduling, seeded
loss positions and ±20 ms jitter. Churn p2p is lower because client 2's
seeded chunks were lost on kill and re-seeded. Mean RTT per peer is exported
per client→peer pair (baseline ≈1 ms; delay ≈214–220 ms to unimpaired peers,
≈450 ms between delayed clients).

## 6. Experimental Evaluation Plan

Metrics: `completion_time_ms` (max per run; per-client values too),
`p2p_transfer_ratio` (peer-accepted ÷ accepted chunks),
`duplicate_chunk_count` (+ ratio to received `CHUNK_DATA`),
`signaling_overhead` (`CHUNK_BITMAP` + `PEER_HEARTBEAT` + `HEARTBEAT_ACK`
wire bytes ÷ chunk payload bytes), `mean_rtt_per_peer`, server average and
sliding 1 s peak kbps.

`scripts/run_experiments.py --seeds 42,43,44,45,46` launches each node as a
separate process, writes packet logs, pcaps, logs and metrics, and appends
`results.csv` + `runs.jsonl`; `aggregate.json`/`aggregate.csv` report
min/median/max and `scripts/plot_results.py` draws SVG plots.
`run_experiments.sh` wraps the runner. On Windows/macOS/Linux the socket
harness applies per-node loss/delay deterministically without root, modeling
delay on both directions of a delayed node's link (100 ms ± 20 ms each way).
Kernel equivalents on per-node interfaces:

```bash
# baseline: no qdisc
# loss 5% on every node egress
sudo tc qdisc add dev <IF> root netem loss 5%
# delay 100 ms ± 20 ms on clients 1 & 2 interfaces
sudo tc qdisc add dev <IF> root netem delay 100ms 20ms
# cleanup
sudo tc qdisc del dev <IF> root
```

`scripts/netem_linux.sh` applies/clears these. On one host per-client
asymmetric kernel delay needs namespaces or VM interfaces; the default harness
gives per-node semantics on one host. Each scenario repeats 5 times (seeds
42–46); packet logs/pcaps for seeds 42 and 43 are included per scenario,
while CSV/JSONL/aggregates cover all five.

## 7. Example Use Case Walkthrough

Baseline trace, `artifacts/final5/runs/baseline_seed42`, client-1 packet log
(ms from JOIN at epoch 1798245347.3217; server port 8000):

| t (ms) | Direction | Message | Header (seq, peer_id, payload len) | Wire B |
|---:|---|---|---|---:|
| 0.00 | C1 → server | `JOIN` | seq 0, peer 999, len 0 | 12 |
| 3.75 | server → C1 | `PEER_LIST` | seq 0, peer 0, len 43 (1 record) | 55 |
| 11.41 | C1 → server | `CHUNK_BITMAP` | seq 1, peer 1, len 32 | 44 |
| 17.08 | server → C1 | `CHUNK_DATA` chunk 0 | seq 1, peer 0, len 66 | 78 |
| 1035.84 | C1 → C2 (port 56303) | `CHUNK_REQ` | seq 65, peer 1, len 2 | 14 |
| 1037.54 | C2 → C1 | `CHUNK_DATA` | seq 50, peer 2, len 66 | 78 |
| 3775.47 | C1 → server | `MAP_COMPLETE` | seq 438, peer 1, len 32 | 44 |
| 3777.54 | server → C1 | `COMPLETE_ACK` | seq 275, peer 0, len 1 (`true`) | 13 |
| 4538.63 | C1 → C3/C4/server | `LEAVE` (2 rounds) | seq 442/443, peer 1, len 0 | 12 each |

**PCAP excerpt** (`pcaps/capture-client-1-23372.pcap`, classic libpcap,
Ethernet + IPv4 + UDP wrapper around real payloads; records client-1 egress).
JOIN 12 B `67 10 00 00 03 e7 00 00 00 00 00 08` (`67`=ID, `10`=v1/type 0,
`0000`=seq, `03e7`=peer 999, `0000`=len, `00000008`=timestamp 8 ms). First
`CHUNK_BITMAP` 44 B `67 13 00 01 00 01 00 20 00000014 ...` (type 3, seq 1,
peer 1, len 0x20=32, timestamp 20 ms). A later record
`67 15 00 03 00 01 00 42 00000177 0000 0a28...` is client-1 sending
`CHUNK_DATA` to client 2 (type 5, seq 3, peer 1, len 0x42=66, timestamp
0x177=375 ms, body starts with chunk id 0 + 64 data bytes). Wireshark or
`tshark -r` opens the files; filter `udp.port == 8000 || udp`.

## 8. Limitations & Future Work

* UDP gives no guarantee; lost chunks rely on 500 ms TTL retries and control
  on periodic timers. Above 5% loss latency grows because only 5 requests may
  be in flight. Seeding each chunk once relies on lingering peers; multiple
  simultaneous peer deaths may force extra re-seeding within the 50 kbps cap.
* The socket harness models loss/delay/jitter, not kernel queue shaping,
  bandwidth limits or reordering beyond jitter; kernel netem
  (`scripts/netem_linux.sh`) works per Linux interface, and one-host
  asymmetric delay needs namespaces or VMs.
* `Timestamp_Delta` wraps after ~24.8 days. There is no authentication or
  encryption; trust is assumed for the testbed. Future work: per-chunk Merkle
  proofs, adaptive concurrency based on observed loss, and P2P pacing.

## 9. References

1. J. Postel, *User Datagram Protocol*, RFC 768, 1980.
2. V. Paxson et al., *Computing TCP's Retransmission Timer*, RFC 6298, 2011.
3. B. Cohen, *The BitTorrent Protocol Specification* (BEP 3), 2008.
4. *UDP Tracker Protocol for BitTorrent* (BEP 15), 2008.
5. Z. Shelby et al., *The Constrained Application Protocol (CoAP)*, RFC 7252, 2014.
6. A. Stanford-Clark and H.-L. Truong, *MQTT for Sensor Networks (MQTT-SN)*, v1.2, 2013.
7. J. Iyengar and M. Thomson, *QUIC: A UDP-Based Multiplexed and Secure Transport*, RFC 9000, 2021.
8. Python Software Foundation, `socket`, `struct`, `hashlib`, `threading` documentation (Python 3.14).

## 10. Originality and Academic Integrity

P2P-CASP is an original course protocol using only the Python standard
library (no ENet, RakNet, Lidgren or other networking/game libraries). Its
unique name/ID (`P2P-CASP`, `Protocol_ID=0x67`, version 1) and original
mechanisms:

1. **Nibble-packed header, session-relative monotonic timestamps, typed
   payload registry.** Version/type share a byte; `Timestamp_Delta` is signed
   ms since each sender's process start, keeping 12-byte headers stable
   across machines; `protocol.py` owns header and every body schema.
2. **Composite RTT + heartbeat-loss selection with liveness gating.** Score =
   mean RTT + 200 ms × loss rate; stale peers are excluded and unmeasured
   peers are `+inf`, never falsely fastest.
3. **Responsiveness-biased, rarity-first unique seeding under one shared
   byte-accurate token bucket.** Control packets outrank seeding; each unique
   chunk is seeded once to a low-bootstrap-lag peer; lost or dead-holder
   chunks become eligible after the retry window.
4. **Request-extended completion linger.** Completed clients remain sources
   while peers request their chunks, then send duplicated `LEAVE`.

Known protocols differ structurally: BitTorrent/BEP 3 uses bencoded TCP
messages, 20-byte SHA-1 piece hashes and tit-for-tat choking, not a 12-byte
UDP header, periodic bitmaps and a token-bucketed UDP seeder; BEP 15 covers
only tracker discovery. MQTT-SN is broker-based publish/subscribe; CoAP
block-wise transfer is client-server with options/tokens and no peer
inventory; QUIC provides reliable encrypted streams, whereas P2P-CASP is an
unreliable datagram control plane with application-level TTL retries. Code,
tests, scripts and results were produced for this project; external
references are cited above.
