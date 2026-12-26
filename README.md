# P2P-CASP — Decentralized Cartographer

Original UDP-only, application-layer peer-to-peer protocol implementing the
P2P Content-Addressable Chunk Streaming Protocol (P2P-CASP) for the Computer
Networks major task. A tracker/seeder server registers clients, seeds map
chunks under a hard 50 kbps outbound budget, and validates completion; clients
assemble a 16 KiB map (64 × 64 RGBA grid, 256 × 64-byte chunks) from each
other using bitmaps, heartbeats, RTT/loss peer scoring, parallel chunk pulls,
duplicate suppression and out-of-order assembly.

- **Protocol spec:** [`docs/Mini-RFC.md`](docs/Mini-RFC.md) (all 10 required headings; ~5 pages compact print)
- **Measured results and reproducible artifacts:** [`artifacts/final5/`](artifacts/final5/)
- **Branch:** `solution-protocol-owning-payload` (solution branch; `main` is left untouched)

## Requirements → implementation map

| PDF requirement | Where implemented |
|---|---|
| UDP only, custom binary header ≤ 16 bytes (`Protocol_ID`, `Version`, `Message_Type`, `Sequence_Num`, `Peer_ID`, `Payload_Length`) | `protocol.py`: 12-byte `!BBHHHi` header; `Protocol_ID=0x67`, version 1, nibble-packed type |
| Max application payload ≤ 1200 bytes | `protocol.py` `MAX_PAYLOAD_SIZE=1200`, `MAX_PACKET_SIZE=1212`; decode rejects larger/truncated |
| 64 × 64 grid = 256 chunks × 64 B | `main.py` deterministic synthetic payload; `protocol.CHUNK_SIZE=64`, `NUM_CHUNKS=256` |
| `PEER_HEARTBEAT`, `CHUNK_BITMAP`, `CHUNK_REQ`, `CHUNK_DATA` (+ support messages) | `protocol.py` typed payload codec table; `client.py` threads; `server.py` mainloop |
| Dynamic peer selection by RTT and loss | `peer_details.py` (`mean_rtt_ms`, `loss_rate`, `selection_score`), `client.py` `_eligible_peers` / `_peer_score` |
| Duplicate suppression and out-of-order assembly | `client.py` `listen()` `CHUNK_DATA` handler; bitmap membership check before storing |
| Chunk request TTL 500 ms | `client.py` `CHUNK_REQUEST_TTL_SECONDS=0.5`; expired in-flight requests are pruned and retried |
| Bootstrap tracker + restricted seeder + authoritative digest validation | `server.py` mainloop registry, `seedloop`, `verify_client_manifest` (SHA-256 digest of chunk digests) |
| Hard ≤ 50 kbps server total outbound | `server.py` shared byte token bucket: 5800 B/s + 195 B burst → peak ≤ 47.96 kbps; all sends including control packets charged |
| Minimum 4 clients + 1 server | `main.py`; experiment runner spawns 1 server + 4 client processes |
| Baseline < 5 s, server ≤ 50 kbps | 5-seed median max completion 3771 ms (range 3631–3886); peak 1 s 47.6 kbps |
| Loss 5% completes uncorrupted, duplicates ≤ 2% | 5/5 passed; duplicate count 0 (0.000%) in all runs |
| Delay 100 ms ± 20 ms on clients 1 & 2; clients 3 & 4 handle > 75% of P2P transfers | socket impairment harness; 5/5 passed; C3+C4 share 0.819 [0.786–0.863] overall, 0.930 [0.913–0.949] of delayed clients' P2P pulls |
| Hard kill client 2 at 50%, survivors route without deadlock | `scripts/run_experiments.py` kills at 128 received chunks; 5/5 passed, 3 survivors complete, stale peer removed |
| Metrics: `completion_time_ms`, `p2p_transfer_ratio`, `duplicate_chunk_count`, `signaling_overhead`, `mean_rtt_per_peer` | `metrics.py` `TrafficMetrics`, `peer_details.py`, snapshots in `client.py`/`server.py`/`main.py`, summaries in experiment runner |
| Packet logs + `.pcap` traces (≥ 2 runs per scenario) | `metrics.py` `PacketLogger` JSONL; `scripts/impairment.py` `PcapWriter`; seeds 42 and 43 pcaps/packet logs delivered for all 4 scenarios |
| ≥ 5 repetitions, median and range | `--seeds 42,43,44,45,46`; `aggregate.json`, `aggregate.csv`, `results.csv`, `runs.jsonl` |
| `run_experiments.sh` and Linux netem commands | `scripts/run_experiments.sh`, `scripts/run_experiments.py`, `scripts/netem_linux.sh` |
| Plots / CSV / pcap deliverables | `scripts/plot_results.py` SVG plots; curated `artifacts/final5/` |

## Repository layout

| Path | Purpose |
|---|---|
| `protocol.py` | Header + per-message typed binary codecs, bitmap helpers, 1200-byte payload enforcement |
| `client.py` | Client state, listener, request loop, heartbeat/RTT measurement, bitmap advertisement, completion/linger/LEAVE |
| `server.py` | UDP tracker, rate-limited unique seeder, manifest validator, stale-peer cleanup, shutdown |
| `peer_details.py` | Local peer state: RTT samples, heartbeat loss counters, selection score; wire-safe `PeerRecord` conversion |
| `metrics.py` | Thread-safe `TrafficMetrics` + optional buffered JSONL `PacketLogger` |
| `main.py` | Single-host launcher: 1 server + 4 clients, deterministic payload, optional metrics JSON |
| `scripts/run_experiments.py` | Multi-process experiment runner, artifact writers, acceptance checks, CSV/JSONL/aggregate outputs |
| `scripts/run_node.py` | One node process wrapper (server/client), metrics snapshot writer |
| `scripts/impairment.py` | Cross-platform socket-layer loss/delay/jitter harness + libpcap writer |
| `scripts/plot_results.py` | Dependency-free SVG bar/whisker plots (median + min/max range) |
| `scripts/run_experiments.sh` | Bash entry point for the experiment runner |
| `scripts/netem_linux.sh` | Linux `tc netem` helper for kernel-level impairment on an interface |
| `tests/` | 44 `unittest` tests (protocol codecs, metrics/logging, peer selection, client/server logic) |
| `artifacts/final5/` | 5-seed aggregate, CSV/JSONL, plots, full traces/pcaps for seeds 42 and 43 |

## Quick start

Requires Python 3.10+ (tested on Python 3.14.7, Windows 11). No external
dependencies are needed.

```bash
# Run the single-process 1 server + 4 clients demo
python -X utf8 main.py

# Optional JSON metrics output for the demo run
# PowerShell: $env:P2P_CASP_METRICS_JSON = "metrics.json"; python -X utf8 main.py
P2P_CASP_METRICS_JSON=metrics.json python -X utf8 main.py
```

`main.py` generates a deterministic 16,384-byte payload from
`P2P_CASP_SEED` (default 42), starts the server on UDP 8000, launches four
clients after a 5 s pre-roll, prints per-node progress and a `METRICS:` line.
The raw server/client prints are intentionally verbose; all protocol events
are also available as structured artifacts from the experiment runner.

## Reproducing the experiments

The runner starts each of the five nodes in its own process, applies the
scenario's per-node impairment, waits for completion/shutdown, writes node
metrics, and computes acceptance checks.

```powershell
# PowerShell: full 5-seed matrix (about 3.5 minutes)
python -X utf8 scripts/run_experiments.py `
  --scenarios baseline,loss,delay,churn `
  --seeds 42,43,44,45,46 --timeout 45 `
  --out-dir (Join-Path $env:TEMP 'p2p_final5')

# Plots from aggregate.json
python -X utf8 scripts/plot_results.py --out-dir (Join-Path $env:TEMP 'p2p_final5')
```

```bash
# Linux / WSL / Git Bash
./scripts/run_experiments.sh --scenarios baseline,loss,delay,churn \
  --seeds 42,43,44,45,46 --timeout 45 --out-dir results/final5
python -X utf8 scripts/plot_results.py --out-dir results/final5
```

Useful runner options:

- `--scenarios baseline,loss,delay,churn` — subset to run.
- `--seeds 42,43,44,45,46` — deterministic seeds, one run per seed per scenario.
- `--timeout 45` — per-scenario timeout in seconds.
- `--no-packet-log` — disable JSONL packet logs and pcaps (leaves only
  logs/metrics; the delay scenario's source-share checks need packet logs and
  will fail without them, so keep logging on for full validation).
- `--out-dir <dir>` — defaults to `results/<timestamp>`.

Per-run artifacts (`<out-dir>/<scenario>_seed<seed>/`):

| Item | Description |
|---|---|
| `logs/` | Raw stdout/stderr of each node process |
| `metrics/` | Final per-node JSON metrics snapshots (`metrics-server.json`, `metrics-client-*.json`) |
| `packets/` | Per-node JSONL packet log (`packets-client-*.jsonl`, `packets-server.jsonl`) |
| `pcaps/` | Per-node libpcap capture (`capture-<node>-<pid>.pcap`) |
| `summary.json` | Full per-run summary, checks, delay routing / churn details |

Top-level outputs: `results.csv` (one row per run), `runs.jsonl` (full
summaries), `aggregate.json` + `aggregate.csv` (min/median/max/mean across
seeds per scenario), `environment.json` (timestamp, platform, Python version,
git commit/branch, seeds), and `plots/*.svg`.

## Metrics

| Metric | Formula / meaning |
|---|---|
| `completion_time_ms` | Per client: milliseconds from `start_client()` to receiving the 256th distinct chunk (max across clients reported as `completion_time_ms_max`) |
| `p2p_transfer_ratio` | Accepted chunks from peer clients (`peer_id != 0`) ÷ all accepted chunks (server + peers) |
| `duplicate_chunk_count` | `CHUNK_DATA` deliveries discarded because the chunk's bitmap bit was already set; `duplicate_chunk_ratio` divides by received `CHUNK_DATA` datagrams |
| `signaling_overhead` | Wire bytes of `CHUNK_BITMAP`, `PEER_HEARTBEAT`, `HEARTBEAT_ACK` (sent + received) ÷ chunk payload bytes; reported as `signaling_overhead_ratio` |
| `mean_rtt_per_peer` | Per client→peer average of measured heartbeat RTT samples (ms), preserved per pair in `mean_rtt_per_peer_ms`; unmeasured peers are `null` |
| `server_outbound_kbps` | Server bytes sent × 8 ÷ active outbound window seconds ÷ 1000 (must be ≤ 50) |
| `server_peak_1s_outbound_kbps` | Maximum bytes in any sliding 1 s window × 8 ÷ 1000 (≤ 47.96 by token-bucket construction) |

`metrics.py` maps signaling only to `CHUNK_BITMAP`, `PEER_HEARTBEAT` and
`HEARTBEAT_ACK`; request/chunk/control packets are counted separately.
`peer_details.py` keeps RTT samples and loss counters local (never on the
wire).

## Scenarios and acceptance checks

| Scenario | Impairment | Checks enforced by the runner |
|---|---|---|
| `baseline` | none | 4 clients complete, all digests acknowledged, max completion < 5000 ms, server avg and peak-1s ≤ 50 kbps, pcaps/packet logs for all 5 nodes |
| `loss` | 5% independent egress loss on every node | 4 complete, server validates 4 digests, duplicate ratio ≤ 2%, server ≤ 50 kbps |
| `delay` | clients 1 & 2: +100 ms ± 20 ms delay on both link directions | 4 complete and validated, clients 3 & 4 serve > 75% of P2P `CHUNK_DATA` (`share_3_4_sent`) and > 75% of delayed clients' P2P pulls (`share_3_4_for_delayed_clients`) |
| `churn` | hard-kill client 2 when it has received 128/256 chunks (~50%) | client 2 killed at ≥ 128 chunks, 3 surviving clients complete, server exits cleanly, at least one stale/dead peer removed |

### Impairment: cross-platform harness vs Linux `tc netem`

The default runner uses `scripts/impairment.py`, a socket-layer proxy
installed only in `scripts/run_node.py`. It applies the same per-node loss
and delay/jitter policy as netem without requiring root or namespaces:

- **loss 5%** — every node's outbound `sendto` is dropped with probability
  0.05 using a seed + node-name RNG.
- **delay 100 ms ± 20 ms** — clients 1 & 2 delay both outgoing sends and
  incoming receives by `100 ms + uniform(-20, +20) ms`; other nodes are
  unaffected. This models a 100 ms ± 20 ms one-way impaired link for those
  clients in both directions (RTT to an unimpaired peer ≈ 200 ms,
  delayed-to-delayed ≈ 400 ms). It is a userspace queue, not a kernel qdisc:
  it does not model link bandwidth shaping or reordering beyond jitter.

Linux kernel `tc netem` equivalents (apply per node interface; on a single
host run clients 1 & 2 in network namespaces or separate VMs with their own
interfaces):

```bash
# loss 5% on every node's egress interface
sudo tc qdisc add dev <IF> root netem loss 5%

# delay 100 ms with 20 ms jitter on clients 1 & 2 interfaces
sudo tc qdisc add dev <IF> root netem delay 100ms 20ms

# inspect / remove
tc qdisc show dev <IF>
sudo tc qdisc del dev <IF> root
```

`scripts/netem_linux.sh` wraps these commands:

```bash
sudo ./scripts/netem_linux.sh apply-loss eth0
sudo ./scripts/netem_linux.sh apply-delay eth0
sudo ./scripts/netem_linux.sh clear eth0
sudo ./scripts/netem_linux.sh show eth0
```

If you run nodes on separate interfaces/VMs with kernel netem, keep the
netem qdisc active while launching each node directly (`python -X utf8
scripts/run_node.py ...` or `main.py`) and do not add the Python harness
`--loss/--delay-ms/--jitter-ms` flags. The default automated
`run_experiments.sh` uses the cross-platform harness so it reproduces all
four scenarios on Windows, macOS and a single Linux host.

## Packet logging and pcap

Set `P2P_CASP_PACKET_LOG_DIR=<dir>` to enable `PacketLogger` for normal
`main.py` runs (the experiment runner sets it per run). Each node writes
`packets-<node>.jsonl`; records are buffered and flushed every 32 lines or
0.25 s and on close. Example record:

```json
{"time":1798245347.3216615,"node":"client-1","direction":"send","address":"127.0.0.1:8000","size":12,"msg_type":"JOIN","protocol_id":103,"version":1,"sequence_number":0,"peer_id":999,"payload_length":0,"timestamp_delta_ms":7}
```

`scripts/impairment.py` also records every datagram passed through a node's
socket into `pcaps/capture-<node>-<pid>.pcap` (classic libpcap, Ethernet +
synthetic IPv4 + UDP headers around the real 12-byte P2P-CASP header and
payload). Dropped packets are captured on egress as netem/tcpdump would see
before the drop. The files open in Wireshark or `tshark -r file.pcap`; the
synthetic frames are for offline inspection only, not actual transmitted
frames. All 5 nodes' pcaps are required to contain at least one record by the
baseline/loss/delay/churn checks.

## Tests

```bash
python -m unittest discover -s tests -v
```

44 tests cover:

- `tests/test_protocol.py` — header size, nibble packing, every message
  codec round-trip/rejection, MTU/payload limits, bitmap bounds.
- `tests/test_metrics.py` — metric counters/ratios, isolated snapshots,
  disabled-by-default packet logging, JSONL header metadata and async rename.
- `tests/test_peer_details.py` — unmeasured peer is `+inf`, RTT/loss
  statistics, selection score, wire record excludes local RTT state.
- `tests/test_client_server_logic.py` — peer eligibility/liveness/completed
  lingering, loss penalty, LEAVE fan-out, 500 ms TTL request pruning,
  manifest verification, sliding 1 s peak window, server snapshot fields.

## Results summary (artifacts/final5)

Five seeds (42–46) per scenario, Windows 11, Python 3.14.7, packet logs and
pcaps enabled. All 20 runs passed every check.

| Scenario | `completion_time_ms` max median [min–max] | `p2p_transfer_ratio` | `duplicate_chunk_count` | `signaling_overhead` median | Server avg / peak 1 s kbps |
|---|---|---|---|---|---|
| baseline | 3771 [3631–3886] | 0.750 | 0 | 0.180 | 37.1 / 47.6 |
| loss | 4976 [4588–5110] | 0.750 | 0 (0.000%) | 0.220 | 29.1 / 47.6 |
| delay | 12653 [12550–12848] | 0.750 | 0 | 0.530 | 12.0 / 47.6 |
| churn | 5572 [5561–5627] | 0.707 [0.691–0.719] | 0 | 0.241 | 39.6 / 47.6 |

Delay routing: clients 3 & 4 serve 81.9% [78.6–86.3%] of all P2P chunk
transfers and 93.0% [91.3–94.9%] of delayed clients 1 & 2's P2P pulls.
Churn: client 2 was hard-killed at 128 received chunks; the remaining three
clients completed and the server detected/removed the dead peer.

Curated artifacts in [`artifacts/final5/`](artifacts/final5/):

- `results.csv`, `runs.jsonl`, `aggregate.json`, `aggregate.csv`,
  `environment.json`, `plots/*.svg`
- `runs/<scenario>_seed42/` and `runs/<scenario>_seed43/` — full logs,
  metrics, JSONL packet logs and five-node pcaps per scenario (the two runs
  per scenario required for pcap traces; the CSV/aggregate covers all five
  seeds).

## Notes and limitations

- `main.py` has a fixed 5 s startup pre-roll before clients start; the
  experiment runner launches nodes immediately so measured completion is not
  inflated by that sleep.
- Windows UDP to closed localhost ports can raise `ConnectionResetError`;
  `_disable_udp_connreset` plus per-send/receive `OSError` handling keeps
  loops alive on Windows and Linux.
- The server's scheduler is intentionally single-host and Python-thread
  based; `main.py` and the experiment runner bind UDP port 8000, so stop
  other runs before starting a new one.
- The full Mini-RFC (header/offset/struct tables, bitfield encoding, FSMs,
  peer-selection algorithm, originality justification) is in
  [`docs/Mini-RFC.md`](docs/Mini-RFC.md).
