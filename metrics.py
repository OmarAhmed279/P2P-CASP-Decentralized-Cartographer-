"""
metrics.py - run the P2P-CASP swarm and collect every metric the project PDF asks for.

It starts the server and the clients in this process (like main.py), watches every
UDP packet they send and receive, and reports per run:

    completion_time_ms   time from client start to 100% map assembly (per client + slowest)
    p2p_transfer_ratio   fraction of chunks a client got from peers instead of the server
    duplicate_chunk_count  CHUNK_DATA packets for chunks the client already had
    signaling_overhead   bitmap + heartbeat bytes vs. CHUNK_DATA bytes
    mean_rtt_per_peer    average measured heartbeat RTT for every client -> peer pair
    server bandwidth     average and peak (1 s window) outbound kbps of the server

Usage (run from the project folder):
    python3 metrics.py                         # 5 baseline runs
    python3 metrics.py --runs 5 --scenario loss5
        (turn netem on first:  sudo tc qdisc add dev lo root netem loss 5%)
    python3 metrics.py --sim-loss 0.05         # simulated 5% loss, if netem isn't available
    python3 metrics.py --kill-client 2 --kill-at 0.5   # peer churn: silence client 2 at 50%
    python3 metrics.py --client-base-port 9001 --impaired 1,2 --scenario delay
        (clients use ports 9001-9004; slow down 9001/9002 with netem first, see README)
    python3 metrics.py --client-base-port 9001 --impaired 1,2 --sim-delay 100 --sim-jitter 20
        (simulated delay for the impaired clients, if netem filters aren't available)

Results go to results/metrics_<scenario>_<timestamp>.csv and results/rtt_<scenario>_<timestamp>.csv,
and a min / median / max summary is printed at the end.
"""
import argparse
import csv
import os
import sys
import pickle
import random
import socket
import statistics
import threading
import time
from collections import defaultdict
from datetime import datetime

import protocol
import server
import client
from payload import generate_synthetic_payload

MT = protocol.MessageType
SIGNALING_TYPES = {MT.CHUNK_BITMAP, MT.PEER_HEARTBEAT, MT.HEARTBEAT_ACK}
UDP_IP_OVERHEAD = 28          # 8 bytes UDP + 20 bytes IPv4 header per datagram
SERVER_LIMIT_KBPS = 50.0


# --------------------------------------------------------------------------
# Packet tap: wraps socket.sendto / recvfrom for every socket in this process
# --------------------------------------------------------------------------
class Tap:
    def __init__(self, server_port, sim_loss=0.0, seed=0, delay_ports=(), sim_delay=0.0, sim_jitter=0.0):
        self.server_port = server_port
        self.sim_loss = sim_loss
        self.delay_ports = set(delay_ports)        # local ports of clients whose link is slowed down
        self.sim_delay = sim_delay                 # seconds, one way
        self.sim_jitter = sim_jitter               # seconds, +/- uniform
        self.rng = random.Random(seed)
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        with getattr(self, "lock", threading.Lock()):
            self.sock_peer_id = {}                     # socket id -> peer id it uses in headers
            self.server_sends = []                     # (time, bytes) for every server datagram
            self.sent_bytes_by_type = defaultdict(int) # message type -> bytes sent (all sockets)
            self.hb_sent = {}                          # (sock id, seq, dest addr) -> send time
            self.rtt_samples = defaultdict(list)       # (sock id, peer id) -> [rtt seconds]
            self.got_chunks = defaultdict(set)         # sock id -> chunk ids received
            self.new_from = defaultdict(lambda: defaultdict(int))  # sock id -> source peer -> new chunks
            self.dup = defaultdict(int)                # sock id -> duplicate CHUNK_DATA count
            self.chunk_packets = defaultdict(int)      # sock id -> CHUNK_DATA packets received
            self.dead_socks = set()                    # sockets of "killed" clients

    def is_server(self, sock):
        try:
            return sock.getsockname()[1] == self.server_port
        except OSError:
            return False

    def on_send(self, sock, data, addr):
        """Return True if the datagram should actually be sent."""
        sid = id(sock)
        if sid in self.dead_socks:
            return False
        header = _header(data)
        now = time.perf_counter()
        with self.lock:
            if self.is_server(sock):
                self.server_sends.append((now, len(data)))
            if header:
                msg_type, seq, peer_id = header
                self.sent_bytes_by_type[msg_type] += len(data)
                if not self.is_server(sock) and msg_type != MT.JOIN:
                    self.sock_peer_id[sid] = peer_id
                if msg_type == MT.PEER_HEARTBEAT:
                    self.hb_sent[(sid, seq, addr)] = now
        if self.sim_loss and self.rng.random() < self.sim_loss:
            return False
        return True

    def delay_for(self, sock, addr):
        """Simulated one-way delay for packets from or to an impaired client (0 = none)."""
        if not self.sim_delay or not self.delay_ports:
            return 0.0
        try:
            src_port = sock.getsockname()[1]
        except OSError:
            return 0.0
        if src_port in self.delay_ports or addr[1] in self.delay_ports:
            return max(0.0, self.sim_delay + self.rng.uniform(-self.sim_jitter, self.sim_jitter))
        return 0.0

    def on_recv(self, sock, data, addr):
        sid = id(sock)
        header = _header(data)
        if not header:
            return
        msg_type, seq, peer_id = header
        now = time.perf_counter()
        with self.lock:
            if msg_type == MT.CHUNK_DATA and not self.is_server(sock):
                chunk_id = _chunk_id(data[protocol.HEADER_SIZE:])
                if chunk_id is None:
                    return
                self.chunk_packets[sid] += 1
                if chunk_id in self.got_chunks[sid]:
                    self.dup[sid] += 1
                else:
                    self.got_chunks[sid].add(chunk_id)
                    self.new_from[sid][peer_id] += 1
            elif msg_type == MT.HEARTBEAT_ACK:
                sent = self.hb_sent.pop((sid, seq, addr), None)
                if sent is not None:
                    self.rtt_samples[(sid, peer_id)].append(now - sent)


def _header(data):
    if len(data) < protocol.HEADER_SIZE or data[0] != protocol.PROTO_ID:
        return None
    try:
        _, _, msg_type, seq, peer_id, _, _ = protocol.unpack_header(data)
        return msg_type, seq, peer_id
    except Exception:
        return None


def _chunk_id(payload):
    """Chunk ID of a CHUNK_DATA payload, for both the struct and the pickle format."""
    if len(payload) == getattr(protocol, "CHUNK_DATA_SIZE", -1):
        return payload[0]
    try:
        return pickle.loads(payload)[0]
    except Exception:
        return None


TAP = None
_orig_sendto = socket.socket.sendto
_orig_recvfrom = socket.socket.recvfrom


def _late_send(sock, data, args):
    try:
        _orig_sendto(sock, data, *args)
    except OSError:
        pass                          # socket already closed


def _sendto(sock, data, *args):
    if TAP is not None and not TAP.on_send(sock, data, args[-1]):
        return len(data)              # dropped (simulated loss or killed client)
    if TAP is not None:
        delay = TAP.delay_for(sock, args[-1])
        if delay:
            t = threading.Timer(delay, _late_send, (sock, data, args))
            t.daemon = True
            t.start()
            return len(data)
    return _orig_sendto(sock, data, *args)


def _recvfrom(sock, *args):
    data, addr = _orig_recvfrom(sock, *args)
    if TAP is not None:
        TAP.on_recv(sock, data, addr)
    return data, addr


socket.socket.sendto = _sendto
socket.socket.recvfrom = _recvfrom


# --------------------------------------------------------------------------
# One run
# --------------------------------------------------------------------------
def peak_kbps(sends, window=1.0, extra_per_packet=0):
    """Highest bytes sent in any `window`-second interval, in kbps."""
    best, total, left = 0, 0, 0
    for right in range(len(sends)):
        total += sends[right][1] + extra_per_packet
        while sends[right][0] - sends[left][0] > window:
            total -= sends[left][1] + extra_per_packet
            left += 1
        best = max(best, total)
    return best * 8 / 1000 / window


def run_once(run_idx, args):
    TAP.reset()
    payload, manifest = generate_synthetic_payload(size_bytes=protocol.CHUNK_SIZE * protocol.NUM_CHUNKS)
    srv = server.Server(args.port, payload, manifest)
    server_thread = srv.launch_startup_thread()
    time.sleep(1.0)                                   # let the server bind its socket

    if args.client_base_port:
        try:
            clients = [client.Client("127.0.0.1", args.port, my_port=args.client_base_port + i)
                       for i in range(args.clients)]
        except TypeError:
            sys.exit("--client-base-port needs client.py's Client(ip, port, my_port=0) parameter")
    else:
        clients = [client.Client("127.0.0.1", args.port) for _ in range(args.clients)]
    t0 = time.perf_counter()
    threads = [c.launch_startup_thread() for c in clients]

    # Peer churn: silence one client once it holds kill_at of the map
    killed = None
    if args.kill_client:
        victim = clients[args.kill_client - 1]

        def killer():
            nonlocal killed
            while time.perf_counter() - t0 < args.timeout:
                if victim.bitmap.bit_count() >= args.kill_at * protocol.NUM_CHUNKS:
                    with TAP.lock:
                        TAP.dead_socks.update(s for s, p in TAP.sock_peer_id.items() if p == victim.id)
                    victim.done_event.set()
                    victim.shutdown_event.set()
                    killed = victim.id
                    return
                time.sleep(0.005)
        threading.Thread(target=killer, daemon=True).start()

    deadline = t0 + args.timeout
    for t in threads:
        t.join(max(0.0, deadline - time.perf_counter()))
    hung = any(t.is_alive() for t in threads)
    if not hung:
        server_thread.join(max(0.0, deadline - time.perf_counter()))
        hung = server_thread.is_alive()
    wall = time.perf_counter() - t0

    # ---- collect ----
    index_of = {c.id: i for i, c in enumerate(clients, 1)}     # assigned peer id -> client number (1..N)
    with TAP.lock:
        sid_of = {}                                    # client id -> socket id
        for sid, pid in TAP.sock_peer_id.items():
            sid_of[pid] = sid

        row = {"run": run_idx, "scenario": args.scenario, "hung": hung, "wall_s": round(wall, 3),
               "killed_client": index_of.get(killed, "") if killed is not None else ""}

        # completion_time_ms
        completion = {}
        for i, c in enumerate(clients, 1):
            ct = getattr(c, "completion_time", None)
            completion[c.id] = None if ct is None else ct * 1000
            row[f"completion_ms_c{i}"] = "" if ct is None else round(ct * 1000, 1)
        finished = [v for k, v in completion.items() if v is not None and k != killed]
        row["slowest_completion_ms"] = round(max(finished), 1) if finished else ""
        row["clients_completed"] = sum(1 for k, v in completion.items() if v is not None)

        # p2p_transfer_ratio (unique chunks) + who served the P2P transfers
        from_server = from_peers = 0
        served = defaultdict(int)
        for sid, sources in TAP.new_from.items():
            for src, n in sources.items():
                if src == 0:
                    from_server += n
                else:
                    from_peers += n
                    served[src] += n
        total_new = from_server + from_peers
        row["chunks_from_server"] = from_server
        row["chunks_from_peers"] = from_peers
        row["p2p_transfer_ratio"] = round(from_peers / total_new, 4) if total_new else ""
        row["p2p_served_share"] = ";".join(
            f"c{index_of.get(src, src)}:{100 * n / from_peers:.0f}%"
            for src, n in sorted(served.items(), key=lambda kv: index_of.get(kv[0], 99))) if from_peers else ""
        if args.impaired_set:
            fast = sum(n for src, n in served.items() if index_of.get(src) not in args.impaired_set)
            row["unimpaired_served_pct"] = round(100 * fast / from_peers, 1) if from_peers else ""

        # duplicate_chunk_count
        dups = sum(TAP.dup.values())
        packets = sum(TAP.chunk_packets.values())
        row["duplicate_chunk_count"] = dups
        row["duplicate_rate_pct"] = round(100 * dups / packets, 2) if packets else ""

        # signaling_overhead
        signaling = sum(TAP.sent_bytes_by_type[t] for t in SIGNALING_TYPES)
        chunk_bytes = TAP.sent_bytes_by_type[MT.CHUNK_DATA]
        row["signaling_bytes"] = signaling
        row["chunk_data_bytes"] = chunk_bytes
        row["signaling_overhead_pct"] = round(100 * signaling / chunk_bytes, 2) if chunk_bytes else ""

        # mean_rtt_per_peer
        rtt_rows = []
        all_means = []
        for (sid, peer), samples in sorted(TAP.rtt_samples.items(), key=lambda kv: (TAP.sock_peer_id.get(kv[0][0], -1), kv[0][1])):
            me = TAP.sock_peer_id.get(sid, "?")
            mean_ms = 1000 * statistics.mean(samples)
            all_means.append(mean_ms)
            rtt_rows.append({"run": run_idx, "scenario": args.scenario,
                             "client": index_of.get(me, me), "peer": index_of.get(peer, peer),
                             "mean_rtt_ms": round(mean_ms, 3), "samples": len(samples)})
        row["mean_rtt_ms_all_pairs"] = round(statistics.mean(all_means), 3) if all_means else ""

        # server bandwidth
        sends = sorted(TAP.server_sends)
        server_bytes = sum(b for _, b in sends)
        span = (sends[-1][0] - sends[0][0]) if len(sends) > 1 else 0
        row["server_bytes"] = server_bytes
        row["server_avg_kbps"] = round(server_bytes * 8 / 1000 / span, 2) if span else ""
        row["server_peak_kbps"] = round(peak_kbps(sends), 2) if sends else ""
        row["server_peak_kbps_incl_udp_ip"] = round(peak_kbps(sends, extra_per_packet=UDP_IP_OVERHEAD), 2) if sends else ""

    return row, rtt_rows, hung


# --------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------
SUMMARY_COLS = ["slowest_completion_ms", "p2p_transfer_ratio", "unimpaired_served_pct", "duplicate_chunk_count", "duplicate_rate_pct",
                "signaling_overhead_pct", "mean_rtt_ms_all_pairs", "server_avg_kbps", "server_peak_kbps",
                "server_peak_kbps_incl_udp_ip"]


def summarize(rows, args):
    print("\n" + "=" * 72)
    print(f"SUMMARY  scenario={args.scenario}  runs={len(rows)}   (min / median / max)")
    print("=" * 72)
    for col in SUMMARY_COLS:
        vals = [r[col] for r in rows if r.get(col) not in ("", None)]
        if vals:
            med = round(statistics.median(vals), 4)
            print(f"  {col:<30} {min(vals):>10} / {med:>10} / {max(vals):>10}")
        else:
            print(f"  {col:<30} {'n/a':>10}")

    print("\nACCEPTANCE CHECKS")
    slow = [r["slowest_completion_ms"] for r in rows if r["slowest_completion_ms"] != ""]
    expected = args.clients - (1 if args.kill_client else 0)
    complete_runs = sum(1 for r in rows if not r["hung"] and r["clients_completed"] >= expected)
    print(f"  all clients completed, no hang          {complete_runs}/{len(rows)} runs")
    if args.scenario == "baseline" and not args.sim_loss:
        under5 = sum(1 for s in slow if s < 5000)
        print(f"  baseline: slowest client < 5000 ms      {under5}/{len(rows)} runs")
    peak = [r["server_peak_kbps"] for r in rows if r["server_peak_kbps"] != ""]
    if peak:
        ok = sum(1 for p in peak if p <= SERVER_LIMIT_KBPS)
        print(f"  server peak <= {SERVER_LIMIT_KBPS:.0f} kbps (payload)      {ok}/{len(peak)} runs")
    dup = [r["duplicate_rate_pct"] for r in rows if r["duplicate_rate_pct"] != ""]
    if dup:
        ok = sum(1 for d in dup if d <= 2.0)
        print(f"  duplicate rate <= 2%                    {ok}/{len(dup)} runs")
    fast = [r["unimpaired_served_pct"] for r in rows if r.get("unimpaired_served_pct") not in ("", None)]
    if fast:
        ok = sum(1 for f in fast if f > 75.0)
        print(f"  unimpaired clients serve > 75% of P2P   {ok}/{len(fast)} runs")
    if args.kill_client:
        print(f"  churn: remaining clients finished       {complete_runs}/{len(rows)} runs")
    print()


def main():
    global TAP
    ap = argparse.ArgumentParser(description="Collect P2P-CASP metrics over several runs.")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--clients", type=int, default=4)
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--scenario", default="baseline", help="label written to the CSV (e.g. loss5, delay, churn)")
    ap.add_argument("--sim-loss", type=float, default=0.0, help="simulated send loss 0..1 (use netem when you can)")
    ap.add_argument("--seed", type=int, default=1, help="seed for simulated loss")
    ap.add_argument("--kill-client", type=int, default=0, help="1-based client to silence (peer churn)")
    ap.add_argument("--kill-at", type=float, default=0.5, help="fraction of the map before the kill")
    ap.add_argument("--timeout", type=float, default=60.0, help="seconds before a run counts as hung")
    ap.add_argument("--client-base-port", type=int, default=0,
                    help="give clients fixed ports base..base+N-1 (needed to delay specific clients with netem)")
    ap.add_argument("--impaired", default="", help="comma list of delayed client numbers, e.g. 1,2")
    ap.add_argument("--sim-delay", type=float, default=0.0, help="simulated one-way delay in ms for --impaired clients")
    ap.add_argument("--sim-jitter", type=float, default=0.0, help="simulated jitter in ms (+/-)")
    ap.add_argument("--verbose", action="store_true", help="turn protocol.VERBOSE on")
    args = ap.parse_args()
    args.impaired_set = {int(x) for x in args.impaired.split(",") if x.strip()}
    if args.sim_loss and args.scenario == "baseline":
        args.scenario = f"simloss{int(args.sim_loss * 100)}"
    if args.kill_client and args.scenario == "baseline":
        args.scenario = "churn"

    protocol.VERBOSE = args.verbose
    delay_ports = ([args.client_base_port + i - 1 for i in args.impaired_set]
                   if args.client_base_port else [])
    if args.sim_delay and not delay_ports:
        sys.exit("--sim-delay needs --client-base-port and --impaired")
    if args.sim_delay and args.scenario == "baseline":
        args.scenario = "simdelay"
    TAP = Tap(args.port, args.sim_loss, args.seed, delay_ports, args.sim_delay / 1000, args.sim_jitter / 1000)

    os.makedirs("results", exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    metrics_path = os.path.join("results", f"metrics_{args.scenario}_{stamp}.csv")
    rtt_path = os.path.join("results", f"rtt_{args.scenario}_{stamp}.csv")

    rows, all_rtt = [], []
    for i in range(1, args.runs + 1):
        print(f"run {i}/{args.runs} ...", flush=True)
        row, rtt_rows, hung = run_once(i, args)
        rows.append(row)
        all_rtt.extend(rtt_rows)
        print(f"  slowest={row['slowest_completion_ms']} ms  p2p={row['p2p_transfer_ratio']}  "
              f"dups={row['duplicate_chunk_count']}  overhead={row['signaling_overhead_pct']}%  "
              f"server_peak={row['server_peak_kbps']} kbps" + ("  ** HUNG **" if hung else ""), flush=True)
        if hung:
            print("  run hung; stopping (threads are still running, so later runs would be unreliable).")
            break
        time.sleep(1.0)

    fields = list(rows[0].keys())
    for r in rows:
        for k in r:
            if k not in fields:
                fields.append(k)
    with open(metrics_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    if all_rtt:
        with open(rtt_path, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(all_rtt[0].keys()))
            w.writeheader()
            w.writerows(all_rtt)

    summarize(rows, args)
    print(f"per-run results: {metrics_path}")
    if all_rtt:
        print(f"per-peer RTT:    {rtt_path}")
    if rows[-1]["hung"]:
        os._exit(1)


if __name__ == "__main__":
    main()