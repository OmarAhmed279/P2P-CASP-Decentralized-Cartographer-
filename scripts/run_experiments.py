#!/usr/bin/env python3
"""Run reproducible P2P-CASP acceptance experiments across all PDF scenarios.

Scenarios implemented (see docs/Mini-RFC.md and README.md):
  baseline : no impairment; all 4 clients complete in < 5 s, server <= 50 kbps
  loss     : 5% egress loss on every node; map completes, duplicates <= 2%
  delay    : clients 1 & 2 delayed 100 ms +/- 20 ms each direction; clients
             3 & 4 must serve > 75% of P2P CHUNK_DATA transfers
  churn    : hard-kill client 2 after it accepts 128/256 chunks (50%); the
             remaining 3 clients must complete and the server must shut down

Each node runs in its own process through scripts/run_node.py, with optional
socket-level impairment (scripts/impairment.py). Artifacts per run:
  logs/      raw stdout/stderr of every node
  metrics/   per-node metrics JSON snapshots
  packets/   per-node JSONL packet send/receive logs
  pcaps/     per-node libpcap captures (real payloads wrapped in synthetic
             Ethernet/IPv4/UDP headers) for Wireshark/tshark inspection
Results are appended to <out-dir>/results.csv and <out-dir>/runs.jsonl.

On Linux/WSL, scripts/run_experiments.sh wraps this runner and documents the
equivalent kernel tc netem commands; the Python harness here is the
cross-platform alternative that works on Windows without root.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import statistics
import struct
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
RUN_NODE = Path(__file__).resolve().parent / "run_node.py"
ALL_SCENARIOS = ("baseline", "loss", "delay", "churn")
PEER_LIST_PATTERN = re.compile(r"CLIENT ID = (\d+): received a PEER LIST from SERVER")


# ---------------------------------------------------------------------------
# Small process/file helpers
# ---------------------------------------------------------------------------
def read_text(path: Path) -> str:
    """Read a live log file without failing if it is being written."""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def wait_for_text(
    path: Path, needle: str, proc: subprocess.Popen, timeout: float
) -> bool:
    """Wait until needle appears in path, or process exits/timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if needle in read_text(path):
            return True
        if proc.poll() is not None:
            # One final read after exit, then report failure.
            return needle in read_text(path)
        time.sleep(0.01)
    return False


def node_impairment_args(scenario: str, role: str, index: int) -> list[str]:
    """Return netem-equivalent CLI impairment flags for one node."""
    if scenario == "loss":
        # netem loss 5% on each node's egress. The server's control and data
        # traffic are equally affected, as on a real impaired link.
        return ["--loss", "0.05"]
    if scenario == "delay" and role == "client" and index in (1, 2):
        # Clients 1 & 2: delay 100ms 20ms jitter in both directions.
        return ["--delay-ms", "100", "--jitter-ms", "20"]
    return []


class NodeProcess:
    """One spawned run_node.py process with its stdout/stderr log files."""

    def __init__(
        self,
        name: str,
        proc: subprocess.Popen,
        stdout_path: Path,
        stderr_fh,
    ):
        self.name = name
        self.proc = proc
        self.stdout_path = stdout_path
        self._stderr_fh = stderr_fh

    def close(self) -> None:
        try:
            self._stderr_fh.close()
        except OSError:
            pass


def spawn_node(
    name: str,
    role: str,
    args: argparse.Namespace,
    run_dir: Path,
    index: int,
    scenario: str,
) -> NodeProcess:
    """Launch one node process with its logs and artifacts directories."""
    log_path = run_dir / "logs" / f"{name}.log"
    err_path = run_dir / "logs" / f"{name}.err.log"
    cmd = [
        sys.executable,
        "-u",
        "-X",
        "utf8",
        str(RUN_NODE),
        "--role",
        role,
        "--port",
        str(args.port),
        "--seed",
        str(args.seed),
        "--node-name",
        name,
        "--metrics-dir",
        str(run_dir / "metrics"),
    ]
    if args.packet_log:
        cmd += [
            "--packet-log-dir",
            str(run_dir / "packets"),
            "--pcap-dir",
            str(run_dir / "pcaps"),
        ]
    cmd += node_impairment_args(scenario, role, index)
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    # Avoid inheriting metrics/packet env vars from an unrelated main.py run.
    env.pop("P2P_CASP_METRICS_JSON", None)
    env["P2P_CASP_PACKET_LOG_DIR"] = (
        str(run_dir / "packets") if args.packet_log else ""
    )
    stdout_fh = log_path.open("w", encoding="utf-8")
    stderr_fh = err_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        cmd,
        cwd=str(ROOT_DIR),
        stdout=stdout_fh,
        stderr=stderr_fh,
        env=env,
    )
    # Keep the stdout handle open until process exit; the OS flushes on close.
    node = NodeProcess(name, proc, log_path, stderr_fh)
    node._stdout_fh = stdout_fh  # type: ignore[attr-defined]
    return node


def reap_node(node: NodeProcess, timeout: float = 5.0) -> int | None:
    """Wait for a node process and close its log handles."""
    try:
        code = node.proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        node.proc.kill()
        try:
            code = node.proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            code = None
    for attr in ("_stdout_fh", "_stderr_fh"):
        fh = getattr(node, attr, None)
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
    return code


# ---------------------------------------------------------------------------
# Artifact parsing and acceptance checks
# ---------------------------------------------------------------------------
def load_metrics(run_dir: Path) -> tuple[dict, dict[int, dict]]:
    """Load per-node metrics JSONs written by run_node.py."""
    server_snapshot: dict = {}
    clients: dict[int, dict] = {}
    metrics_dir = run_dir / "metrics"
    for path in sorted(metrics_dir.glob("metrics-*.json")):
        try:
            snapshot = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if path.name == "metrics-server.json":
            server_snapshot = snapshot
        elif path.name.startswith("metrics-client-"):
            clients[int(snapshot.get("client_id", 0))] = snapshot
    return server_snapshot, clients


def count_pcap_records(path: Path) -> int:
    """Count classic libpcap packet records in one capture file."""
    try:
        data = path.read_bytes()
    except OSError:
        return 0
    if len(data) < 24:
        return 0
    offset = 24
    count = 0
    while offset + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack_from("<IIII", data, offset)
        offset += 16 + incl_len
        if offset > len(data):
            break
        count += 1
    return count


def compute_delay_shares(packets_dir: Path) -> dict:
    """Compute which clients served CHUNK_DATA during the delay scenario."""
    sent_by_node: Counter = Counter()
    received_from_peer: Counter = Counter()
    delayed_recv_total = 0
    delayed_recv_from_34 = 0
    for path in sorted(packets_dir.glob("packets-client-*.jsonl")):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        try:
            client_id = int(path.name.split("client-")[-1].split(".")[0])
        except ValueError:
            client_id = 0
        for line in lines:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("msg_type") != "CHUNK_DATA":
                continue
            if row.get("direction") == "send":
                sent_by_node[row.get("node", "")] += 1
            elif row.get("direction") == "recv":
                peer_id = row.get("peer_id")
                if isinstance(peer_id, int) and peer_id != 0:
                    received_from_peer[peer_id] += 1
                    if client_id in (1, 2):
                        delayed_recv_total += 1
                        if peer_id in (3, 4):
                            delayed_recv_from_34 += 1
    total_sent = sum(sent_by_node.values())
    served_by_34 = sent_by_node.get("client-3", 0) + sent_by_node.get("client-4", 0)
    total_received_from_peers = sum(received_from_peer.values())
    received_from_34 = received_from_peer.get(3, 0) + received_from_peer.get(4, 0)
    return {
        "chunk_data_sent_by_client": dict(sent_by_node),
        "chunk_data_sent_total": total_sent,
        "share_3_4_sent": served_by_34 / total_sent if total_sent else 0.0,
        "chunk_data_recv_from_peer": {
            str(k): v for k, v in sorted(received_from_peer.items())
        },
        "chunk_data_recv_from_peer_total": total_received_from_peers,
        "share_3_4_recv": (
            received_from_34 / total_received_from_peers
            if total_received_from_peers
            else 0.0
        ),
        # Requests issued by the delayed clients 1 & 2 that were satisfied by
        # the unimpaired clients 3 & 4 (the routing interpretation of the PDF
        # criterion). Both this share and the global source share must exceed
        # 75% for the experiment to pass.
        "delayed_clients_p2p_recv": delayed_recv_total,
        "delayed_clients_p2p_recv_from_3_4": delayed_recv_from_34,
        "share_3_4_for_delayed_clients": (
            delayed_recv_from_34 / delayed_recv_total
            if delayed_recv_total
            else 0.0
        ),
    }


def summarise_run(
    scenario: str,
    args: argparse.Namespace,
    run_dir: Path,
    server_snapshot: dict,
    clients: dict[int, dict],
    client_exit_codes: dict[int, int | None],
    kill_info: dict,
    server_exit_code: int | None,
    wall_seconds: float,
) -> dict:
    """Compute aggregate PDF metrics and per-scenario acceptance checks."""
    ordered_clients = [clients[k] for k in sorted(clients)]
    completions = [
        snap["completion_time_ms"]
        for snap in ordered_clients
        if snap.get("completion_time_ms") is not None
    ]
    total_received_chunks = sum(
        snap.get("chunks_received_total", 0) for snap in ordered_clients
    )
    total_peer_chunks = sum(
        snap.get("chunks_received_from_peer", 0) for snap in ordered_clients
    )
    total_chunk_packets = sum(
        snap.get("chunk_packets_received", 0) for snap in ordered_clients
    )
    total_duplicates = sum(
        snap.get("duplicate_chunk_count", 0) for snap in ordered_clients
    )
    total_signaling_bytes = sum(
        snap.get("signaling_bytes_total", 0) for snap in ordered_clients
    )
    total_chunk_payload_bytes = sum(
        snap.get("chunk_payload_bytes_total", 0) for snap in ordered_clients
    )
    finite_rtts = [
        snap["mean_rtt_ms_overall"]
        for snap in ordered_clients
        if snap.get("mean_rtt_ms_overall") is not None
    ]
    # Preserve every pairwise RTT so mean_rtt_per_peer is visible in results.
    mean_rtt_per_peer = {}
    for snap in ordered_clients:
        cid = snap.get("client_id")
        for peer_id, value in (snap.get("mean_rtt_per_peer_ms") or {}).items():
            if value is not None:
                mean_rtt_per_peer[f"client-{cid}->peer-{peer_id}"] = value

    duplicate_ratio = (
        total_duplicates / total_chunk_packets if total_chunk_packets else 0.0
    )
    summary = {
        "scenario": scenario,
        "seed": args.seed,
        "total_time_seconds": wall_seconds,
        "completion_time_ms_max": max(completions) if completions else None,
        "completion_time_ms_per_client": {
            str(snap.get("client_id")): snap.get("completion_time_ms")
            for snap in ordered_clients
        },
        "clients_completed": len(completions),
        "p2p_transfer_ratio": (
            total_peer_chunks / total_received_chunks
            if total_received_chunks
            else 0.0
        ),
        "duplicate_chunk_count": total_duplicates,
        "duplicate_chunk_ratio": duplicate_ratio,
        "signaling_overhead_ratio": (
            total_signaling_bytes / total_chunk_payload_bytes
            if total_chunk_payload_bytes
            else 0.0
        ),
        "mean_rtt_ms_overall": (
            sum(finite_rtts) / len(finite_rtts) if finite_rtts else None
        ),
        "mean_rtt_per_peer_ms": mean_rtt_per_peer,
        "server_outbound_kbps": server_snapshot.get("outbound_kbps"),
        "server_peak_1s_outbound_kbps": server_snapshot.get(
            "peak_1s_outbound_kbps"
        ),
        "server_removed_stale_peers": server_snapshot.get(
            "removed_stale_peers"
        ),
        "server_completed_peers": server_snapshot.get("completed_peers"),
        "server_left_peers": server_snapshot.get("left_peers"),
        "client_exit_codes": {
            str(k): v for k, v in sorted(client_exit_codes.items())
        },
        "server_exit_code": server_exit_code,
        "churn": kill_info,
        "clients": ordered_clients,
        "server": server_snapshot,
    }

    # Acceptance criteria from the PDF scenario table.
    expected_clients = 3 if scenario == "churn" else 4
    alive_client_ids = [
        cid for cid in range(1, 5) if cid != 2 or scenario != "churn"
    ]
    exit_ok = all(
        client_exit_codes.get(cid) == 0 for cid in alive_client_ids
    ) and server_exit_code == 0
    acks_ok = all(
        snap.get("map_complete_acknowledged") is True for snap in ordered_clients
    )
    checks = {
        "expected_clients_completed": len(completions) == expected_clients,
        "client_and_server_exited_cleanly": exit_ok,
        "all_completed_maps_acknowledged": acks_ok,
        # PDF: server outbound bandwidth <= 50 kbps total in every run.
        "server_avg_kbps_le_50": (
            server_snapshot.get("outbound_kbps") is not None
            and server_snapshot["outbound_kbps"] <= 50.0
        ),
        "server_peak_1s_kbps_le_50": (
            server_snapshot.get("peak_1s_outbound_kbps") is not None
            and server_snapshot["peak_1s_outbound_kbps"] <= 50.0
        ),
    }
    if scenario == "baseline":
        checks["completion_under_5s"] = (
            len(completions) == 4
            and max(completions) < 5000.0
        )
    elif scenario == "loss":
        # PDF: map completes without corruption (server validates all digests)
        # and duplicate chunk metric remains <= 2%.
        checks["duplicate_ratio_le_2pct"] = duplicate_ratio <= 0.02
        checks["server_validated_all_4_maps"] = (
            server_snapshot.get("completed_peers") == 4
        )
    elif scenario == "delay":
        shares = compute_delay_shares(run_dir / "packets")
        summary["delay_routing"] = shares
        checks["unimpaired_clients_3_4_serve_gt_75pct"] = (
            shares["share_3_4_sent"] > 0.75
        )
        checks["delayed_clients_route_gt_75pct_via_3_4"] = (
            shares["share_3_4_for_delayed_clients"] > 0.75
        )
        checks["all_4_maps_validated"] = (
            server_snapshot.get("completed_peers") == 4
        )
    elif scenario == "churn":
        checks["client_2_killed_at_half"] = (
            kill_info.get("killed") is True
            and kill_info.get("at_received_chunks", 0) >= 128
        )
        checks["remaining_3_complete_without_deadlock"] = (
            len(completions) == 3 and exit_ok
        )
        # The server must notice the killed peer either by liveness timeout or
        # by its absence from LEAVE, while 3 remaining clients leave normally.
        checks["dead_peer_removed"] = (
            (server_snapshot.get("removed_stale_peers") or 0) >= 1
            or (server_snapshot.get("left_peers") or 0) >= 3
        )

    if args.packet_log:
        capture_files = sorted((run_dir / "pcaps").glob("*.pcap"))
        summary["pcap_files"] = [p.name for p in capture_files]
        capture_counts = {
            p.name: count_pcap_records(p) for p in capture_files
        }
        summary["pcap_packet_counts"] = capture_counts
        checks["pcap_captures_all_nodes"] = (
            len(capture_counts) == 5
            and all(count > 0 for count in capture_counts.values())
        )
        checks["packet_logs_all_nodes"] = all(
            (run_dir / "packets" / f"packets-{name}.jsonl").exists()
            for name in ("server", "client-1", "client-2", "client-3", "client-4")
        )
    failed = [name for name, ok in checks.items() if not ok]
    summary["checks"] = checks
    summary["checks_failed"] = failed
    summary["passed"] = not failed
    return summary


# ---------------------------------------------------------------------------
# One scenario run
# ---------------------------------------------------------------------------
def run_scenario(scenario: str, args: argparse.Namespace, out_dir: Path) -> dict:
    """Execute one scenario/seed and write its artifacts + summary.json."""
    run_dir = out_dir / f"{scenario}_seed{args.seed}"
    if run_dir.exists():
        shutil.rmtree(run_dir)
    for sub in ("logs", "metrics", "packets", "pcaps"):
        (run_dir / sub).mkdir(parents=True, exist_ok=True)

    run_started = time.perf_counter()
    server_node: NodeProcess | None = None
    client_nodes: dict[int, NodeProcess] = {}
    client_exit_codes: dict[int, int | None] = {}
    kill_info: dict = {}
    server_exit_code: int | None = None

    try:
        # 1) Start the server and wait until its UDP socket is bound.
        server_node = spawn_node("server", "server", args, run_dir, 0, scenario)
        if not wait_for_text(
            server_node.stdout_path,
            f"Listening on port {args.port}",
            server_node.proc,
            timeout=10.0,
        ):
            raise RuntimeError(
                "server failed to start: "
                + read_text(server_node.stdout_path)[-500:]
                + read_text(run_dir / "logs" / "server.err.log")[-500:]
            )

        # 2) Start clients 1..4 sequentially, waiting for each registration so
        #    the server-assigned peer IDs match the scenario roles.
        for index in range(1, 5):
            node = spawn_node(
                f"client-{index}", "client", args, run_dir, index, scenario
            )
            client_nodes[index] = node
            if not wait_for_text(
                node.stdout_path,
                "received a PEER LIST from SERVER!",
                node.proc,
                timeout=10.0,
            ):
                raise RuntimeError(
                    f"client {index} did not register: "
                    + read_text(node.stdout_path)[-500:]
                    + read_text(run_dir / "logs" / f"client-{index}.err.log")[-500:]
                )
            match = PEER_LIST_PATTERN.search(read_text(node.stdout_path))
            if match and int(match.group(1)) != index:
                # Sequential startup should never reorder IDs; record if it did.
                kill_info.setdefault("id_mismatch", []).append(
                    f"expected {index}, got {match.group(1)}"
                )

        # 3) Peer churn: hard-kill client 2 as soon as it accepts 128 chunks
        #    (50% of the 256-chunk grid). The process is terminated abruptly, so
        #    no LEAVE is sent and peers must detect the timeout.
        if scenario == "churn":
            victim = client_nodes[2]
            deadline = time.monotonic() + args.timeout
            while time.monotonic() < deadline:
                if victim.proc.poll() is not None:
                    break
                accepted = read_text(victim.stdout_path).count("Received CHUNK:")
                if accepted >= 128:
                    kill_info = {
                        "killed": True,
                        "at_received_chunks": accepted,
                        "kill_time_seconds": time.perf_counter() - run_started,
                    }
                    victim.proc.kill()
                    kill_info["returncode"] = victim.proc.wait(timeout=5.0)
                    break
                time.sleep(0.003)
            if not kill_info.get("killed"):
                kill_info = {
                    "killed": False,
                    "at_received_chunks": read_text(
                        victim.stdout_path
                    ).count("Received CHUNK:"),
                    "reason": "client 2 exited before reaching 128 chunks",
                }

        # 4) Wait for every surviving client to finish before the deadline.
        wait_deadline = time.monotonic() + args.timeout
        for index, node in client_nodes.items():
            if scenario == "churn" and index == 2 and kill_info.get("killed"):
                client_exit_codes[index] = kill_info.get("returncode")
                reap_node(node, timeout=2.0)
                continue
            remaining = max(0.1, wait_deadline - time.monotonic())
            try:
                client_exit_codes[index] = node.proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                node.proc.kill()
                client_exit_codes[index] = node.proc.wait(timeout=5.0)
            reap_node(node, timeout=2.0)

        # 5) The server should shut down after all peers LEAVE or are pruned.
        if server_node is not None:
            try:
                server_exit_code = server_node.proc.wait(timeout=15.0)
            except subprocess.TimeoutExpired:
                server_node.proc.kill()
                server_exit_code = server_node.proc.wait(timeout=5.0)
            reap_node(server_node, timeout=2.0)
    finally:
        # Defensive cleanup if anything raised mid-run.
        for node in client_nodes.values():
            if node.proc.poll() is None:
                node.proc.kill()
                try:
                    node.proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
            reap_node(node, timeout=1.0)
        if server_node is not None:
            if server_node.proc.poll() is None:
                server_node.proc.kill()
                try:
                    server_node.proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
            reap_node(server_node, timeout=1.0)

    wall_seconds = time.perf_counter() - run_started
    server_snapshot, clients = load_metrics(run_dir)
    summary = summarise_run(
        scenario,
        args,
        run_dir,
        server_snapshot,
        clients,
        client_exit_codes,
        kill_info,
        server_exit_code,
        wall_seconds,
    )
    (run_dir / "summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    return summary


# ---------------------------------------------------------------------------
# CLI/CSV output
# ---------------------------------------------------------------------------
CSV_COLUMNS = [
    "scenario",
    "seed",
    "passed",
    "completion_time_ms_max",
    "p2p_transfer_ratio",
    "duplicate_chunk_count",
    "duplicate_chunk_ratio",
    "signaling_overhead_ratio",
    "mean_rtt_ms_overall",
    "server_outbound_kbps",
    "server_peak_1s_outbound_kbps",
    "clients_completed",
    "total_time_seconds",
    "delay_share_3_4_sent",
    "delay_share_3_4_recv",
    "delay_share_3_4_delayed_recv",
    "mean_rtt_per_peer_ms",
    "pcap_records_total",
    "churn_at_received_chunks",
    "checks_failed",
]


def csv_row(summary: dict) -> dict:
    """Flatten one run summary into a CSV row."""
    delay = summary.get("delay_routing", {})
    churn = summary.get("churn", {})
    return {
        "scenario": summary["scenario"],
        "seed": summary["seed"],
        "passed": summary["passed"],
        "completion_time_ms_max": summary.get("completion_time_ms_max"),
        "p2p_transfer_ratio": round(summary.get("p2p_transfer_ratio", 0.0), 6),
        "duplicate_chunk_count": summary.get("duplicate_chunk_count"),
        "duplicate_chunk_ratio": round(
            summary.get("duplicate_chunk_ratio", 0.0), 6
        ),
        "signaling_overhead_ratio": round(
            summary.get("signaling_overhead_ratio", 0.0), 6
        ),
        "mean_rtt_ms_overall": summary.get("mean_rtt_ms_overall"),
        "server_outbound_kbps": (
            round(summary["server_outbound_kbps"], 3)
            if summary.get("server_outbound_kbps") is not None
            else None
        ),
        "server_peak_1s_outbound_kbps": (
            round(summary["server_peak_1s_outbound_kbps"], 3)
            if summary.get("server_peak_1s_outbound_kbps") is not None
            else None
        ),
        "clients_completed": summary.get("clients_completed"),
        "total_time_seconds": round(summary.get("total_time_seconds", 0.0), 3),
        "delay_share_3_4_sent": (
            round(delay["share_3_4_sent"], 4) if delay else None
        ),
        "delay_share_3_4_recv": (
            round(delay["share_3_4_recv"], 4) if delay else None
        ),
        "delay_share_3_4_delayed_recv": (
            round(delay["share_3_4_for_delayed_clients"], 4) if delay else None
        ),
        "mean_rtt_per_peer_ms": json.dumps(
            summary.get("mean_rtt_per_peer_ms") or {}, sort_keys=True
        ),
        "pcap_records_total": (
            sum((summary.get("pcap_packet_counts") or {}).values())
            if summary.get("pcap_packet_counts")
            else None
        ),
        "churn_at_received_chunks": churn.get("at_received_chunks"),
        "checks_failed": ";".join(summary.get("checks_failed", [])),
    }


AGGREGATE_METRICS = (
    "completion_time_ms_max",
    "p2p_transfer_ratio",
    "duplicate_chunk_count",
    "duplicate_chunk_ratio",
    "signaling_overhead_ratio",
    "mean_rtt_ms_overall",
    "server_outbound_kbps",
    "server_peak_1s_outbound_kbps",
    "total_time_seconds",
)


def build_aggregates(summaries: list[dict]) -> dict:
    """Compute median/min/max over repeated seeds per scenario (PDF guideline)."""
    grouped: dict[str, list[dict]] = defaultdict(list)
    for summary in summaries:
        grouped[summary["scenario"]].append(summary)
    aggregates = {}
    for scenario, runs in grouped.items():
        stats: dict[str, dict] = {}
        for metric in AGGREGATE_METRICS:
            values = [
                float(run[metric])
                for run in runs
                if run.get(metric) is not None
            ]
            if not values:
                continue
            stats[metric] = {
                "min": min(values),
                "median": statistics.median(values),
                "max": max(values),
                "mean": sum(values) / len(values),
            }
        for extra, source in (
            ("delay_share_3_4_sent", "delay_routing"),
            ("delay_share_3_4_for_delayed_clients", "delay_routing"),
        ):
            values = []
            for run in runs:
                routing = run.get(source) or {}
                key = (
                    "share_3_4_sent"
                    if extra == "delay_share_3_4_sent"
                    else "share_3_4_for_delayed_clients"
                )
                if routing.get(key) is not None:
                    values.append(float(routing[key]))
            if values:
                stats[extra] = {
                    "min": min(values),
                    "median": statistics.median(values),
                    "max": max(values),
                    "mean": sum(values) / len(values),
                }
        aggregates[scenario] = {
            "runs": len(runs),
            "passed": sum(1 for run in runs if run.get("passed")),
            "seeds": [run.get("seed") for run in runs],
            "metrics": stats,
            "failures": {
                str(run.get("seed")): run.get("checks_failed", [])
                for run in runs
                if not run.get("passed")
            },
        }
    return aggregates


def write_aggregates(out_dir: Path, aggregates: dict) -> None:
    """Write aggregate.json and a long-format aggregate.csv."""
    (out_dir / "aggregate.json").write_text(
        json.dumps(aggregates, indent=2), encoding="utf-8"
    )
    csv_path = out_dir / "aggregate.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "scenario", "runs", "passed", "metric", "min", "median", "max", "mean",
            ],
        )
        writer.writeheader()
        for scenario, entry in aggregates.items():
            for metric, stats in entry["metrics"].items():
                writer.writerow(
                    {
                        "scenario": scenario,
                        "runs": entry["runs"],
                        "passed": entry["passed"],
                        "metric": metric,
                        **stats,
                    }
                )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run P2P-CASP baseline/loss/delay/churn experiments"
    )
    parser.add_argument(
        "--scenarios",
        default=",".join(ALL_SCENARIOS),
        help="Comma-separated subset of baseline,loss,delay,churn",
    )
    parser.add_argument(
        "--seeds", default="42", help="Comma-separated deterministic seeds"
    )
    parser.add_argument(
        "--out-dir",
        default="",
        help="Artifact/results directory (default results/<timestamp>)",
    )
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument(
        "--timeout", type=float, default=45.0, help="Per-scenario timeout (s)"
    )
    parser.add_argument(
        "--no-packet-log",
        dest="packet_log",
        action="store_false",
        help="Disable JSONL packet logs and pcaps (delay share then unreadable)",
    )
    parser.set_defaults(packet_log=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    unknown = [s for s in scenarios if s not in ALL_SCENARIOS]
    if unknown:
        print(f"Unknown scenario(s): {unknown}", file=sys.stderr)
        return 2
    seeds = [int(s) for s in args.seeds.split(",") if s.strip()]
    if not seeds:
        print("At least one seed is required", file=sys.stderr)
        return 2

    if args.out_dir:
        out_dir = Path(args.out_dir)
    else:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        out_dir = ROOT_DIR / "results" / stamp
    out_dir.mkdir(parents=True, exist_ok=True)

    # Record environment metadata for reproducibility (PDF Appendix B).
    env_info = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "platform": sys.platform,
        "python": sys.version,
        "port": args.port,
        "scenarios": scenarios,
        "seeds": seeds,
        "packet_log": args.packet_log,
    }
    try:
        env_info["git_commit"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(ROOT_DIR), text=True
        ).strip()
        env_info["git_branch"] = subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(ROOT_DIR),
            text=True,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        env_info["git_commit"] = None
    (out_dir / "environment.json").write_text(
        json.dumps(env_info, indent=2), encoding="utf-8"
    )

    csv_path = out_dir / "results.csv"
    jsonl_path = out_dir / "runs.jsonl"
    write_header = not csv_path.exists()
    all_passed = True
    summaries: list[dict] = []

    with csv_path.open("a", newline="", encoding="utf-8") as csv_fh, \
            jsonl_path.open("a", encoding="utf-8") as jsonl_fh:
        writer = csv.DictWriter(csv_fh, fieldnames=CSV_COLUMNS)
        if write_header:
            writer.writeheader()
        for seed in seeds:
            args.seed = seed
            for scenario in scenarios:
                try:
                    summary = run_scenario(scenario, args, out_dir)
                except Exception as exc:  # keep other scenarios running
                    summary = {
                        "scenario": scenario,
                        "seed": seed,
                        "passed": False,
                        "checks_failed": [f"runner_error: {exc}"],
                    }
                summaries.append(summary)
                all_passed = all_passed and bool(summary.get("passed"))
                writer.writerow(csv_row(summary))
                csv_fh.flush()
                jsonl_fh.write(json.dumps(summary, separators=(",", ":")) + "\n")
                jsonl_fh.flush()
                status = "PASS" if summary.get("passed") else "FAIL"
                completion = summary.get("completion_time_ms_max")
                completion_text = (
                    f"{completion:.0f}ms" if completion is not None else "n/a"
                )
                line = (
                    f"[{status}] {scenario} seed={seed} "
                    f"completion_max={completion_text} "
                    f"p2p={summary.get('p2p_transfer_ratio', 0.0):.3f} "
                    f"dup={summary.get('duplicate_chunk_count', 'n/a')} "
                    f"dup_ratio={summary.get('duplicate_chunk_ratio', 0.0):.4f} "
                    f"signaling={summary.get('signaling_overhead_ratio', 0.0):.4f} "
                    f"server={summary.get('server_outbound_kbps') or 0.0:.1f}kbps "
                    f"peak1s={summary.get('server_peak_1s_outbound_kbps') or 0.0:.1f}kbps"
                )
                delay_info = summary.get("delay_routing")
                if delay_info:
                    line += (
                        f" delay_share_sent={delay_info['share_3_4_sent']:.3f}"
                        f" delay_share_recv={delay_info['share_3_4_recv']:.3f}"
                        f" delay_share_delayed_recv="
                        f"{delay_info['share_3_4_for_delayed_clients']:.3f}"
                    )
                churn_info = summary.get("churn")
                if churn_info:
                    line += (
                        f" killed_at={churn_info.get('at_received_chunks')}"
                    )
                failed = summary.get("checks_failed") or []
                if failed:
                    line += f" failed={failed}"
                print(line, flush=True)

    aggregates = build_aggregates(summaries)
    write_aggregates(out_dir, aggregates)
    for scenario, entry in aggregates.items():
        metrics = entry["metrics"]
        completion = metrics.get("completion_time_ms_max")
        if completion:
            print(
                f"[AGG] {scenario} runs={entry['runs']} passed={entry['passed']} "
                f"completion_ms median={completion['median']:.0f} "
                f"range=[{completion['min']:.0f},{completion['max']:.0f}] "
                f"dup_ratio_median={metrics.get('duplicate_chunk_ratio', {}).get('median', 0.0):.4f} "
                f"p2p_median={metrics.get('p2p_transfer_ratio', {}).get('median', 0.0):.3f}",
                flush=True,
            )

    print(f"Results: {csv_path}", flush=True)
    print(f"Aggregate: {out_dir / 'aggregate.json'}", flush=True)
    print(f"Artifacts: {out_dir}", flush=True)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
