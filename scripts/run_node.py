"""Run one P2P-CASP node (server or client) as a separate process.

Used by scripts/run_experiments.py so each node can have its own impairment
configuration (e.g. only clients 1 & 2 delayed) and its own metrics/packet
artifacts. The same protocol code paths as main.py/client.py/server.py run;
this wrapper only installs the optional socket impairment and writes the
node's final metrics snapshot to JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
ROOT_DIR = SCRIPTS_DIR.parent
# Make repo modules (client.py, server.py, main.py, protocol.py) importable.
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from impairment import (  # noqa: E402  (path setup must happen first)
    ImpairmentConfig,
    PcapWriter,
    install_impairment,
    set_pcap_writer,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run one P2P-CASP node process")
    parser.add_argument("--role", choices=("server", "client"), required=True)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--loss", type=float, default=0.0)
    parser.add_argument("--delay-ms", type=float, default=0.0)
    parser.add_argument("--jitter-ms", type=float, default=0.0)
    parser.add_argument("--metrics-dir", type=str, default="")
    parser.add_argument("--packet-log-dir", type=str, default="")
    parser.add_argument("--pcap-dir", type=str, default="")
    parser.add_argument("--node-name", type=str, default="")
    return parser.parse_args()


def write_metrics(metrics_dir: str, node_name: str, snapshot: dict) -> None:
    """Atomically write one node's metrics snapshot as JSON."""
    if not metrics_dir:
        return
    directory = Path(metrics_dir)
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"metrics-{node_name}.json"
    temp = directory / f".metrics-{node_name}-{os.getpid()}.tmp"
    temp.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    os.replace(temp, target)


def main() -> int:
    args = parse_args()
    node_name = args.node_name or args.role

    # PacketLogger reads this environment variable when the node is created.
    if args.packet_log_dir:
        os.environ["P2P_CASP_PACKET_LOG_DIR"] = args.packet_log_dir

    # Install optional socket-level impairment and pcap capture before the
    # protocol modules create their UDP sockets.
    pcap_writer = None
    if args.pcap_dir:
        pcap_dir = Path(args.pcap_dir)
        pcap_dir.mkdir(parents=True, exist_ok=True)
        pcap_writer = PcapWriter(
            pcap_dir / f"capture-{node_name}-{os.getpid()}.pcap"
        )
        set_pcap_writer(pcap_writer)
    config = ImpairmentConfig(
        loss_rate=max(0.0, args.loss),
        delay_ms=max(0.0, args.delay_ms),
        jitter_ms=max(0.0, args.jitter_ms),
        seed=args.seed,
        node_name=node_name,
    )
    install_impairment(config)

    # Import after patching socket so every node socket uses the proxy.
    import client as client_module
    import main as main_module
    import server as server_module

    if args.role == "server":
        payload, manifest = main_module.generate_synthetic_payload(
            size_bytes=16384, seed=args.seed
        )
        node = server_module.Server(args.port, payload, manifest)
        started = time.perf_counter()
        node.start_server()
        finished = time.perf_counter()
        snapshot = node.metrics_snapshot()
        snapshot.update(
            {
                "node": "server",
                "process_started_at": started,
                "process_finished_at": finished,
            }
        )
        write_metrics(args.metrics_dir, "server", snapshot)
    else:
        node = client_module.Client("127.0.0.1", args.port)
        started = time.perf_counter()
        node.start_client()
        finished = time.perf_counter()
        snapshot = node.metrics_snapshot()
        snapshot.update(
            {
                "node": f"client-{node.id}",
                "process_started_at": started,
                "process_finished_at": finished,
            }
        )
        write_metrics(args.metrics_dir, f"client-{node.id}", snapshot)

    if pcap_writer is not None:
        pcap_writer.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
