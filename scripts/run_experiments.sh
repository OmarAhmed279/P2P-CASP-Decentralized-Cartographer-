#!/usr/bin/env bash
# Reproducible P2P-CASP experiment launcher (Linux / WSL / macOS / Git Bash).
#
# Runs the same four PDF scenarios as scripts/run_experiments.py:
#   baseline : no impairment
#   loss     : 5% packet loss on every node egress
#   delay    : clients 1 & 2 delayed 100 ms +/- 20 ms in both directions
#   churn    : hard-kill client 2 at 128/256 chunks (~50%)
#
# Usage:
#   ./scripts/run_experiments.sh --seeds 42,43,44,45,46 --timeout 40
#   ./scripts/run_experiments.sh --scenarios loss,delay --seeds 42 \
#       --out-dir results/my_run
#
# Network impairment:
#   The default cross-platform harness (scripts/impairment.py) wraps each node
#   UDP socket and applies exactly the configured per-node loss/delay/jitter,
#   so the Linux asymmetric-delay scenario does not require root or namespaces.
#   It is equivalent to applying these commands on each node's interface:
#     all nodes       : sudo tc qdisc add dev <IF> root netem loss 5%
#     clients 1 & 2   : sudo tc qdisc add dev <IF> root netem delay 100ms 20ms
#     cleanup         : sudo tc qdisc del dev <IF> root
#   To use kernel tc netem instead, run each node on its own interface/VM,
#   apply the matching command there, and launch the protocol nodes without
#   impairment flags; see README.md and docs/Mini-RFC.md for details.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PYTHON_BIN="${PYTHON:-python3}"

if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  echo "Python interpreter '${PYTHON_BIN}' not found. Set PYTHON=..." >&2
  exit 1
fi

cd "${ROOT_DIR}"
exec "${PYTHON_BIN}" -X utf8 "${SCRIPT_DIR}/run_experiments.py" "$@"
