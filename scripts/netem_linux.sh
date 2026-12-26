#!/usr/bin/env bash
# Apply or clear Linux tc netem impairment for P2P-CASP scenario runs.
#
# Usage (run as root / with sudo):
#   sudo ./scripts/netem_linux.sh apply-loss  [IFACE]
#   sudo ./scripts/netem_linux.sh apply-delay [IFACE]
#   sudo ./scripts/netem_linux.sh clear       [IFACE]
#       ./scripts/netem_linux.sh show        [IFACE]
#
# Scenarios (see docs/Mini-RFC.md and README.md):
#   baseline : clear
#   loss 5%  : apply-loss on every node's egress interface
#   delay    : apply-delay on the interfaces of clients 1 & 2
#              (100 ms +/- 20 ms, the PDF's "delay 100ms 20ms")
#   churn    : clear; the experiment runner hard-kills client 2 at 50%
#
# On a single host all nodes use loopback (IFACE=lo), so apply-delay affects
# every node. For per-client asymmetric delay with kernel netem, place
# clients 1 & 2 in separate network namespaces/VM interfaces and apply this
# script only to their interfaces. The default scripts/run_experiments.sh
# uses scripts/impairment.py (userspace per-node equivalent) instead.
set -euo pipefail

if ! command -v tc >/dev/null 2>&1; then
  echo "tc (iproute2) not found. Install iproute2 on Linux, or use the" >&2
  echo "cross-platform runner: ./scripts/run_experiments.sh" >&2
  exit 1
fi

ACTION="${1:-}"
IFACE="${2:-lo}"

case "${ACTION}" in
  apply-loss)
    tc qdisc del dev "${IFACE}" root >/dev/null 2>&1 || true
    tc qdisc add dev "${IFACE}" root netem loss 5%
    echo "Applied 5% loss on ${IFACE}"
    ;;
  apply-delay)
    tc qdisc del dev "${IFACE}" root >/dev/null 2>&1 || true
    tc qdisc add dev "${IFACE}" root netem delay 100ms 20ms
    echo "Applied 100ms +/- 20ms delay on ${IFACE}"
    ;;
  clear)
    tc qdisc del dev "${IFACE}" root >/dev/null 2>&1 || true
    echo "Cleared root qdisc on ${IFACE}"
    ;;
  show)
    tc qdisc show dev "${IFACE}"
    ;;
  *)
    echo "Usage: $0 {apply-loss|apply-delay|clear|show} [IFACE]" >&2
    exit 2
    ;;
esac
