#!/usr/bin/env bash
# DiodeGuard Tier 3 — Isolated Linux / WSL2 Multi-Host Network-Namespace Lab
#
# Creates an air-gapped 3-namespace topology with ZERO internet route and
# ZERO host LAN bridge:
#   [dg_attacker 10.99.0.10] --- [dg_br0 (no uplink)] --- [dg_victim 10.99.0.20]
#                                         |
#                              (passive mirror / tcpdump)
#                                [dg_sensor -> read-only .pcapng spool]
#
# Usage:
#   sudo bash scripts/lab/wsl_netns_lab.sh setup
#   sudo bash scripts/lab/wsl_netns_lab.sh run-attacks   # stays strictly inside 10.99.0.0/24
#   sudo bash scripts/lab/wsl_netns_lab.sh teardown
set -euo pipefail

BR="dg_br0"
NS_ATT="dg_attacker"
NS_VIC="dg_victim"
NS_SEN="dg_sensor"
SPOOL_DIR="${SPOOL_DIR:-./var/spool/wsl_lab}"

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root (sudo) inside WSL2 or an isolated Linux VM." >&2
    exit 1
  fi
}

setup() {
  require_root
  mkdir -p "${SPOOL_DIR}"
  ip link add name "${BR}" type bridge
  ip link set "${BR}" up

  for ns in "${NS_ATT}" "${NS_VIC}" "${NS_SEN}"; do
    ip netns add "${ns}"
    ip netns exec "${ns}" ip link set lo up
  done

  # Attacker veth pair
  ip link add v_att type veth peer name v_att_br
  ip link set v_att netns "${NS_ATT}"
  ip link set v_att_br master "${BR}"
  ip link set v_att_br up
  ip netns exec "${NS_ATT}" ip addr add 10.99.0.10/24 dev v_att
  ip netns exec "${NS_ATT}" ip link set v_att up

  # Victim veth pair
  ip link add v_vic type veth peer name v_vic_br
  ip link set v_vic netns "${NS_VIC}"
  ip link set v_vic_br master "${BR}"
  ip link set v_vic_br up
  ip netns exec "${NS_VIC}" ip addr add 10.99.0.20/24 dev v_vic
  ip netns exec "${NS_VIC}" ip link set v_vic up

  # Passive sensor veth pair (promiscuous mirror target, NO IP assigned!)
  ip link add v_sen type veth peer name v_sen_br
  ip link set v_sen netns "${NS_SEN}"
  ip link set v_sen_br master "${BR}"
  ip link set v_sen_br up
  ip netns exec "${NS_SEN}" ip link set v_sen promisc on up

  # Mirror all bridge ingress/egress traffic from victim one-way to sensor using tc mirred.
  tc qdisc add dev v_vic_br handle ffff: ingress
  tc filter add dev v_vic_br parent ffff: protocol all u32 match u32 0 0 action mirred egress mirror dev v_sen_br
  tc qdisc add dev v_vic_br root prio
  tc filter add dev v_vic_br parent 1: protocol all u32 match u32 0 0 action mirred egress mirror dev v_sen_br

  # Start rotating passive capture in sensor namespace (read-only handoff to DiodeGuard).
  ip netns exec "${NS_SEN}" tcpdump -i v_sen -nn -s 256 -G 10 -w "${SPOOL_DIR}/wsl_lab_%Y%m%d_%H%M%S.pcapng" >/dev/null 2>&1 &
  echo $! > "${SPOOL_DIR}/tcpdump.pid"

  echo "[OK] Isolated lab ready (NO internet route, NO host LAN bridge)."
  echo "     Spool dir: ${SPOOL_DIR}"
}

run_attacks() {
  require_root
  # Start harmless local sink on victim namespace
  ip netns exec "${NS_VIC}" python3 -c "
import socket, threading
def tcp_sink(p):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('10.99.0.20', p)); s.listen(64)
    while True:
        c,_=s.accept()
        while c.recv(65536): pass
        c.close()
for port in (80, 443, 8080):
    threading.Thread(target=tcp_sink, args=(port,), daemon=True).start()
import time; time.sleep(20)
" >/dev/null 2>&1 &
  sleep 1

  echo "[1/4] Port scan fan-out (10.99.0.10 -> 10.99.0.20:1..60)"
  ip netns exec "${NS_ATT}" python3 -c "
import socket
for p in range(1, 61):
    s=socket.socket(); s.settimeout(0.05)
    try: s.connect(('10.99.0.20', p))
    except OSError: pass
    finally: s.close()
"
  echo "[2/4] Periodic C2 beacon (5x every 1.0s)"
  ip netns exec "${NS_ATT}" python3 -c "
import socket, time
for _ in range(5):
    try:
        s=socket.create_connection(('10.99.0.20', 443), timeout=0.5)
        s.sendall(b'BEACON'); s.close()
    except OSError: pass
    time.sleep(1.0)
"
  echo "[3/4] Asymmetric outbound upload (exfil-shaped 300 KB)"
  ip netns exec "${NS_ATT}" python3 -c "
import socket
try:
    s=socket.create_connection(('10.99.0.20', 8080), timeout=1.0)
    s.sendall(b'X'*300000); s.close()
except OSError: pass
"
  echo "[4/4] Rapid UDP burst + DGA-style DNS queries"
  ip netns exec "${NS_ATT}" python3 -c "
import socket
u=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(120):
    u.sendto(b'U'*64, ('10.99.0.20', 9999))
for name in ('xkqjz9928a7b6c5d4e3f2g1.evil.test', 'm9p4q2w7x8z1y6t5r3e2w1q.dga.test'):
    u.sendto(b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b''.join(bytes([len(p)])+p.encode() for p in name.split('.')) + b'\x00\x00\x10\x00\x01', ('10.99.0.20', 53))
u.close()
"
  echo "[OK] Isolated attacks complete. Load rotating .pcapng files from ${SPOOL_DIR} in DiodeGuard."
}

teardown() {
  require_root
  if [[ -f "${SPOOL_DIR}/tcpdump.pid" ]]; then
    kill "$(cat "${SPOOL_DIR}/tcpdump.pid")" 2>/dev/null || true
    rm -f "${SPOOL_DIR}/tcpdump.pid"
  fi
  for ns in "${NS_ATT}" "${NS_VIC}" "${NS_SEN}"; do
    ip netns del "${ns}" 2>/dev/null || true
  done
  ip link del "${BR}" 2>/dev/null || true
  echo "[OK] Lab torn down cleanly."
}

case "${1:-}" in
  setup) setup ;;
  run-attacks) run_attacks ;;
  teardown) teardown ;;
  *)
    echo "Usage: sudo bash scripts/lab/wsl_netns_lab.sh {setup|run-attacks|teardown}" >&2
    exit 2
    ;;
esac
