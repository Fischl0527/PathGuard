#!/usr/bin/env bash
set -euo pipefail

# Executed inside a short-lived privileged helper container (--pid=host) to wire
# PathGuard's 5 network_mode:none containers with dual-stack IPv4 + IPv6 ULA veth pairs.
# Zero host network interfaces or routing tables are modified.

require_pid() {
  local name="$1"
  local val="${!name:-0}"
  if [ -z "$val" ] || [ "$val" = "0" ]; then
    echo "[pg-wire] ERROR: container PID $name not running (val=$val)" >&2
    exit 1
  fi
}

ns_exec() {
  local pid="$1"
  shift
  nsenter -t "$pid" -n -- "$@"
}

connect_veth() {
  local edge_if="$1"
  local peer_pid="$2"
  local peer_if="$3"

  ns_exec "$PID_EDGE" ip link del "$edge_if" >/dev/null 2>&1 || true
  ns_exec "$peer_pid" ip link del "$peer_if" >/dev/null 2>&1 || true

  ns_exec "$PID_EDGE" ip link add "$edge_if" type veth peer name "$peer_if"
  ns_exec "$PID_EDGE" ip link set "$peer_if" netns "$peer_pid"
  ns_exec "$PID_EDGE" ip link set lo up
  ns_exec "$PID_EDGE" ip link set "$edge_if" up
  ns_exec "$peer_pid" ip link set lo up
  ns_exec "$peer_pid" ip link set "$peer_if" up
}

cfg_dual_ip() {
  local pid="$1"
  local iface="$2"
  local v4_cidr="$3"
  local v6_cidr="$4"
  local v4_gw="${5:-}"
  local v6_gw="${6:-}"

  ns_exec "$pid" sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null
  ns_exec "$pid" sysctl -w net.ipv6.conf.default.disable_ipv6=0 >/dev/null
  ns_exec "$pid" sysctl -w "net.ipv6.conf.${iface}.disable_ipv6=0" >/dev/null
  ns_exec "$pid" sysctl -w "net.ipv6.conf.${iface}.accept_dad=0" >/dev/null

  ns_exec "$pid" ip -4 addr flush dev "$iface"
  ns_exec "$pid" ip -6 addr flush dev "$iface" scope global || true
  ns_exec "$pid" ip -4 addr add "$v4_cidr" dev "$iface"
  ns_exec "$pid" ip -6 addr add "$v6_cidr" dev "$iface" nodad

  if [ -n "$v4_gw" ]; then
    ns_exec "$pid" ip -4 route replace default via "$v4_gw" dev "$iface"
  fi
  if [ -n "$v6_gw" ]; then
    ns_exec "$pid" ip -6 route replace default via "$v6_gw" dev "$iface"
  fi
}

require_pid PID_EDGE
require_pid PID_ORIG
require_pid PID_PUB
require_pid PID_INT
require_pid PID_ADM

# Wire 4 point-to-point dual-stack links centered on pg-edge
connect_veth "eth_pub" "$PID_PUB"  "eth0"
connect_veth "eth_int" "$PID_INT"  "eth0"
connect_veth "eth_adm" "$PID_ADM"  "eth0"
connect_veth "eth_srv" "$PID_ORIG" "eth0"

# Configure pg-edge router interfaces (disjoint 10.240.x.0/24 & fd42:7067:x::/64)
cfg_dual_ip "$PID_EDGE" "eth_pub" "10.240.10.1/24"  "fd42:7067:10::1/64"
cfg_dual_ip "$PID_EDGE" "eth_int" "10.240.30.1/24"  "fd42:7067:30::1/64"
cfg_dual_ip "$PID_EDGE" "eth_adm" "10.240.40.1/24"  "fd42:7067:40::1/64"
cfg_dual_ip "$PID_EDGE" "eth_srv" "10.240.20.10/24" "fd42:7067:20::10/64"

# Enable dual-stack forwarding inside pg-edge only; relax container-local ICMP ratelimit to prevent false timeouts
ns_exec "$PID_EDGE" sysctl -w net.ipv4.ip_forward=1 >/dev/null
ns_exec "$PID_EDGE" sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
ns_exec "$PID_EDGE" sysctl -w net.ipv4.icmp_ratelimit=0 >/dev/null 2>&1 || true
ns_exec "$PID_EDGE" sysctl -w net.ipv6.icmp.ratelimit=0 >/dev/null 2>&1 || true

# Configure clients and origin
cfg_dual_ip "$PID_PUB"  "eth0" "10.240.10.10/24" "fd42:7067:10::10/64" "10.240.10.1"  "fd42:7067:10::1"
cfg_dual_ip "$PID_INT"  "eth0" "10.240.30.10/24" "fd42:7067:30::10/64" "10.240.30.1"  "fd42:7067:30::1"
cfg_dual_ip "$PID_ADM"  "eth0" "10.240.40.10/24" "fd42:7067:40::10/64" "10.240.40.1"  "fd42:7067:40::1"
cfg_dual_ip "$PID_ORIG" "eth0" "10.240.20.20/24" "fd42:7067:20::20/64" "10.240.20.10" "fd42:7067:20::10"

ns_exec "$PID_ORIG" sysctl -w net.ipv4.icmp_ratelimit=0 >/dev/null 2>&1 || true
ns_exec "$PID_ORIG" sysctl -w net.ipv6.icmp.ratelimit=0 >/dev/null 2>&1 || true

echo "[pg-wire] Dual-stack IPv4/IPv6 isolated 5-node lab wired."
