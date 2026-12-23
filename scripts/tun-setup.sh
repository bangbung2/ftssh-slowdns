#!/bin/sh
# Membuat & mengatur perangkat TUN untuk mode VPN FT SSH SlowDNS.
# Idempotent: aman dijalankan ulang setiap boot (systemd oneshot).
set -eu
DEV=${FTSSH_TUN_DEV:-fttun0}
ADDR=${FTSSH_TUN_ADDR:-10.13.0.1/24}
SUBNET=${FTSSH_TUN_SUBNET:-10.13.0.0/24}

modprobe tun 2>/dev/null || true
if ! ip link show dev "$DEV" >/dev/null 2>&1; then
  ip tuntap add dev "$DEV" mode tun
fi
ip addr replace "$ADDR" dev "$DEV"
ip link set "$DEV" up
sysctl -w net.ipv4.ip_forward=1 >/dev/null

IFACE=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
[ -n "$IFACE" ] || IFACE=$(awk '{print $2}' /proc/net/route | sed -n '2p')
[ -n "$IFACE" ] || IFACE=eth0

iptables -t nat -C POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE 2>/dev/null ||
  iptables -t nat -A POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE
iptables -C FORWARD -i "$DEV" -j ACCEPT 2>/dev/null ||
  iptables -A FORWARD -i "$DEV" -j ACCEPT
iptables -C FORWARD -o "$DEV" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null ||
  iptables -A FORWARD -o "$DEV" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
