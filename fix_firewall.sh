#!/bin/bash
# Remove leftover NetTrack captive-portal firewall chains that block all LAN traffic
# Run: sudo bash fix_firewall.sh
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo bash $0)"
  exit 1
fi

echo "=== Removing leftover NETTRACK-PORTAL chains from FORWARD/PREROUTING ==="
iptables -D FORWARD -s 192.168.1.0/24 -j NETTRACK-PORTAL 2>/dev/null
iptables -D FORWARD -d 192.168.1.0/24 -j NETTRACK-PORTAL 2>/dev/null
iptables -t nat -D PREROUTING -j NETTRACK-PORTAL-NAT 2>/dev/null
iptables -D INPUT -p tcp --dport 6054 -j ACCEPT 2>/dev/null
iptables -F NETTRACK-PORTAL 2>/dev/null
iptables -F NETTRACK-PORTAL-ALLOW 2>/dev/null
iptables -X NETTRACK-PORTAL-ALLOW 2>/dev/null
iptables -X NETTRACK-PORTAL 2>/dev/null
iptables -t nat -F NETTRACK-PORTAL-NAT 2>/dev/null
iptables -t nat -X NETTRACK-PORTAL-NAT 2>/dev/null

echo "=== Removing any other nettrack rules ==="
iptables -t nat -D POSTROUTING -o eno1 -j MASQUERADE 2>/dev/null
iptables -F nettrack 2>/dev/null && iptables -X nettrack 2>/dev/null

echo "=== Ensuring FORWARD policy is ACCEPT ==="
iptables -P FORWARD ACCEPT

echo "=== VERIFICATION (should all be empty/zero) ==="
echo "FORWARD references to NETTRACK-PORTAL:"
iptables -S FORWARD | grep -i nettrack || echo "  none"
echo "Chains:"
iptables -S | grep -i "nettrack-portal" || echo "  none"
echo "nat PREROUTING:"
iptables -t nat -S PREROUTING | grep -i nettrack || echo "  none"

echo "=== Restarting Docker (rebuild container networking) ==="
systemctl restart docker

echo ""
echo "=============================================="
echo "Done. If frigate/HA need a restart too:"
echo "  docker restart frigate homeassistant"
echo "=============================================="
