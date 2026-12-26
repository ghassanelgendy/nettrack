#!/bin/bash
# Revert NetTrack gateway/DHCP/captive-portal setup back to router-provided DHCP
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo bash $0)"
  exit 1
fi

IFACE=$(ip -o -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
[ -z "$IFACE" ] && IFACE="eno1"
echo "=== Interface: $IFACE ==="

echo "=== Stopping NetTrack services ==="
for svc in nettrack.service nettrack-gateway.service nettrack-portal.service nettrack-web.service nettrack-device.service; do
  systemctl stop $svc 2>/dev/null
  systemctl disable $svc 2>/dev/null
done

echo "=== Stopping dnsmasq ==="
systemctl stop dnsmasq 2>/dev/null
systemctl disable dnsmasq 2>/dev/null
[ -f /etc/dnsmasq.conf.bak ] && mv -f /etc/dnsmasq.conf.bak /etc/dnsmasq.conf

echo "=== Removing NetTrack firewall/NAT rules ==="
iptables -t nat -D POSTROUTING -o $IFACE -j MASQUERADE 2>/dev/null
iptables -t nat -D POSTROUTING -p udp --dport 67:68 --sport 67:68 -j ACCEPT 2>/dev/null
iptables -D INPUT -p udp --dport 67:68 --sport 67:68 -j ACCEPT 2>/dev/null
iptables -t mangle -D POSTROUTING -p udp --dport 68 -j CHECKSUM --checksum-fill 2>/dev/null
iptables -t mangle -D POSTROUTING -p udp --dport 68 -j CHECKSUM --fill 2>/dev/null
# Flush any remaining NetTrack chains
iptables -F nettrack 2>/dev/null && iptables -X nettrack 2>/dev/null
# Remove captive-portal chains (NETTRACK-PORTAL) that block all LAN traffic
# when the portal daemon is stopped without running its cleanup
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

echo "=== Leaving IP forwarding alone (Docker requires it on) ==="
# Do NOT disable net.ipv4.ip_forward here: frigate and other Docker
# containers on bridge networks need it to reach LAN devices.
# Only nettrack-gateway.service (when running) sets it to 1 for NAT mode.

echo "=== Setting $IFACE to DHCP (router-provided) ==="
cat <<EOF > /etc/netplan/00-installer-config.yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    $IFACE:
      dhcp4: true
      dhcp6: false
      optional: true
EOF
netplan apply 2>&1 | grep -v "^$" || true

echo "=== Removing NetTrack systemd unit files ==="
rm -f /etc/systemd/system/nettrack.service \
      /etc/systemd/system/nettrack-gateway.service \
      /etc/systemd/system/nettrack-portal.service \
      /etc/systemd/system/nettrack-web.service \
      /etc/systemd/system/nettrack-device.service
rm -f /etc/systemd/system/multi-user.target.wants/nettrack*.service
systemctl daemon-reload

echo "=== MASKING services (can't be started by anything, even manually) ==="
for svc in nettrack.service nettrack-gateway.service nettrack-portal.service nettrack-web.service nettrack-device.service dnsmasq.service; do
  systemctl mask $svc 2>/dev/null
done

echo "=== Removing NetTrack leftover config files ==="
rm -f /etc/nettrack_static_leases.conf

echo "=== Removing NetTrack cron entries (if any) ==="
crontab -u root -l 2>/dev/null | grep -v nettrack | crontab -u root - 2>/dev/null
rm -f /etc/cron.d/nettrack* /etc/cron.daily/nettrack* /etc/cron.hourly/nettrack* 2>/dev/null

echo "=== VERIFICATION (all should show 'masked' or 'not-found') ==="
for svc in nettrack.service nettrack-gateway.service nettrack-portal.service nettrack-web.service nettrack-device.service dnsmasq.service; do
  systemctl status $svc --no-pager 2>&1 | head -2
done
echo "Active nettrack processes (should be empty):"
pgrep -af nettrack || echo "  none"
echo "DHCP server listening on :67 (should be empty):"
ss -ulpn | grep ':67 ' || echo "  none"

echo ""
echo "========================================================"
echo "  REVERT COMPLETE - services are MASKED, they can never"
echo "  start again unless manually unmasked with:"
echo "  sudo systemctl unmask <service>"
echo "========================================================"
echo "The router is now the DHCP server again."
echo "Address:"
ip -4 addr show $IFACE | grep inet
echo "Default route:"
ip route show default
echo "========================================================"
