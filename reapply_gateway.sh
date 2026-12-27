#!/bin/bash
# Re-apply NetTrack gateway/DHCP/captive-portal setup (reverse of revert_gateway.sh)
# Restores everything and makes it restart-tolerant (survives reboots)
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo bash $0)"
  exit 1
fi

IFACE=$(ip -o -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
[ -z "$IFACE" ] && IFACE="eno1"
echo "=== Interface: $IFACE ==="

echo "=== UNMASKING all services (re-enable) ==="
for svc in nettrack.service nettrack-gateway.service nettrack-portal.service nettrack-web.service nettrack-device.service dnsmasq.service; do
  systemctl unmask $svc 2>/dev/null
done

echo "=== Installing dnsmasq if missing ==="
if ! command -v dnsmasq &> /dev/null; then
  apt-get update && apt-get install -y dnsmasq
fi

echo "=== Configuring dnsmasq DHCP settings ==="
[ -f /etc/dnsmasq.conf ] && [ ! -f /etc/dnsmasq.conf.bak ] && mv /etc/dnsmasq.conf /etc/dnsmasq.conf.bak

MAC_ADDR=$(cat /sys/class/net/$IFACE/address)

cat <<EOF > /etc/dnsmasq.conf
# Run DHCP only, disable local DNS server to prevent conflicts
port=0
interface=$IFACE
dhcp-authoritative
# Disable pinging IPs before offering them (prevents client connection timeouts)
no-ping
dhcp-range=192.168.1.101,192.168.1.250,255.255.255.0,12h
# Explicitly set gateway (option 3) to NetTrack
dhcp-option=3,192.168.1.100
# Set DNS (option 6) to resolvers
dhcp-option=6,1.1.1.1,8.8.8.8

# Ignore DHCP requests from the server itself to prevent routing loops
dhcp-host=$MAC_ADDR,ignore

# Load custom static reservations from NetTrack Dashboard
conf-file=/etc/nettrack_static_leases.conf
EOF

# Ensure static leases file exists
touch /etc/nettrack_static_leases.conf

echo "=== Setting $IFACE to static IP 192.168.1.100 (gateway role) ==="
cat <<EOF > /etc/netplan/00-installer-config.yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    $IFACE:
      addresses:
        - 192.168.1.100/24
      routes:
        - to: default
          via: 192.168.1.1
      nameservers:
        addresses: [1.1.1.1, 8.8.8.8]
EOF
netplan apply 2>&1 | grep -v "^$" || true

echo "=== Enabling IP forwarding (persistent) ==="
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-nettrack-forward.conf
sysctl -w net.ipv4.ip_forward=1

echo "=== Creating systemd services (all restart-tolerant: enabled at boot) ==="
cat <<EOF > /etc/systemd/system/nettrack-gateway.service
[Unit]
Description=NetTrack Gateway NAT Router Setup
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/sbin/sysctl -w net.ipv4.ip_forward=1
ExecStart=/sbin/iptables -t nat -I POSTROUTING 1 -p udp --dport 67:68 --sport 67:68 -j ACCEPT
ExecStart=/sbin/iptables -t nat -A POSTROUTING -o $IFACE -j MASQUERADE
ExecStart=/sbin/iptables -I INPUT 1 -p udp --dport 67:68 --sport 67:68 -j ACCEPT
ExecStart=/bin/sh -c "/sbin/iptables -t mangle -A POSTROUTING -p udp --dport 68 -j CHECKSUM --checksum-fill 2>/dev/null || /sbin/iptables -t mangle -A POSTROUTING -p udp --dport 68 -j CHECKSUM --fill 2>/dev/null || true"
ExecStop=/sbin/iptables -t nat -D POSTROUTING -o $IFACE -j MASQUERADE
ExecStop=/sbin/iptables -t nat -D POSTROUTING -p udp --dport 67:68 --sport 67:68 -j ACCEPT 2>/dev/null || true
ExecStop=/sbin/iptables -D INPUT -p udp --dport 67:68 --sport 67:68 -j ACCEPT 2>/dev/null || true
ExecStop=/bin/sh -c "/sbin/iptables -t mangle -D POSTROUTING -p udp --dport 68 -j CHECKSUM --checksum-fill 2>/dev/null || /sbin/iptables -t mangle -D POSTROUTING -p udp --dport 68 -j CHECKSUM --fill 2>/dev/null || true"

[Install]
WantedBy=multi-user.target
EOF

cat <<EOF > /etc/systemd/system/nettrack-portal.service
[Unit]
Description=NetTrack Captive Portal Firewall Daemon
After=network-online.target nettrack-gateway.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /home/ghesso/nettrack/nettrack_portal.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

cat <<EOF > /etc/systemd/system/nettrack-web.service
[Unit]
Description=NetTrack Web Dashboard Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /home/ghesso/nettrack/nettrack_cli.py --web
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

cat <<EOF > /etc/systemd/system/nettrack-device.service
[Unit]
Description=NetTrack Passive Per-Device Sniffer
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /home/ghesso/nettrack/nettrack_device_daemon.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

cat <<EOF > /etc/systemd/system/nettrack.service
[Unit]
Description=NetTrack Process Bandwidth Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /home/ghesso/nettrack/nettrack_daemon.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

echo "=== Reloading systemd, enabling (boot persistence) and starting services ==="
systemctl daemon-reload
systemctl enable --now dnsmasq.service
for svc in nettrack-gateway.service nettrack-portal.service nettrack-web.service nettrack-device.service nettrack.service; do
  systemctl enable $svc
  systemctl restart $svc
done

echo "=== VERIFICATION ==="
for svc in dnsmasq.service nettrack-gateway.service nettrack-portal.service nettrack-web.service nettrack-device.service nettrack.service; do
  systemctl status $svc --no-pager 2>&1 | head -3
  echo "---"
done
echo "Enabled at boot:"
systemctl is-enabled nettrack*.service dnsmasq.service 2>/dev/null
echo "DHCP server listening on :67:"
ss -ulpn | grep ':67 ' || echo "  NONE - CHECK DNSMASQ!"

echo ""
echo "========================================================"
echo "  NETTRACK FULLY RESTORED - all services restart-tolerant"
echo "  (enabled at boot, Restart=always)"
echo "========================================================"
