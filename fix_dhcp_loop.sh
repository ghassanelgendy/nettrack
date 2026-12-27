#!/bin/bash
# Script to fix the DHCP loop caused by dhcp-rapid-commit

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo bash $0)"
  exit 1
fi

echo "=== Removing dhcp-rapid-commit from dnsmasq ==="
# Remove dhcp-rapid-commit line from dnsmasq.conf
sed -i '/dhcp-rapid-commit/d' /etc/dnsmasq.conf

echo "=== Restarting dnsmasq ==="
systemctl restart dnsmasq

echo "=== Restarting NetTrack Services ==="
systemctl restart nettrack-portal.service nettrack-web.service

echo "=== Check dnsmasq status ==="
systemctl status dnsmasq --no-pager -l

echo "=============================================="
echo "Done! Please try reconnecting your devices now."
echo "=============================================="
