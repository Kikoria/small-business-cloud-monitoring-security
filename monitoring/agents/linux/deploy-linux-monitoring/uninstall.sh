#!/usr/bin/env bash

set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Run this script with sudo."
    exit 1
fi

echo "======================================"
echo " Linux Monitoring Agent Uninstallation"
echo "======================================"

# Stop and disable monitoring services
echo "Stopping monitoring services..."

systemctl disable --now endpoint-network-inventory.timer 2>/dev/null || true
systemctl stop endpoint-network-inventory.service 2>/dev/null || true

systemctl disable --now alloy 2>/dev/null || true
systemctl disable --now prometheus-node-exporter 2>/dev/null || true

# Remove monitoring packages
echo "Removing monitoring packages..."

apt-get remove -y alloy prometheus-node-exporter

# Remove deployment-specific configuration
echo "Removing monitoring configuration..."

echo "Removing endpoint inventory components..."

rm -f /etc/systemd/system/endpoint-network-inventory.service
rm -f /etc/systemd/system/endpoint-network-inventory.timer

rm -f /usr/local/bin/update-endpoint-network.py

rm -f /var/lib/prometheus/node-exporter-textfile/endpoint_network.prom

rmdir /var/lib/prometheus/node-exporter-textfile 2>/dev/null || true

rm -f /etc/alloy/config.alloy
rm -f /etc/alloy/credentials.env
rm -f /etc/systemd/system/alloy.service.d/monitoring.conf

rmdir /etc/systemd/system/alloy.service.d 2>/dev/null || true

# Reload systemd
systemctl daemon-reload

echo "======================================"
echo "SUCCESS: Linux monitoring agents removed."
echo "======================================"
