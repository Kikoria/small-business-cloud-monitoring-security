#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

echo "Checking deployment package..."

for file in \
    config.alloy \
    monitoring.conf \
    credentials.env \
    update-endpoint-network.py \
    endpoint-network-inventory.service \
    endpoint-network-inventory.timer
do
    if [[ ! -f "$SCRIPT_DIR/$file" ]]; then
        echo "ERROR: Required deployment file missing: $file"
        exit 1
    fi
done

echo "SUCCESS: All required deployment files exist."

echo "======================================"
echo " Linux Monitoring Agent Deployment"
echo "======================================"

# Require root privileges
if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Run this script with sudo."
    exit 1
fi

# Verify Ubuntu
if [[ ! -f /etc/os-release ]]; then
    echo "ERROR: Cannot identify Linux distribution."
    exit 1
fi

source /etc/os-release

if [[ "$ID" != "ubuntu" ]]; then
    echo "ERROR: This installer currently supports Ubuntu only."
    exit 1
fi

echo "Detected operating system: $PRETTY_NAME"
echo "Pre-installation checks passed."

echo "Installing Prometheus Node Exporter..."

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y prometheus-node-exporter

echo "Configuring Node Exporter..."

EXPORTER_CONFIG="/etc/default/prometheus-node-exporter"

if ! grep -q '^ARGS=' "$EXPORTER_CONFIG"; then
    echo 'ARGS=""' >> "$EXPORTER_CONFIG"
fi

CURRENT_ARGS="$(sed -n 's/^ARGS="\(.*\)"$/\1/p' "$EXPORTER_CONFIG")"

if [[ "$CURRENT_ARGS" != *"--web.listen-address="* ]]; then
    CURRENT_ARGS="$CURRENT_ARGS --web.listen-address=127.0.0.1:9100"
fi

if [[ "$CURRENT_ARGS" != *"--collector.textfile.directory="* ]]; then
    CURRENT_ARGS="$CURRENT_ARGS --collector.textfile.directory=/var/lib/prometheus/node-exporter-textfile"
fi

printf 'ARGS="%s"\n' "$CURRENT_ARGS" > "$EXPORTER_CONFIG"

echo "Creating endpoint inventory directory..."

install -d -o prometheus -g prometheus -m 0755 \
    /var/lib/prometheus/node-exporter-textfile

echo "Enabling Node Exporter service..."

systemctl enable prometheus-node-exporter
systemctl restart prometheus-node-exporter

echo "Verifying Node Exporter service..."

if systemctl is-active --quiet prometheus-node-exporter; then
    echo "SUCCESS: Node Exporter is running."
else
    echo "ERROR: Node Exporter failed to start."
    exit 1
fi

echo "Installing Grafana Alloy prerequisites..."

apt-get install -y wget gpg ca-certificates

echo "Configuring Grafana APT repository..."

install -d -m 0755 /etc/apt/keyrings

wget -qO- https://apt.grafana.com/gpg.key | \
    gpg --batch --yes --dearmor \
    -o /etc/apt/keyrings/grafana.gpg

chmod 644 /etc/apt/keyrings/grafana.gpg

echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" \
    > /etc/apt/sources.list.d/grafana.list

apt-get update

echo "Grafana APT repository configured."

echo "Installing Grafana Alloy..."

apt-get install -y alloy

echo "Enabling Grafana Alloy service..."

systemctl enable --now alloy

echo "Verifying Grafana Alloy service..."

if systemctl is-active --quiet alloy; then
    echo "SUCCESS: Grafana Alloy is running."
else
    echo "ERROR: Grafana Alloy failed to start."
    exit 1
fi

echo "Preparing Grafana Alloy configuration..."

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Verify required deployment files
for file in \
    config.alloy \
    monitoring.conf \
    credentials.env \
    update-endpoint-network.py \
    endpoint-network-inventory.service \
    endpoint-network-inventory.timer
do
    if [[ ! -f "$SCRIPT_DIR/$file" ]]; then
        echo "ERROR: Required file missing: $file"
        exit 1
    fi
done

echo "Installing endpoint inventory updater..."

install -o root -g root -m 0755 \
    "$SCRIPT_DIR/update-endpoint-network.py" \
    /usr/local/bin/update-endpoint-network.py

echo "Installing endpoint inventory systemd units..."

install -o root -g root -m 0644 \
    "$SCRIPT_DIR/endpoint-network-inventory.service" \
    /etc/systemd/system/endpoint-network-inventory.service

install -o root -g root -m 0644 \
    "$SCRIPT_DIR/endpoint-network-inventory.timer" \
    /etc/systemd/system/endpoint-network-inventory.timer

echo "Creating configuration directories..."

install -d -m 0755 /etc/alloy
install -d -m 0755 /etc/systemd/system/alloy.service.d

echo "Deploying Alloy configuration..."

install -o root -g root -m 0644 \
    "$SCRIPT_DIR/config.alloy" \
    /etc/alloy/config.alloy

echo "Deploying protected credentials..."

install -o root -g root -m 0600 \
    "$SCRIPT_DIR/credentials.env" \
    /etc/alloy/credentials.env

echo "Deploying systemd service override..."

install -o root -g root -m 0644 \
    "$SCRIPT_DIR/monitoring.conf" \
    /etc/systemd/system/alloy.service.d/monitoring.conf

echo "Reloading systemd configuration..."

systemctl daemon-reload

echo "Generating initial endpoint inventory..."

systemctl start endpoint-network-inventory.service

echo "Enabling endpoint inventory timer..."

systemctl enable --now endpoint-network-inventory.timer

echo "Verifying endpoint inventory timer..."

if systemctl is-active --quiet endpoint-network-inventory.timer; then
    echo "SUCCESS: Endpoint inventory timer is running."
else
    echo "ERROR: Endpoint inventory timer failed to start."
    exit 1
fi

echo "Restarting Grafana Alloy..."

systemctl restart alloy

echo "Verifying Grafana Alloy service..."

if systemctl is-active --quiet alloy; then
    echo "SUCCESS: Grafana Alloy service is running."
else
    echo "ERROR: Grafana Alloy failed to start."
    exit 1
fi
