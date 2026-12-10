#!/usr/bin/env bash

set -euo pipefail

FAILED=0

echo "======================================"
echo " Linux Monitoring Verification"
echo "======================================"

echo "Hostname: $(hostname)"
echo

check() {
    local description="$1"
    shift

    if "$@" >/dev/null 2>&1; then
        echo "PASS: $description"
    else
        echo "FAIL: $description"
        FAILED=1
    fi
}

# Verify monitoring services
check "Node Exporter is running" \
    systemctl is-active --quiet prometheus-node-exporter

check "Node Exporter starts automatically" \
    systemctl is-enabled --quiet prometheus-node-exporter

check "Grafana Alloy is running" \
    systemctl is-active --quiet alloy

check "Grafana Alloy starts automatically" \
    systemctl is-enabled --quiet alloy

# Verify Node Exporter network binding
check "Node Exporter is restricted to localhost" \
    bash -c 'ss -H -ltn "sport = :9100" | awk '\''$4 == "127.0.0.1:9100" {good++} $4 != "127.0.0.1:9100" {bad++} END {exit !(good && !bad)}'\'''

# Verify metrics collection
check "Node Exporter metrics are available" \
    bash -o pipefail -c \
    'wget -qO- http://127.0.0.1:9100/metrics | grep "^node_uname_info" >/dev/null'

# Verify endpoint inventory components
check "Endpoint inventory updater exists" \
    test -x /usr/local/bin/update-endpoint-network.py

check "Endpoint inventory service exists" \
    test -f /etc/systemd/system/endpoint-network-inventory.service

check "Endpoint inventory timer exists" \
    test -f /etc/systemd/system/endpoint-network-inventory.timer

check "Endpoint inventory timer is running" \
    systemctl is-active --quiet endpoint-network-inventory.timer

check "Endpoint inventory timer starts at boot" \
    systemctl is-enabled --quiet endpoint-network-inventory.timer

check "Textfile collector directory exists" \
    test -d /var/lib/prometheus/node-exporter-textfile

check "Endpoint inventory metric is available" \
    bash -o pipefail -c \
    'wget -qO- http://127.0.0.1:9100/metrics | grep "^endpoint_network_info{" >/dev/null'

# Verify Alloy readiness
check "Grafana Alloy is ready" \
    wget -qO- http://127.0.0.1:12345/-/ready

# Verify configuration files
check "Alloy configuration exists" \
    test -f /etc/alloy/config.alloy

check "Credentials file exists" \
    test -f /etc/alloy/credentials.env

check "Credentials are protected" \
    bash -c '[ "$(stat -c "%a:%U:%G" /etc/alloy/credentials.env)" = "600:root:root" ]'

check "Systemd override exists" \
    test -f /etc/systemd/system/alloy.service.d/monitoring.conf

echo "======================================"

if [[ "$FAILED" -eq 0 ]]; then
    echo "SUCCESS: All local verification checks passed."
    exit 0
else
    echo "ERROR: One or more verification checks failed."
    exit 1
fi
