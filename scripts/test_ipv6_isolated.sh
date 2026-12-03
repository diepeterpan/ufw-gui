#!/usr/bin/env bash
set -euo pipefail

# Isolated IPv6 kernel + UFW integration test using an ephemeral Docker container.
# Never modifies the host firewall or host /etc/ufw.

echo "Running isolated IPv6 UFW verification in ephemeral container..."
docker run --rm \
  --cap-add NET_ADMIN \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  -v "$(pwd):/app" \
  -w /app \
  ubuntu:24.04 \
  bash -c '
    set -euo pipefail
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null
    apt-get install -y -qq ufw iptables iproute2 >/dev/null

    sed -i "s/^IPV6=.*/IPV6=yes/" /etc/default/ufw

    ufw --force reset >/dev/null
    ufw allow from fd00::/64 to any port 22 proto tcp >/dev/null
    ufw allow 80/tcp >/dev/null
    ufw --force enable >/dev/null

    status_out="$(ufw status numbered)"
    echo "$status_out"
    echo "$status_out" | grep -q "fd00::/64"
    echo "$status_out" | grep -q "(v6)"
    echo "Isolated IPv6 UFW check passed."
  '
