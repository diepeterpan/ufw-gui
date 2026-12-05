#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="docker-compose.test.yml"
CONTAINERS=("ufw-web-test-ui" "ufw-web-test-peer")

echo "Running unit tests..."
docker run --rm -v "$(pwd):/app" -v ufw-pip-cache:/root/.cache/pip -w /app python:3.12-slim \
  sh -c "pip install --timeout 60 --retries 5 pytest -r backend/requirements.txt -r backend/requirements-test.txt && PYTHONPATH=/app pytest tests/"

running=false
for c in "${CONTAINERS[@]}"; do
  if docker ps --format '{{.Names}}' | grep -qx "$c"; then
    running=true
    break
  fi
done

recreate=true
if [ "$running" = true ]; then
  read -r -p "Test containers are already running. Recreate them? [y/N] " reply
  case "$reply" in
    [yY][eE][sS]|[yY])
      echo "Stopping and recreating test containers..."
      docker compose -f "$COMPOSE_FILE" down --remove-orphans
      ;;
    *)
      echo "Keeping existing test containers."
      recreate=false
      ;;
  esac
fi

if [ "$recreate" = true ]; then
  mkdir -p ./test-certs
  if [ ! -f ./test-certs/cert.pem ] || [ ! -f ./test-certs/key.pem ]; then
    echo "Generating self-signed SSL certificate for testing..."
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout ./test-certs/key.pem \
      -out ./test-certs/cert.pem \
      -days 365 \
      -subj "/CN=andregaming.galleon.co.za"
  fi

  docker compose -f "$COMPOSE_FILE" up -d --build --force-recreate

  echo ""
  echo "Test environment is starting:"
  echo "  - UI:   https://localhost:8080 (or https://andregaming.galleon.co.za:8080)"
  echo "  - Peer: ufw-web-test-peer (on isolated bridge network 'ufw-test-net')"
fi

current_nf_log=$(cat /proc/sys/net/netfilter/nf_log_all_netns 2>/dev/null || echo "unknown")
echo ""
echo "Current net.netfilter.nf_log_all_netns: $current_nf_log"
if [ "$current_nf_log" = "0" ]; then
  read -r -p "Enable kernel netfilter logging for containers (set to 1)? [y/N] " nf_reply
  if [[ "$nf_reply" =~ ^[yY]([eE][sS])?$ ]]; then
    sudo sysctl -w net.netfilter.nf_log_all_netns=1
  fi
elif [ "$current_nf_log" = "1" ]; then
  read -r -p "Disable kernel netfilter logging for containers (set to 0)? [y/N] " nf_reply
  if [[ "$nf_reply" =~ ^[yY]([eE][sS])?$ ]]; then
    sudo sysctl -w net.netfilter.nf_log_all_netns=0
  fi
fi
