#!/usr/bin/env bash
# A real Firefox beside the bench, to see what its password manager does on the gate's pages (see bench/README.md).
# The bench must be up (bench/e2e.py leaves it up). Stop with: docker rm -f gate-ff
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
docker rm -f gate-ff >/dev/null 2>&1 || true
docker run -d --name gate-ff --network backoffice-gate-bench_default --shm-size 2g -p 127.0.0.1:4446:4446 \
  selenium/standalone-firefox:latest >/dev/null
sleep 6
# The driver is started by hand: saving logins in Firefox's own store takes privileged scripts, which geckodriver
# allows only with --allow-system-access (Selenium's grid does not pass it).
docker exec -d -e DISPLAY=:99.0 gate-ff geckodriver --allow-system-access --host 0.0.0.0 --port 4446 \
  --allow-hosts 127.0.0.1 localhost
# Inside the container the bench answers as http://localhost:8081, its own origin and a secure one for Firefox.
docker cp -q "$HERE/forward.py" gate-ff:/tmp/forward.py
docker exec -d gate-ff python3 /tmp/forward.py
for _ in $(seq 1 30); do
  curl -s -m 2 http://127.0.0.1:4446/status | grep -q '"ready": *true' && break
  sleep 1
done
docker exec gate-ff curl -s -o /dev/null -w "bench seen from Firefox's container: %{http_code}\n" http://localhost:8081/__gate/login.php
docker exec gate-ff firefox --version 2>/dev/null | tail -1
