#!/usr/bin/env bash
#
# test-deploy.sh — local Docker deployment test for MoT.
#
# Tests the full deployment stack on localhost:
#   1. docker build of the mot image
#   2. compose up (tailscaled + mot, shared network namespace)
#   3. containers health check
#   4. web UI reachable at http://localhost:8080
#   5. logs scanned for fatal errors
#   6. optional teardown
#
# Usage:
#   ./test-deploy.sh              # build, deploy, check, keep running
#   ./test-deploy.sh --teardown   # ... then stop everything
#   ./test-deploy.sh --clean      # remove images/volumes too
#   ./test-deploy.sh --client     # also spin up a second tailnet machine
#                                # and verify exit-node traffic is recorded
#
# Requires a .env file with TS_AUTHKEY set (see .env.example).
# --client also needs a .env.client file with TS_AUTHKEY set (a second,
# fresh auth key for the test-client device).

set -euo pipefail

cd "$(dirname "$0")"

TEARDOWN=0
CLEAN=0
CLIENT=0
for arg in "$@"; do
  case "$arg" in
    --teardown) TEARDOWN=1 ;;
    --clean)    CLEAN=1 ;;
    --client)   CLIENT=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

PASS=0
FAIL=0

ok()   { echo "  [PASS] $1"; PASS=$((PASS+1)); }
fail() { echo "  [FAIL] $1"; FAIL=$((FAIL+1)); }

step() {
  echo ""
  echo "==> $1"
}

# ---------------------------------------------------------------------------
step "0. Preflight"
# ---------------------------------------------------------------------------
command -v docker >/dev/null 2>&1 || { echo "docker not found"; exit 1; }
docker info >/dev/null 2>&1 || {
  echo "Cannot reach the Docker daemon (check group/docker service)"
  exit 1
}
ok "Docker daemon reachable"

if ! docker compose version >/dev/null 2>&1; then
  echo "docker compose plugin not installed"
  exit 1
fi
ok "docker compose available"

if [ ! -f .env ]; then
  echo "Missing .env — copy .env.example and set TS_AUTHKEY:"
  echo "  cp .env.example .env && \$EDITOR .env"
  exit 1
fi
# shellcheck disable=SC1091
TS_AUTHKEY="$(sed -n 's/^TS_AUTHKEY=//p' .env)"
if [ -z "$TS_AUTHKEY" ]; then
  echo "TS_AUTHKEY is empty in .env — needed for the tailscaled container"
  exit 1
fi
ok ".env present with TS_AUTHKEY"

# ---------------------------------------------------------------------------
step "1. Build the mot image"
# ---------------------------------------------------------------------------
if docker build --build-arg VERSION=test -t mot:test .; then
  ok "Image built (mot:test)"
else
  fail "Image build failed"
  exit 1
fi

# ---------------------------------------------------------------------------
step "2. Deploy with docker compose"
# ---------------------------------------------------------------------------
docker compose down --remove-orphans >/dev/null 2>&1 || true
if docker compose up -d; then
  ok "Compose stack started"
else
  fail "Compose up failed"
  docker compose logs --tail=30
  exit 1
fi

# Give tailscaled + mot time to come up (tailscaled may retry auth).
echo "Waiting 20s for the stack to stabilize..."
sleep 20

# ---------------------------------------------------------------------------
step "3. Container status"
# ---------------------------------------------------------------------------
for svc in tailscale mot; do
  cid=$(docker compose ps -q "$svc" 2>/dev/null || true)
  if [ -n "$cid" ]; then
    state=$(docker inspect --format '{{.State.Status}}' "$cid")
    if [ "$state" = "running" ]; then
      ok "Service '$svc' is running"
    else
      fail "Service '$svc' is $state"
    fi
  else
    fail "Service '$svc' not found"
  fi
done

# ---------------------------------------------------------------------------
step "4. Web UI on localhost:8080"
# ---------------------------------------------------------------------------
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://localhost:8080/ || true)
case "$code" in
  200|302|307|401) ok "Dashboard answered (HTTP $code)" ;;
  *) fail "Dashboard did not answer (HTTP $code)" ;;
esac

health=$(curl -s --max-time 5 http://localhost:8080/healthz || true)
if [ "$health" = "ok" ]; then
  ok "Health endpoint /healthz returns ok"
else
  fail "Health endpoint returned: $health"
fi

# ---------------------------------------------------------------------------
step "5. Logs: fatal errors?"
# ---------------------------------------------------------------------------
if docker compose logs mot 2>&1 | grep -qE 'level=fatal|panic'; then
  fail "Fatal errors found in mot logs"
  docker compose logs mot | tail -20
else
  ok "No fatal errors in mot logs"
fi

if docker compose logs tailscale 2>&1 | grep -qE 'panic'; then
  fail "Panic found in tailscale logs"
else
  ok "No panic in tailscale logs"
fi

# ---------------------------------------------------------------------------
step "6. Exit-node client test (--client)"
# ---------------------------------------------------------------------------
if [ "$CLIENT" = "1" ]; then
  # The client rig reads its key from .env.client (injected via env_file),
  # not from the project .env.
  CLIENT_KEY=""
  if [ -f .env.client ]; then
    CLIENT_KEY="$(sed -n 's/^TS_AUTHKEY=//p' .env.client)"
  fi
  if [ -z "$CLIENT_KEY" ]; then
    fail "TS_AUTHKEY not set in .env.client (generate a fresh auth key in Tailadmin)"
  else
    # Start the second tailnet machine.
    if docker compose -f docker-compose.client.yml up -d; then
      ok "Test client started"
    else
      fail "Test client failed to start"
    fi

    echo "Waiting 30s for the client to join the tailnet..."
    sleep 30

    # Is the client connected to the tailnet?
    if docker exec test-client tailscale status >/dev/null 2>&1; then
      ok "Test client is on the tailnet"
    else
      fail "Test client is not on the tailnet (check the key / approval)"
    fi

    # Is it routed through the MoT exit node?
    exit_node="$(docker exec test-client tailscale status --json 2>/dev/null \
      | sed -n 's/.*"ExitNodeID"[^0-9]*\([0-9]*\).*/\1/p' | head -1)"
    if [ -n "$exit_node" ]; then
      ok "Traffic routed through exit node"
    else
      # Not necessarily fatal: the exit node may need approval in Tailadmin.
      echo "  [WARN] No exit node selected yet — approve 'mot-exit' in Tailadmin if needed"
    fi

    # Generate some traffic and check MoT recorded it.
    docker exec test-client curl -sS --max-time 10 https://example.com >/dev/null 2>&1 || true
    sleep 3
    machines_json=$(curl -s --max-time 5 http://localhost:8080/api/machines || true)
    if echo "$machines_json" | grep -q 'test-client'; then
      ok "MoT recorded the test-client machine"
    else
      fail "MoT did not record test-client (check approval / MOT_ADMINS)"
    fi
  fi
fi

# ---------------------------------------------------------------------------
step "Result"
# ---------------------------------------------------------------------------
echo "Passes: $PASS  Failures: $FAIL"
if [ "$FAIL" -gt 0 ]; then
  echo "Deployment test FAILED"
  exit 1
fi
echo "Deployment test PASSED"

if [ "$CLEAN" = "1" ]; then
  step "Cleanup"
  docker compose -f docker-compose.client.yml down --volumes --remove-orphans || true
  docker compose down --volumes --remove-orphans || true
  docker rmi mot:test || true
elif [ "$TEARDOWN" = "1" ]; then
  step "Teardown"
  docker compose -f docker-compose.client.yml down || true
  docker compose down || true
else
  echo ""
  echo "Stack left running. Dashboard: http://localhost:8080"
  echo "Stop with:  docker compose down"
  echo "Clean with: ./test-deploy.sh --clean"
  [ "$CLIENT" = "1" ] && echo "Test client: docker exec test-client curl https://example.com"
fi
