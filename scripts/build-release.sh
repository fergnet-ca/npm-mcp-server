#!/usr/bin/env bash
# Build, smoke-test, publish, and release the npm-mcp-server image.
# Mirrors the ssh-mcp-docker build conventions: self-hosted homelab runner,
# GHCR login via a scoped DOCKER_CONFIG, trap-based cleanup, push version + latest.
set -Eeuo pipefail
umask 077
: "${GHCR_TOKEN:?}" "${GITHUB_REPOSITORY:?}" "${RUNNER_TEMP:?}" "${RELEASE_TAG:?}"
image="ghcr.io/${GITHUB_REPOSITORY,,}"
version="$RELEASE_TAG"
tmp="$(mktemp -d "${RUNNER_TEMP}/npm-mcp-build.XXXXXX")"
smoke=""
export DOCKER_CONFIG="$tmp/docker"
mkdir -m 700 "$DOCKER_CONFIG"
cleanup() {
  if [[ -n "$smoke" ]]; then
    docker rm -f "$smoke" >/dev/null 2>&1 || true
  fi
  docker logout ghcr.io >/dev/null 2>&1 || true
  rm -rf -- "$tmp"
}
trap cleanup EXIT

printf '%s' "$GHCR_TOKEN" | docker login ghcr.io --username "${GITHUB_ACTOR:-clsferguson}" --password-stdin
unset GHCR_TOKEN

target="$image:$version"
docker build --pull --platform linux/amd64 \
  --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
  --label "org.opencontainers.image.revision=${GITHUB_SHA:-local}" \
  --label "org.opencontainers.image.version=$version" \
  -t "$target" .

# --- smoke tests: HTTP transport, bearer rejection, MCP initialize + tools/list
# Checks run inside the container (docker exec + python, --network none) so the
# runner needs no host-side curl or published ports (ssh-mcp-docker convention).
smoke="npm-mcp-ci-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}"
smoke_tok="$(openssl rand -hex 32)"
docker run -d --name "$smoke" --network none \
  --cap-drop ALL --security-opt no-new-privileges \
  -e MCP_TRANSPORT=http -e MCP_PORT=8080 \
  -e API_ACCESS_TOKEN="$smoke_tok" "$target" >/dev/null

if ! docker exec -i "$smoke" python - <<'PY'
import json, os, sys, time, urllib.error, urllib.request

BASE = "http://127.0.0.1:8080"
TOKEN = os.environ["API_ACCESS_TOKEN"]

def post(body, session=None):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": "Bearer " + TOKEN,
    }
    if session:
        headers["Mcp-Session-Id"] = session
    req = urllib.request.Request(BASE + "/mcp", data=json.dumps(body).encode(), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()

# 1. health endpoint becomes reachable (open, no auth)
ready = False
for _ in range(20):
    try:
        with urllib.request.urlopen(BASE + "/health", timeout=2) as resp:
            if resp.status == 200:
                ready = True
                break
    except Exception:
        pass
    time.sleep(1)
if not ready:
    print("container never became healthy", file=sys.stderr)
    sys.exit(1)

# 2. unauthenticated initialize -> structured 401
init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "ci-smoke", "version": "0"}}}
req = urllib.request.Request(
    BASE + "/mcp", data=json.dumps(init).encode(),
    headers={"Content-Type": "application/json",
             "Accept": "application/json, text/event-stream"})
try:
    with urllib.request.urlopen(req, timeout=5) as resp:
        code = resp.status
except urllib.error.HTTPError as e:
    code = e.code
if code != 401:
    print(f"expected 401 for unauthenticated initialize, got {code}", file=sys.stderr)
    sys.exit(1)

# 3. authenticated initialize -> session id
status, headers, _ = post(init)
session = headers.get("mcp-session-id")
if status != 200 or not session:
    print(f"initialize failed: status={status} session={session!r}", file=sys.stderr)
    sys.exit(1)

# 4. notifications/initialized, then tools/list must expose the parity tools
post({"jsonrpc": "2.0", "method": "notifications/initialized"}, session=session)
status, _, body = post({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, session=session)
if status != 200:
    print(f"tools/list failed: status={status}", file=sys.stderr)
    sys.exit(1)
for tool in ("npm_list_proxy_hosts", "npm_list_streams", "npm_create_user", "npm_list_settings"):
    if tool not in body:
        print(f"tools/list missing {tool}", file=sys.stderr)
        sys.exit(1)
print("smoke tests passed: health, bearer rejection, initialize, tools/list")
PY
then
  docker logs --tail 40 "$smoke" >&2 || true
  exit 1
fi
docker rm -f "$smoke" >/dev/null
smoke=""

docker push "$target"
docker tag "$target" "$image:latest"
docker push "$image:latest"

# Cut the GitHub release (idempotent).
if ! gh release view "$version" >/dev/null 2>&1; then
  gh release create "$version" --target "${GITHUB_SHA:-HEAD}" --title "$version" \
    --notes "Container release $version. Image: ghcr.io/${GITHUB_REPOSITORY,,}:$version (also :latest). One image, transport chosen at runtime via MCP_TRANSPORT (stdio default, http = streamable HTTP with API_ACCESS_TOKEN bearer auth)."
fi
echo "published $target and $image:latest; release $version ready"