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
smoke="npm-mcp-ci-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}"
smoke_tok="$(openssl rand -hex 32)"
docker run -d --name "$smoke" -p 127.0.0.1:38080:8080 \
  --cap-drop ALL --security-opt no-new-privileges \
  -e MCP_TRANSPORT=http -e MCP_PORT=8080 \
  -e API_ACCESS_TOKEN="$smoke_tok" "$target" >/dev/null
ready=false
for attempt in {1..20}; do
  if curl -fsS -m 2 "http://127.0.0.1:38080/health" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
if [[ "$ready" != true ]]; then
  echo "container never became healthy" >&2
  docker logs --tail 40 "$smoke" >&2 || true
  exit 1
fi

init_body='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"ci-smoke","version":"0"}}}'
code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:38080/mcp" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d "$init_body")"
if [[ "$code" != 401 ]]; then
  echo "expected 401 for unauthenticated initialize, got $code" >&2
  exit 1
fi

hdr_file="$tmp/headers.txt"
curl -s -D "$hdr_file" -o /dev/null -X POST "http://127.0.0.1:38080/mcp" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H "Authorization: Bearer $smoke_tok" -d "$init_body"
session="$(grep -i '^mcp-session-id' "$hdr_file" | tr -d '\r' | cut -d' ' -f2)"
if [[ -z "$session" ]]; then
  echo "no mcp-session-id in initialize response" >&2
  exit 1
fi

curl -s -o /dev/null -X POST "http://127.0.0.1:38080/mcp" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H "Authorization: Bearer $smoke_tok" -H "Mcp-Session-Id: $session" \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'

tools="$(curl -s -X POST "http://127.0.0.1:38080/mcp" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H "Authorization: Bearer $smoke_tok" -H "Mcp-Session-Id: $session" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')"
for tool in npm_list_proxy_hosts npm_list_streams npm_create_user npm_list_settings; do
  if ! printf '%s' "$tools" | grep -q "$tool"; then
    echo "tools/list missing $tool" >&2
    printf '%s' "$tools" | head -c 400 >&2
    exit 1
  fi
done
echo "smoke tests passed: health, bearer rejection, initialize, tools/list"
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