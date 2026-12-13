#!/usr/bin/env bash
# Measure the release image with synthetic configuration. Optionally run Playwright.
set -euo pipefail
cd "$(dirname "$0")/.."
image=${1:-apple-oauth-bridge:local}
temp=$(mktemp -d)
name="bridge-smoke-$(openssl rand -hex 6)"
cleanup() {
  docker rm -fv "$name" >/dev/null 2>&1 || true
  rm -rf "$temp"
}
trap cleanup EXIT
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$temp/apple.p8"
openssl rand -hex 32 > "$temp/client"
# The private temporary parent directory is mode 0700. Only synthetic keys.
mkdir "$temp/mount"
mv "$temp/apple.p8" "$temp/client" "$temp/mount/"
chmod 755 "$temp/mount"
chmod 444 "$temp/mount/apple.p8" "$temp/mount/client"
docker run --rm -d --name "$name" --read-only --cap-drop ALL --security-opt no-new-privileges \
    --env-file .env.example -e APPLE_KEY_FILE=/test/apple.p8 -e CLIENT_SECRET_FILE=/test/client \
    -v "$temp/mount:/test:ro" -p 127.0.0.1::8080 "$image" >/dev/null
export BRIDGE_URL="http://$(docker port "$name" 8080/tcp)"
test "$(curl -q --retry 5 --retry-connrefused -fsS -w '%{http_code}' -o /dev/null "$BRIDGE_URL/health")" = 204
pid=$(docker inspect --format '{{.State.Pid}}' "$name")
echo "Image size (bytes): $(docker image inspect --format '{{.Size}}' "$image")"
if [[ -r /proc/$pid/status ]]; then
  sample() {
    local group
    group=/sys/fs/cgroup$(cut -d: -f3 "/proc/$pid/cgroup" | head -1)
    grep -E '^(VmRSS|VmHWM|RssAnon|Threads):' "/proc/$pid/status"
    if [[ -r "$group/memory.current" ]]; then echo "cgroup bytes: $(cat "$group/memory.current")"; fi
  }
  sleep 5
  echo "After health check and 5 seconds idle"
  sample
fi
if [[ "${BROWSER_TEST:-0}" == 1 ]]; then
  export TEST_CERT="$temp/tls.crt" TEST_KEY="$temp/tls.key"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj '/CN=browser.test' -keyout "$TEST_KEY" -out "$TEST_CERT" 2>/dev/null
  node tests/browser.cjs
  if [[ -r /proc/$pid/status ]]; then
    sleep 5
    echo "5 seconds after browser test"
    sample
  fi
fi
