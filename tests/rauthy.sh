#!/usr/bin/env bash
# Disposable test. No host ports, production credentials, or persistent Rauthy volume.
set -euo pipefail
cd "$(dirname "$0")/.."
rust=rust:1.95-slim-bookworm
rauthy=ghcr.io/sebadob/rauthy:0.38.3
job="bridge-test-$(openssl rand -hex 6)"
run=(docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -w /src -e CARGO_HOME=/src/.cargo-cache -e CARGO_BUILD_JOBS=6)
"${run[@]}" "$rust" cargo test --locked --no-run
docker network create --internal "$job" >/dev/null
cleanup() {
    docker rm -fv "$job" >/dev/null 2>&1 || true
    docker network rm "$job" >/dev/null
}
trap cleanup EXIT
export TEST_API_SECRET="$(openssl rand -hex 32)"
api_key=$(printf '%s' '{"name":"bridge","access":[{"group":"Clients","access_rights":["create"]},{"group":"AuthProviders","access_rights":["create"]}]}' | openssl base64 -A)
docker run -d --name "$job" --network "$job" --network-alias rauthy.test \
    -e PUB_URL=rauthy.test:8080 -e RP_ID=rauthy.test -e RP_ORIGIN=http://rauthy.test:8080 -e HTTP_WORKERS=1 -e HTTP_DANGER_UNENCRYPTED=true -e LISTEN_SCHEME=http -e COOKIE_MODE=danger-insecure \
    -e HQL_NODE_ID=1 -e HQL_SECRET_RAFT="$(openssl rand -hex 16)" -e HQL_SECRET_API="$(openssl rand -hex 16)" \
    -e ENC_KEY_ACTIVE=test -e ENC_KEYS="test/$(openssl rand -base64 32)" \
    -e BOOTSTRAP_ADMIN_PASSWORD_PLAIN="$(openssl rand -hex 32)" \
    -e BOOTSTRAP_API_KEY="$api_key" -e BOOTSTRAP_API_KEY_SECRET="$TEST_API_SECRET" "$rauthy" >/dev/null
"${run[@]}" --network "$job" --network-alias bridge -e TEST_API_SECRET "$rust" \
    cargo test --locked --offline real_rauthy -- --ignored
