# Apple OAuth Bridge

Small, single-client OAuth 2.0 service for **Sign in with Apple → Rauthy**.
Written in Rust with Axum, Tokio (one runtime worker) and rustls. MIT licensed.
This is a pre-production implementation. Rauthy 0.38.3 has been exercised against a
synthetic Apple server. Live Apple enrollment, Safari and real account continuity are still unverified.

```text
App → Rauthy → bridge /authorize → Apple
                 ↑                 │
                 └── /callback ←───┘  cross-site form POST
Rauthy ← one-use authorization code
Rauthy → bridge /token → /userinfo → verified Apple subject and email
App ← Rauthy session
```

The bridge presents a custom OAuth provider. Rauthy owns application sessions, MFA,
consent and account linking. There is no database, refresh endpoint, account management
UI, discovery document or periodic token renewal. The binary only contacts Apple's fixed
token and key endpoints. It does not forward Apple tokens, accept a user-supplied issuer,
or persist private relay email addresses. It requests only `email` and requires a verified
email and a stable Apple `sub`. It intentionally does not collect names.

## Run the checks without Apple credentials

Use Rust 1.95, Docker with BuildKit, Bash, curl and OpenSSL 3. The default suite generates
throwaway P-256 and RSA keys, validates the outgoing Apple client JWT and serves signed
synthetic identity tokens over loopback. The alternate Apple endpoints are compiled only
into the test harness.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
tests/rauthy.sh
docker compose --env-file .env.example config -q
docker build -t apple-oauth-bridge:local .
tests/image.sh
```

The ignored test in `cargo test` runs separately via `tests/rauthy.sh`. This starts a real
Rauthy container with a temporary bootstrap key and a disposable public OIDC application.
The test performs two logins and checks the downstream email and stable subject. HTTP
is allowed **only on this isolated test network**, which exposes no ports. It never
targets an existing Rauthy installation.

For the Chromium test, install Node 22+ and Chromium. From the repository root run

```sh
npm install --prefix .cargo-cache/browser --ignore-scripts playwright@1.58.2
NODE_PATH="$PWD/.cargo-cache/browser/node_modules" CHROMIUM_PATH="$(command -v chromium)" \
  BROWSER_TEST=1 tests/image.sh
```

A temporary HTTPS proxy maps all browser hosts to loopback. The release image receives
a real browser's cross-site POST and returns the cancellation to a simulated relying
party. This checks cookies and redirects independently from the successful API integration.

See [Setup and operations](docs/setup.md) and [Memory measurements](docs/memory.md).
