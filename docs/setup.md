# Setup and operations

Use a separate staging environment and test account first. Keep the current login provider
and all existing application callbacks intact.

## 1. Register Apple

Use the [Apple web setup](https://developer.apple.com/help/account/capabilities/configure-sign-in-with-apple-for-the-web/)
to associate a Services ID with a primary App ID enabled for Sign in with Apple.
Register the bridge domain and the **exact** HTTPS return URL, e.g.
`https://apple.example.org/callback`. Check existing team, grouping and Services ID
before making changes. Keep existing return URLs if a registration is shared.
Create a [Sign in with Apple key](https://developer.apple.com/help/account/capabilities/create-a-sign-in-with-apple-private-key/)
and record its Key ID and Team ID. The downloaded .p8 belongs only in the secret store.
If the app sends email to relay addresses, configure and test the applicable Apple relay sender domains.

## 2. Configure the bridge

Copy `.env.example` to `.env`. Set all three Apple identifiers, the return URL above,
a simple alphanumeric bridge client ID and the exact Rauthy HTTPS callback
`https://login.example.org/auth/v1/providers/callback`. Neither URL may contain a query
or fragment. The bridge serves the root of its own domain.

Mount the Apple key as `/run/secrets/apple_key` and a unique randomly generated client
secret as `/run/secrets/client_secret`. The example Compose file takes them from
`./secrets/apple.p8` and `./secrets/client_secret`. Generate the latter once with
`openssl rand -hex 32` directly into a new protected file. Give only the service user
(UID 65532 in the image) and the operator read access. With bind mounts on Linux, set
ownership or a file ACL on the host. Do not commit these files, print them into CI logs,
or paste them into issues. Use a separate secret for every environment.

Run `docker compose config -q`, then `docker compose up -d --build`. Check
`curl -fsS -o /dev/null -w '%{http_code}' http://127.0.0.1:8181/health` for 204.
The probe checks that the process started and the key can sign locally. It does not
validate the Apple registration. Outside Compose, provide `CLIENT_SECRET_FILE`,
`APPLE_KEY_FILE` and optionally `LISTEN_ADDR` (default `127.0.0.1:8080`).

Terminate TLS at a trusted proxy, keep the container port private, enforce request
timeouts, connection and rate limits, and disable logging of query strings, response
locations, bodies, cookies and authorization headers. Expose GET /authorize and POST
/callback for browsers. Restrict POST /token and GET /userinfo to Rauthy when possible.
Keep /health internal. Preserve form bodies and Set-Cookie headers. Allow outbound HTTPS
to appleid.apple.com. The callback is a cross-site form POST, so avoid same-site-only
CSRF filters there. The bridge checks both opaque state and a Secure, HttpOnly,
SameSite=None host cookie, plus the signed nonce.

## 3. Configure a custom Rauthy provider

| Field | Value |
| --- | --- |
| Name / type | Apple / Custom |
| Issuer | https://apple.example.org |
| Authorization endpoint | https://apple.example.org/authorize |
| Token endpoint | https://apple.example.org/token |
| Userinfo endpoint | https://apple.example.org/userinfo |
| Scope | `email` |
| Client ID and secret | Bridge CLIENT_ID and contents of the client secret file |
| PKCE | Enabled, S256 |
| Client authentication | client_secret_post enabled, client_secret_basic disabled |
| Automatic linking | Off |
| Automatic onboarding | Only for isolated test accounts until migration is reviewed |
| Hide login | On until tested, use idp_hint with the provider ID for the pilot |

The **downstream** test application needs `openid email` and must request the email
scope. Rauthy's built-in administration client is restricted to openid. Verify registration,
repeat sign-in, cancellation, Apple Hide My Email, behavior when permissions are revoked,
Safari and Chromium. Check that the same Apple subject resolves to the intended local
account. Never equate the Rauthy application subject with the Apple subject or link
accounts solely by email. Plan the old-to-new subject mapping before migrating any client.

## Limits and recovery

* Single process and replica. Pending login state lives for 300 seconds, codes and
  one-use access tokens for 60 seconds each. Each store caps at 1,024 entries. Expiration
  is enforced on redemption. Expired entries are reclaimed on insertion into that store,
  access to the entry or process exit. No periodic sweeper runs. A restart discards
  in-flight grants. Start a new login on timeout or any ambiguous failure.
* Up to 16 concurrent callbacks. The bridge generates a five-minute ES256 client secret
  per exchange and validates RS256 signature, key ID, issuer, audience, timestamps,
  nonce, subject and verified email. Apple public keys are refreshed on demand after
  one hour or after a key miss with a 30-second cooldown. No background refresh.
* An invalid client, redirect, state or proof ends the request. Cancellation and exchange
  failures after state validation return a fixed OAuth error to the registered URI.
  Never log raw Apple errors while troubleshooting.
* To roll back, disable this provider in staging, keep the existing login route and
  stop the bridge. For key rotation install and validate the replacement, restart the
  bridge, verify with a test login and only then retire the previous dedicated key.
  Coordinate bridge client secret rotation with Rauthy. No Apple refresh tokens are
  retained. Evaluate revocation and account deletion requirements before launch.
