# drop

A small private file drop behind a public hostname: a static site anyone can read, and uploads
that only passkey-authenticated sessions can make or read. Go + SQLite backend, Lit frontend
using the `blueprint` theme of `@f-ewald/components`.

## How access works

- One account, any number of passkeys (WebAuthn, discoverable credentials, user verification required).
- **Enrolling a device** needs a one-time code (10 chars, 15 minutes, single use): mint it on the host with
  `docker compose exec drop /drop enroll`, or from "Code for another device" in a signed-in session.
  The host command is also the recovery path if every passkey is lost.
- **Signing in** is a username-less passkey prompt. On a public computer pick "use a phone or tablet" in the
  browser prompt and approve it on your own device (needs Bluetooth on the public machine).
- Sessions are 1 hour and non-renewable by default (cookie dies with the browser). "Remember this device"
  makes it 30 days. Cookies are `__Host-` prefixed, `Secure`, `HttpOnly`, `SameSite=Strict`.
- Every state-changing request also has its `Origin` checked.

## Uploads

One file per request (stays under Cloudflare's 100 MB body limit), extension allow-list plus magic-byte
check where Go can sniff the type, random on-disk names outside any served directory, quota on total size.
Downloads send `nosniff` and a sandbox CSP and are attachments, except safe raster images, which show inline.

## Public static files

Anything in `DROP_PUBLIC_DIR` is served read-only at `/p/` (no directory listings).

## Config (env)

| Variable | Default | |
| --- | --- | --- |
| `DROP_ORIGIN` | `https://drop.fewald.net` | public origin; the passkey RP ID is its hostname, so changing it orphans every passkey |
| `DROP_DATA` | `/data` | SQLite db + uploads |
| `DROP_PUBLIC_DIR` | `/public` | static files served at `/p/` |
| `DROP_MAX_FILE_BYTES` | 100 MiB | per file |
| `DROP_QUOTA_BYTES` | 10 GiB | total stored |
| `DROP_SESSION_MINUTES` / `DROP_REMEMBER_DAYS` | 60 / 30 | session lengths |

## Develop and test

```
go test ./...                       # backend
cd web && npm ci && npm run build   # frontend into web/dist (embedded into the binary)
node e2e/run.mjs                    # real passkey ceremonies in Chrome with a virtual authenticator
```
