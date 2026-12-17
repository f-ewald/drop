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

## Sharing and receiving files

- **Folders + search**: single-level folders; search and folder filtering run in the browser.
- **Rename**: the extension is fixed, since the upload's bytes were checked against it.
- **Thumbnails**: JPEG/PNG/GIF get a 96px JPEG made on first view (`GET /api/files/{id}/thumb`, cached in
  `DROP_DATA/thumbs`, one decode at a time, images over 60 megapixels refused); other types show an icon.
- **STL preview**: the eye button opens a rotatable 3D view (`stl-viewer`), which downloads the file only then.
- **Publish**: serves a file at `/p/f/<id>/<name>` (unguessable, unlisted). Unpublish takes effect within about a minute.
- **Share links** (`/s/<token>`): expiry plus an optional download cap. The link opens a landing page; only its
  Download button (a POST) counts, so chat previews can't use it up. Ranged/resumed downloads each count.
- **Upload links** (`/u/<token>`): pre-signed, single-use, expiring, size-capped; a stranger sends exactly one file
  into a private folder (default `Inbox`) and sees nothing else. A rejected file doesn't use up the link.
- **Upload tokens**: `Authorization: Bearer drop_…` can only `POST /api/files` (for scripts and iOS Shortcuts),
  e.g. `curl -H "Authorization: Bearer $TOKEN" -F file=@a.jpg "https://drop.fewald.net/api/files?folder=Phone"`.
- **Paste** an image or text anywhere on the page to upload it.
- Adding/removing passkeys, enrollment codes and tokens need a "Remember this device" session.

## Metrics

`:9464/metrics` (own port, not routed publicly; `DROP_METRICS_ADDR`, empty disables): request counts and latency by
route pattern, uploads/downloads/sign-ins, storage and quota, plus Go runtime and process metrics.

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
| `DROP_METRICS_ADDR` | `:9464` | Prometheus listener |

## Develop and test

```
go test -race ./...                 # backend
cd web && npm ci && npm run build   # frontend into web/dist (embedded into the binary)
node e2e/run.mjs                    # real passkey ceremonies in Chrome with a virtual authenticator
```

## License

BSD 3-Clause, see [LICENSE](LICENSE).
