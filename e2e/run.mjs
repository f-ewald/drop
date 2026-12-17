// End-to-end check of the real passkey ceremonies and the browser-only behaviour
// (form POSTs, paste, downloads), using Chrome's virtual authenticator against a
// freshly built server. Run: `node e2e/run.mjs` (needs Chrome, Go, and `npm ci` +
// `npm run build` in web/). Set E2E_SHOTS=<dir> to also save screenshots.
import { chromium } from '../web/node_modules/playwright-core/index.mjs'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'

const PORT = 18080
const ORIGIN = `http://localhost:${PORT}`
const METRICS = 'http://localhost:19464/metrics'
const dir = mkdtempSync(join(tmpdir(), 'drop-e2e-'))
const env = {
  ...process.env, DROP_ADDR: `:${PORT}`, DROP_METRICS_ADDR: ':19464', DROP_ORIGIN: ORIGIN,
  DROP_DATA: join(dir, 'data'), DROP_PUBLIC_DIR: join(dir, 'pub'),
}
const bin = join(dir, 'drop')
execFileSync('go', ['build', '-o', bin, '.'], { stdio: 'inherit' })

const server = spawn(bin, [], { env, stdio: ['ignore', 'inherit', 'inherit'] })
const shots = process.env.E2E_SHOTS
const step = (s) => console.log('  -', s)
let browser
try {
  for (let i = 0; i < 50; i++) {
    if (await fetch(`${ORIGIN}/healthz`).then((r) => r.ok, () => false)) break
    await new Promise((r) => setTimeout(r, 100))
  }
  const code = execFileSync(bin, ['enroll'], { env }).toString().match(/Enrollment code: (\S+)/)[1]

  browser = await chromium.launch({ channel: 'chrome' })
  const ctx = await browser.newContext({ viewport: { width: 1000, height: 1000 }, acceptDownloads: true })
  const page = await ctx.newPage()
  const cdp = await ctx.newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const authOptions = { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true }
  const first = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authOptions })
  page.on('pageerror', (e) => { throw e })
  const api = (path, init) => page.request.fetch(`${ORIGIN}${path}`, init)
  const listFiles = async () => (await (await api('/api/files')).json()).files
  const row = (text) => page.locator('data-table tr', { hasText: text })
  const rowAction = async (text, action) => {
    await row(text).locator('dropdown-button').click()
    await page.getByRole('menuitem', { name: action }).click()
  }

  step('private API is closed before sign-in')
  assert.equal((await api('/api/files')).status(), 401)

  step('first enrollment: wrong code refused, right code signs in')
  await page.goto(ORIGIN)
  await page.getByText('No passkey exists yet').waitFor()
  if (shots) await page.screenshot({ path: `${shots}/1-enroll.png` })
  await page.locator('input.input').first().fill('AAAAA-AAAAA')
  await page.getByRole('button', { name: 'Enroll', exact: true }).click()
  await page.getByText('invalid or expired').waitFor()
  await page.locator('input.input').first().fill(code)
  await page.getByRole('button', { name: 'Enroll', exact: true }).click()
  await page.getByText('Uploads are private to your login.').waitFor()
  const reuse = await fetch(`${ORIGIN}/api/register/begin`, { method: 'POST', body: JSON.stringify({ code }), headers: { Origin: ORIGIN, 'Content-Type': 'application/json' } })
  assert.equal(reuse.status, 403, 'enrollment code must be single use')

  step('upload through the drop zone; a disallowed type is refused')
  writeFileSync(join(dir, 'hello.txt'), 'hello drop')
  await page.locator('drop-zone input[type=file]').setInputFiles(join(dir, 'hello.txt'))
  await row('hello.txt').waitFor()
  writeFileSync(join(dir, 'x.html'), '<script>alert(1)</script>')
  await page.locator('drop-zone input[type=file]').setInputFiles(join(dir, 'x.html'))
  await page.getByText('file type not allowed').first().waitFor()

  step('paste text uploads a file')
  await page.evaluate(() => {
    const dt = new DataTransfer()
    dt.setData('text/plain', 'pasted from clipboard')
    document.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true, composed: true }))
  })
  await row('paste-').waitFor()

  step('search filters in the browser')
  await page.locator('search-field input').fill('hello')
  await row('hello.txt').waitFor()
  assert.equal(await row('paste-').count(), 0)
  await page.locator('search-field input').fill('zzz-no-match')
  await page.getByText('No matches').waitFor()
  await page.locator('search-field input').fill('')
  await row('paste-').waitFor()

  step('rename keeps the extension')
  for (const [from, to] of [['hello.txt', 'hello-renamed.txt'], ['hello-renamed.txt', 'hello.txt']]) {
    await rowAction(from, 'Rename')
    await page.locator('modal-dialog[heading="Rename"] input').fill(to)
    await page.getByRole('button', { name: 'Rename', exact: true }).click()
    await row(to).waitFor()
  }

  step('images get a server thumbnail; STL gets a placeholder and an on-demand 3D preview')
  // 2x1 red PNG
  writeFileSync(join(dir, 'dot.png'), Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAIAAAABCAIAAAB7QOjdAAAADUlEQVR4nGP4z8AARAAI/gH/xp559wAAAABJRU5ErkJggg==', 'base64'))
  const corners = ['0 0 0', '1 0 0', '0 1 0', '0 0 1']
  const facets = [[0, 2, 1], [0, 1, 3], [1, 2, 3], [0, 3, 2]]
    .map((f) => `facet normal 0 0 0\nouter loop\n${f.map((i) => `vertex ${corners[i]}`).join('\n')}\nendloop\nendfacet`)
  writeFileSync(join(dir, 'tetra.stl'), `solid t\n${facets.join('\n')}\nendsolid t\n`)
  await page.locator('drop-zone input[type=file]').setInputFiles([join(dir, 'dot.png'), join(dir, 'tetra.stl')])
  await row('tetra.stl').waitFor()
  await page.waitForFunction(() => {
    const img = document.querySelector('drop-app').shadowRoot.querySelector('data-table.files').shadowRoot.querySelector('img[src$="/thumb"]')
    return img?.complete && img.naturalWidth === 2
  })
  assert.equal(await row('hello.txt').locator('img').count(), 0, 'text files get a placeholder')
  await row('tetra.stl').getByRole('button', { name: 'Preview' }).click()
  const viewer = page.locator('stl-viewer')
  await viewer.getByRole('img', { name: /tetra\.stl/ }).waitFor()
  await page.waitForFunction(() => {
    const v = document.querySelector('drop-app').shadowRoot.querySelector('stl-viewer')
    return v && v.shadowRoot.querySelector('canvas').width > 1 && !v.shadowRoot.querySelector('.status')
  })
  if (shots) await page.screenshot({ path: `${shots}/4-stl-preview.png` })
  await page.keyboard.press('Escape')
  await viewer.waitFor({ state: 'detached' })

  step('move to a folder; folder pills filter')
  await rowAction('hello.txt', 'Move to folder')
  await page.locator('modal-dialog[heading="Move to folder"] input').fill('Docs')
  await page.getByRole('button', { name: 'Move', exact: true }).click()
  await page.getByText('Docs (1)').waitFor()
  await page.getByText('Docs (1)').click()
  await row('hello.txt').waitFor()
  assert.equal(await row('paste-').count(), 0)
  await page.getByText(/^All \(/).click()

  step('publish gives a public link that works without a session')
  await rowAction('hello.txt', 'Publish')
  await page.getByText('public', { exact: true }).waitFor()
  const hello = (await listFiles()).find((f) => f.name === 'hello.txt')
  assert.equal(hello.folder, 'Docs')
  assert.equal(hello.published, true)
  const pub = await fetch(`${ORIGIN}/p/f/${hello.id}/hello.txt`)
  assert.equal(pub.status, 200)
  assert.equal(await pub.text(), 'hello drop')
  assert.match(pub.headers.get('content-disposition'), /^attachment/)
  await rowAction('hello.txt', 'Unpublish')
  await page.waitForFunction(async (id) => (await fetch(`/p/f/${id}/hello.txt`)).status === 404, hello.id)

  step('share link with a 1-download limit, opened by a stranger (real form POST)')
  await rowAction('hello.txt', 'Share link')
  const shareDialog = page.locator('modal-dialog[heading="Share link"]')
  await shareDialog.locator('input[type=number]').fill('1')
  await shareDialog.getByRole('button', { name: 'Create link' }).click()
  const shareUrl = await shareDialog.locator('input[readonly]').inputValue()
  assert.match(shareUrl, /\/s\/[\w-]{43}$/)
  await page.keyboard.press('Escape')
  const stranger = await browser.newContext({ acceptDownloads: true })
  const sp = await stranger.newPage()
  await sp.goto(shareUrl)
  await sp.getByText('1 download left').waitFor()
  const [download] = await Promise.all([sp.waitForEvent('download'), sp.getByRole('button', { name: 'Download' }).click()])
  assert.equal(download.suggestedFilename(), 'hello.txt')
  await sp.goto(shareUrl)
  await sp.getByText('no longer available').waitFor()

  step('upload link: a stranger sends exactly one file')
  await page.getByRole('button', { name: 'New upload link' }).click()
  const ulDialog = page.locator('modal-dialog[heading="New upload link"]')
  await ulDialog.locator('input[maxlength="100"]').fill('Photos for Anna')
  await ulDialog.getByRole('button', { name: 'Create link' }).click()
  const uploadUrl = await ulDialog.locator('input[readonly]').inputValue()
  assert.match(uploadUrl, /\/u\/[\w-]{43}$/)
  await page.keyboard.press('Escape')
  const up = await stranger.newPage()
  await up.goto(uploadUrl)
  await up.getByText('Photos for Anna').waitFor()
  writeFileSync(join(dir, 'from-anna.txt'), 'hi from anna')
  await up.setInputFiles('input[type=file]', join(dir, 'from-anna.txt'))
  await up.getByRole('button', { name: 'Upload' }).click()
  await up.getByText('Thanks, file received').waitFor()
  await up.goto(uploadUrl)
  await up.getByText('no longer available').waitFor()
  const received = (await listFiles()).find((f) => f.name === 'from-anna.txt')
  assert.equal(received.folder, 'Inbox')
  assert.equal(received.published, false)
  // The stranger gets nothing else: no session, no file access.
  assert.equal((await stranger.request.get(`${ORIGIN}/api/files`)).status(), 401)
  assert.equal((await stranger.request.get(`${ORIGIN}/api/files/${received.id}`)).status(), 401)
  await stranger.close()

  step('upload token uploads and nothing else')
  await page.reload()
  await page.getByText('Uploads are private to your login.').waitFor()
  await page.locator('input[aria-label="Token name"]').fill('E2E token')
  await page.getByRole('button', { name: 'Create token' }).click()
  const token = (await page.locator('.code.wrap').innerText()).trim()
  assert.match(token, /^drop_/)
  const fd = new FormData()
  fd.append('file', new Blob(['via token']), 'shortcut.txt')
  const viaToken = await fetch(`${ORIGIN}/api/files?folder=Phone`, { method: 'POST', body: fd, headers: { Authorization: `Bearer ${token}` } })
  assert.equal(viaToken.status, 201)
  assert.equal((await fetch(`${ORIGIN}/api/files`, { headers: { Authorization: `Bearer ${token}` } })).status, 401)

  if (shots) await page.screenshot({ path: `${shots}/2-app.png`, fullPage: true })

  step('metrics reflect all of it')
  const metrics = await (await fetch(METRICS)).text()
  for (const want of [/^drop_files 6$/m, /^http_requests_total\{.*route="GET \/api\/files\/\{id\}\/thumb"/m, /drop_downloads_total\{kind="share"\} 1/, /drop_downloads_total\{kind="public"\} 1/,
    /drop_uploads_total\{result="ok",source="link"\} 1/, /drop_uploads_total\{result="rejected_type",source="api"\} 1/,
    /drop_logins_total\{result="ok"\}/, /^go_goroutines /m, /^http_requests_total\{.*route="POST \/s\/\{token\}\/download"/m]) {
    assert.match(metrics, want)
  }
  assert.ok(!metrics.includes(token) && !metrics.includes(shareUrl.split('/s/')[1]), 'secrets leaked into metrics')

  step('sign out; enrollment is hidden behind a link once a passkey exists')
  await page.getByRole('button', { name: 'Sign out' }).click()
  await page.getByRole('button', { name: 'Sign in with passkey' }).waitFor()
  assert.equal(await page.locator('input.input').count(), 0, 'enroll form should be hidden')
  if (shots) await page.screenshot({ path: `${shots}/3-signin.png` })
  await page.getByRole('button', { name: 'Enroll a new device' }).click()
  await page.getByText('Enrollment code').waitFor()
  await page.getByRole('button', { name: 'Cancel' }).click()
  assert.equal(await page.locator('input.input').count(), 0)

  step('short session (no remember): can browse, cannot manage passkeys/tokens')
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await page.getByText('This session is short-lived').waitFor()
  assert.equal((await api('/api/tokens')).status(), 403)
  assert.equal((await api('/api/enroll-code', { method: 'POST', headers: { Origin: ORIGIN } })).status(), 403)
  assert.equal((await api('/api/files')).status(), 200)

  step('remembered session can add a second passkey on a new authenticator')
  await page.getByRole('button', { name: 'Sign out' }).click()
  await page.getByRole('button', { name: 'Sign in with passkey' }).waitFor()
  await page.getByText('Remember this device for 30 days (leave off').click()
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await page.getByRole('button', { name: 'Add passkey on this device' }).waitFor()
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: first.authenticatorId })
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authOptions })
  await page.getByRole('button', { name: 'Add passkey on this device' }).click()
  await page.waitForFunction(() => [...document.querySelector('drop-app').shadowRoot.querySelectorAll('data-table')].some((t) => t.rows?.length === 2 && t.rows[0]?.last_used_at !== undefined))

  console.log('e2e OK')
} finally {
  await browser?.close()
  server.kill()
  rmSync(dir, { recursive: true, force: true })
}
