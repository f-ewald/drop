// End-to-end check of the real passkey ceremonies, using Chrome's virtual
// authenticator against a freshly built server. Run: `node e2e/run.mjs` (needs Chrome, Go, and `npm ci` + `npm run build` in web/).
import { chromium } from '../web/node_modules/playwright-core/index.mjs'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'

const PORT = 18080
const ORIGIN = `http://localhost:${PORT}`
const dir = mkdtempSync(join(tmpdir(), 'drop-e2e-'))
const env = { ...process.env, DROP_ADDR: `:${PORT}`, DROP_ORIGIN: ORIGIN, DROP_DATA: join(dir, 'data'), DROP_PUBLIC_DIR: join(dir, 'pub') }
const bin = join(dir, 'drop')
execFileSync('go', ['build', '-o', bin, '.'], { stdio: 'inherit' })

const server = spawn(bin, [], { env, stdio: ['ignore', 'inherit', 'inherit'] })
const shots = process.env.E2E_SHOTS
let browser
try {
  for (let i = 0; i < 50; i++) {
    if (await fetch(`${ORIGIN}/healthz`).then((r) => r.ok, () => false)) break
    await new Promise((r) => setTimeout(r, 100))
  }
  const out = execFileSync(bin, ['enroll'], { env }).toString()
  const code = out.match(/Enrollment code: (\S+)/)[1]

  browser = await chromium.launch({ channel: 'chrome' })
  const ctx = await browser.newContext({ viewport: { width: 900, height: 900 } })
  const page = await ctx.newPage()
  const cdp = await ctx.newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const authOptions = { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true }
  const first = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authOptions })
  page.on('pageerror', (e) => { throw e })

  // Private API is closed before sign-in.
  assert.equal((await page.request.get(`${ORIGIN}/api/files`)).status(), 401)

  await page.goto(ORIGIN)
  await page.getByText('No passkey exists yet').waitFor()
  if (shots) await page.screenshot({ path: `${shots}/1-enroll.png` })

  // A wrong code is refused; the right one enrolls and signs in.
  await page.locator('input.input').first().fill('AAAAA-AAAAA')
  await page.getByRole('button', { name: 'Enroll' }).click()
  await page.getByText('invalid or expired').waitFor()
  await page.locator('input.input').first().fill(code)
  await page.getByRole('button', { name: 'Enroll' }).click()
  await page.getByText('Uploads are private to your passkeys.').waitFor()

  // Code is single use.
  const reuse = await fetch(`${ORIGIN}/api/register/begin`, { method: 'POST', body: JSON.stringify({ code }), headers: { Origin: ORIGIN, 'Content-Type': 'application/json' } })
  assert.equal(reuse.status, 403)

  // Upload through the real drop-zone.
  writeFileSync(join(dir, 'hello.txt'), 'hello drop')
  await page.locator('drop-zone input[type=file]').setInputFiles(join(dir, 'hello.txt'))
  await page.getByText('hello.txt').first().waitFor()
  await page.getByText('Download').waitFor()
  const list = await (await page.request.get(`${ORIGIN}/api/files`)).json()
  assert.equal(list.files.length, 1)
  const dl = await page.request.get(`${ORIGIN}/api/files/${list.files[0].id}`)
  assert.equal(await dl.text(), 'hello drop')
  assert.equal(dl.headers()['x-content-type-options'], 'nosniff')

  // A disallowed type is refused with a visible reason.
  writeFileSync(join(dir, 'x.html'), '<script>alert(1)</script>')
  await page.locator('drop-zone input[type=file]').setInputFiles(join(dir, 'x.html'))
  await page.getByText('file type not allowed').first().waitFor()
  if (shots) await page.screenshot({ path: `${shots}/2-app.png`, fullPage: true })

  // Sign out closes the API; signing back in with the passkey (no username) works.
  await page.getByRole('button', { name: 'Sign out' }).click()
  await page.getByText('Sign in with passkey').waitFor()
  assert.equal((await page.request.get(`${ORIGIN}/api/files`)).status(), 401)
  if (shots) await page.screenshot({ path: `${shots}/3-signin.png` })
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await page.getByText('hello.txt').first().waitFor()

  // A second passkey can be added from the session, on a different authenticator.
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: first.authenticatorId })
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authOptions })
  await page.getByRole('button', { name: 'Add passkey on this device' }).click()
  await page.getByText('Last used').waitFor()
  await page.waitForFunction(() => document.querySelector('drop-app').shadowRoot.querySelectorAll('data-table')[1]?.rows.length === 2)

  console.log('e2e OK')
} finally {
  await browser?.close()
  server.kill()
  rmSync(dir, { recursive: true, force: true })
}
