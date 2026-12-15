import { LitElement, css, html, nothing } from 'lit'
import { customElement, query, state } from 'lit/decorators.js'
import '@f-ewald/components/page-header.js'
import '@f-ewald/components/comment-label.js'
import '@f-ewald/components/ui-button.js'
import '@f-ewald/components/ui-checkbox.js'
import '@f-ewald/components/ui-admonition.js'
import '@f-ewald/components/form-field.js'
import '@f-ewald/components/drop-zone.js'
import '@f-ewald/components/data-table.js'
import '@f-ewald/components/progress-bar.js'
import '@f-ewald/components/empty-state.js'
import '@f-ewald/components/relative-time.js'
import '@f-ewald/components/confirm-dialog.js'
import '@f-ewald/components/content-divider.js'
import '@f-ewald/components/status-pill.js'
import { notifyError, notifySuccess } from '@f-ewald/components/toast-notification.js'
import '@f-ewald/components/toast-notification.js'
import {
  api,
  ApiError,
  formatBytes,
  uploadFile,
  type FileList,
  type FileMeta,
  type Passkey,
  type SessionInfo,
} from './api'
import { createPasskey, passkeysSupported, usePasskey } from './webauthn'

interface Upload {
  id: number
  name: string
  progress: number
  error?: string
  done?: boolean
}

type Ceremony = { id: string; options: unknown }

/** A readable default name for a new passkey, e.g. "Safari on iPhone". */
function guessDeviceName(): string {
  const ua = navigator.userAgent
  const os = /iPhone|iPad/.test(ua) ? 'iPhone' : /Android/.test(ua) ? 'Android' : /Mac/.test(ua) ? 'Mac' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : 'device'
  const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser'
  return `${browser} on ${os}`
}

@customElement('drop-app')
export class DropApp extends LitElement {
  @state() private view: 'loading' | 'signed-out' | 'app' = 'loading'
  @state() private enrolled = true
  @state() private busy = false
  @state() private error = ''
  @state() private remember = false
  @state() private code = ''
  @state() private deviceName = guessDeviceName()

  @state() private list: FileList = { files: [], used: 0, quota: 0, max_file: 100 << 20 }
  @state() private passkeys: Passkey[] = []
  @state() private uploads: Upload[] = []
  @state() private enrollCode: { code: string; expires: number } | null = null
  @state() private toDelete: FileMeta | null = null
  @state() private deleting = false

  @query('drop-zone') private zone?: HTMLElement & { files: File[] }
  private nextUpload = 1
  private queue: Promise<void> = Promise.resolve()

  connectedCallback() {
    super.connectedCallback()
    this.refreshSession()
  }

  // ---- session ----

  private async refreshSession() {
    try {
      const s = await api<SessionInfo>('/api/session')
      this.enrolled = s.enrolled
      this.view = s.authenticated ? 'app' : 'signed-out'
      if (s.authenticated) await this.loadAll()
    } catch {
      this.view = 'signed-out'
      this.error = 'Could not reach the server.'
    }
  }

  private async loadAll() {
    try {
      const [list, passkeys] = await Promise.all([api<FileList>('/api/files'), api<Passkey[]>('/api/credentials')])
      this.list = list
      this.passkeys = passkeys
    } catch (e) {
      this.handleError(e)
    }
  }

  /** A 401 anywhere means the (short) session ended: fall back to sign-in. */
  private handleError(e: unknown, title = 'Something went wrong') {
    if (e instanceof ApiError && e.status === 401) {
      this.view = 'signed-out'
      this.error = 'Your session ended. Sign in again.'
      return
    }
    const msg = e instanceof Error ? e.message : String(e)
    notifyError(title, msg)
  }

  private async run(fn: () => Promise<void>) {
    this.busy = true
    this.error = ''
    try {
      await fn()
    } catch (e) {
      // The user dismissing the browser's passkey prompt isn't an error worth shouting about.
      if (e instanceof DOMException && e.name === 'NotAllowedError') this.error = 'Passkey prompt was cancelled or timed out.'
      else this.error = e instanceof Error ? e.message : String(e)
    } finally {
      this.busy = false
    }
  }

  private signIn() {
    return this.run(async () => {
      const c = await api<Ceremony>('/api/login/begin', { method: 'POST' })
      const credential = await usePasskey(c.options)
      await api(`/api/login/finish?id=${encodeURIComponent(c.id)}&remember=${this.remember ? 1 : 0}`, {
        method: 'POST',
        json: credential,
      })
      await this.refreshSession()
    })
  }

  private enroll() {
    return this.run(async () => {
      const c = await api<Ceremony>('/api/register/begin', { method: 'POST', json: { code: this.code } })
      const credential = await createPasskey(c.options)
      await api(
        `/api/register/finish?id=${encodeURIComponent(c.id)}&name=${encodeURIComponent(this.deviceName)}&remember=${this.remember ? 1 : 0}`,
        { method: 'POST', json: credential },
      )
      this.code = ''
      await this.refreshSession()
    })
  }

  private async addPasskey() {
    await this.run(async () => {
      const c = await api<Ceremony>('/api/register/begin', { method: 'POST' })
      const credential = await createPasskey(c.options)
      await api(`/api/register/finish?id=${encodeURIComponent(c.id)}&name=${encodeURIComponent(this.deviceName)}`, {
        method: 'POST',
        json: credential,
      })
      notifySuccess('Passkey added', this.deviceName)
      await this.loadAll()
    })
    if (this.error) {
      notifyError('Could not add passkey', this.error)
      this.error = ''
    }
  }

  private async makeEnrollCode() {
    try {
      const r = await api<{ code: string; expires_at: number }>('/api/enroll-code', { method: 'POST' })
      this.enrollCode = { code: r.code, expires: r.expires_at * 1000 }
    } catch (e) {
      this.handleError(e)
    }
  }

  private async removePasskey(p: Passkey) {
    try {
      await api(`/api/credentials/${p.id}`, { method: 'DELETE' })
      await this.loadAll()
    } catch (e) {
      this.handleError(e, 'Could not remove passkey')
    }
  }

  private async signOut() {
    await api('/api/logout', { method: 'POST' }).catch(() => undefined)
    this.view = 'signed-out'
    this.uploads = []
    this.enrollCode = null
  }

  // ---- files ----

  private onFiles(e: CustomEvent<{ files: File[] }>) {
    const files = [...e.detail.files]
    if (!files.length) return
    queueMicrotask(() => this.zone && (this.zone.files = [])) // the zone is just a picker; uploads show below
    for (const file of files) {
      const u: Upload = { id: this.nextUpload++, name: file.name, progress: 0 }
      this.uploads = [u, ...this.uploads]
      // One at a time: friendlier to slow links and to the server's quota check.
      this.queue = this.queue.then(() => this.send(file, u))
    }
  }

  private patch(u: Upload, change: Partial<Upload>) {
    this.uploads = this.uploads.map((x) => (x.id === u.id ? { ...x, ...change } : x))
  }

  private async send(file: File, u: Upload) {
    try {
      await uploadFile(file, (p) => this.patch(u, { progress: p }))
      this.patch(u, { progress: 1, done: true })
      await this.loadAll()
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) return this.handleError(e)
      this.patch(u, { error: e instanceof Error ? e.message : String(e) })
    }
  }

  private rejected(e: CustomEvent<{ rejected: { file: File; reason: string }[] }>) {
    for (const r of e.detail.rejected) notifyError(`Skipped ${r.file.name}`, String(r.reason))
  }

  private async confirmDelete() {
    if (!this.toDelete) return
    this.deleting = true
    try {
      await api(`/api/files/${this.toDelete.id}`, { method: 'DELETE' })
      this.toDelete = null
      await this.loadAll()
    } catch (e) {
      this.handleError(e, 'Could not delete')
    } finally {
      this.deleting = false
    }
  }

  // ---- rendering ----

  render() {
    if (this.view === 'loading') return html`<main><p class="muted">loading…</p></main>`
    return html`<main>${this.view === 'app' ? this.renderApp() : this.renderSignedOut()}</main>
      <toast-notification></toast-notification>`
  }

  private renderSignedOut() {
    if (!passkeysSupported()) {
      return html`<page-header heading="drop"></page-header>
        <ui-admonition variant="danger">This browser does not support passkeys.</ui-admonition>`
    }
    return html`
      <page-header heading="drop" description="Private file drop. Sign in with a passkey."></page-header>
      ${this.error ? html`<ui-admonition variant="danger">${this.error}</ui-admonition>` : nothing}
      <section class="panel">
        ${this.enrolled
          ? html`
              <comment-label>sign_in</comment-label>
              <p class="muted">
                On a public computer, choose “use a phone or tablet” in the passkey prompt and approve it on your own device.
              </p>
              <ui-checkbox
                label="Remember this device for 30 days (leave off on shared computers)"
                .checked=${this.remember}
                @change=${(e: CustomEvent<{ checked: boolean }>) => (this.remember = e.detail.checked)}
              ></ui-checkbox>
              <div class="row">
                <ui-button variant="primary" ?busy=${this.busy} @click=${() => this.signIn()}>Sign in with passkey</ui-button>
              </div>
              <content-divider label="or"></content-divider>
            `
          : html`<ui-admonition variant="info">
              No passkey exists yet. On the server run <code>docker compose exec drop /drop enroll</code> and enter the code below.
            </ui-admonition>`}
        <comment-label>enroll_this_device</comment-label>
        <form
          class="stack"
          @submit=${(e: Event) => {
            e.preventDefault()
            this.enroll()
          }}
        >
          <form-field label="Enrollment code" hint="From the host command or another signed-in device.">
            <input
              class="input"
              autocomplete="off"
              autocapitalize="characters"
              spellcheck="false"
              placeholder="XXXXX-XXXXX"
              .value=${this.code}
              @input=${(e: InputEvent) => (this.code = (e.target as HTMLInputElement).value)}
            />
          </form-field>
          <form-field label="Name for this passkey">
            <input class="input" .value=${this.deviceName} @input=${(e: InputEvent) => (this.deviceName = (e.target as HTMLInputElement).value)} />
          </form-field>
          <div class="row">
            <ui-button variant="secondary" type="submit" ?busy=${this.busy} ?disabled=${!this.code.trim()}>Enroll</ui-button>
          </div>
        </form>
      </section>
    `
  }

  private renderApp() {
    const { used, quota, max_file } = this.list
    return html`
      <page-header heading="drop" description="Uploads are private to your passkeys.">
        <ui-button slot="actions" variant="secondary" @click=${() => this.signOut()}>Sign out</ui-button>
      </page-header>

      <section class="panel">
        <comment-label>upload</comment-label>
        <drop-zone
          multiple
          max-size=${max_file}
          label="Drag and drop files here"
          hint=${`Images, PDFs, documents, media. Up to ${formatBytes(max_file)} each.`}
          @change=${(e: CustomEvent<{ files: File[] }>) => this.onFiles(e)}
          @files-reject=${(e: CustomEvent) => this.rejected(e)}
        ></drop-zone>
        ${this.uploads.map(
          (u) => html`<div class="upload">
            <span class="name">${u.name}</span>
            ${u.error
              ? html`<status-pill color="danger" label=${u.error}></status-pill>`
              : html`<progress-bar value=${Math.round(u.progress * 100)} max="100" label=${u.done ? 'done' : `${Math.round(u.progress * 100)}%`}></progress-bar>`}
          </div>`,
        )}
      </section>

      <section class="panel">
        <comment-label>files</comment-label>
        ${quota
          ? html`<progress-bar value=${used} max=${quota} label=${`${formatBytes(used)} of ${formatBytes(quota)} used`}></progress-bar>`
          : nothing}
        ${this.list.files.length
          ? html`<div class="scroll">${this.renderFiles()}</div>`
          : html`<empty-state heading="Nothing here yet" description="Dropped files show up here."></empty-state>`}
      </section>

      <section class="panel">
        <comment-label>passkeys</comment-label>
        <div class="scroll">${this.renderPasskeys()}</div>
        <div class="stack">
          <form-field label="Name for a new passkey">
            <input class="input" .value=${this.deviceName} @input=${(e: InputEvent) => (this.deviceName = (e.target as HTMLInputElement).value)} />
          </form-field>
          <div class="row">
            <ui-button variant="secondary" ?busy=${this.busy} @click=${() => this.addPasskey()}>Add passkey on this device</ui-button>
            <ui-button variant="secondary" @click=${() => this.makeEnrollCode()}>Code for another device</ui-button>
          </div>
          ${this.enrollCode
            ? html`<ui-admonition variant="info">
                Enter <strong class="code">${this.enrollCode.code}</strong> on the new device. Single use, expires
                <relative-time datetime=${new Date(this.enrollCode.expires).toISOString()}></relative-time>.
              </ui-admonition>`
            : nothing}
        </div>
      </section>

      <confirm-dialog
        ?open=${!!this.toDelete}
        ?busy=${this.deleting}
        confirm-label="Delete"
        @confirm=${() => this.confirmDelete()}
        @cancel=${() => (this.toDelete = null)}
      >
        Delete <strong>${this.toDelete?.name}</strong>? This can't be undone.
      </confirm-dialog>
    `
  }

  private fileCell = (r: FileMeta, key: string) => {
    switch (key) {
      case 'name':
        return r.inline
          ? html`<a class="link" href=${`/api/files/${r.id}`} target="_blank" rel="noopener">${r.name}</a>`
          : r.name
      case 'size':
        return formatBytes(r.size)
      case 'uploaded_at':
        return html`<relative-time datetime=${new Date(r.uploaded_at * 1000).toISOString()}></relative-time>`
      default:
        return html`<span class="row">
          <ui-button size="sm" variant="secondary" href=${`/api/files/${r.id}?download=1`}>Download</ui-button>
          <ui-button size="sm" variant="danger" @click=${() => (this.toDelete = r)}>Delete</ui-button>
        </span>`
    }
  }

  private renderFiles() {
    return html`<data-table
      .columns=${[
        { key: 'name', label: 'Name' },
        { key: 'size', label: 'Size', align: 'end' },
        { key: 'uploaded_at', label: 'Uploaded' },
        { key: 'actions', label: '' },
      ]}
      .rows=${this.list.files}
      .rowKey=${(r: FileMeta) => r.id}
      .renderCell=${this.fileCell}
    ></data-table>`
  }

  private passkeyCell = (r: Passkey, key: string) => {
    const when = (s: number) =>
      s ? html`<relative-time datetime=${new Date(s * 1000).toISOString()}></relative-time>` : 'never'
    switch (key) {
      case 'name':
        return r.name
      case 'created_at':
        return when(r.created_at)
      case 'last_used_at':
        return when(r.last_used_at)
      default:
        return this.passkeys.length > 1
          ? html`<ui-button size="sm" variant="secondary" @click=${() => this.removePasskey(r)}>Remove</ui-button>`
          : nothing
    }
  }

  private renderPasskeys() {
    return html`<data-table
      .columns=${[
        { key: 'name', label: 'Passkey' },
        { key: 'created_at', label: 'Added' },
        { key: 'last_used_at', label: 'Last used' },
        { key: 'actions', label: '' },
      ]}
      .rows=${this.passkeys}
      .rowKey=${(r: Passkey) => r.id}
      .renderCell=${this.passkeyCell}
    ></data-table>`
  }

  static styles = css`
    :host {
      display: block;
    }
    main {
      max-width: 52rem;
      margin: 0 auto;
      padding: 2rem 1rem 4rem;
      display: flex;
      flex-direction: column;
      gap: 1.5rem;
    }
    .panel {
      background: var(--ui-surface, #fff);
      border: var(--ui-border-width, 1px) solid var(--ui-border, #999);
      border-radius: var(--ui-radius, 0);
      padding: 1rem;
      display: flex;
      flex-direction: column;
      gap: 1rem;
      min-width: 0;
    }
    .stack {
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }
    .row {
      display: flex;
      gap: 0.5rem;
      flex-wrap: wrap;
      align-items: center;
    }
    .scroll {
      overflow-x: auto;
    }
    .muted {
      color: var(--ui-text-muted, #686763);
      font-size: var(--ui-font-size-sm, 0.875rem);
      margin: 0;
    }
    .input {
      width: 100%;
      height: 2rem;
      box-sizing: border-box;
      padding: 0 0.5rem;
      font: inherit;
      font-size: var(--ui-font-size-sm, 0.875rem);
      color: var(--ui-text, #17160f);
      background: var(--ui-surface, #fff);
      border: var(--ui-border-width, 1px) solid var(--ui-border, #999);
      border-radius: var(--ui-radius-sm, 0);
    }
    .input:focus-visible {
      outline: 2px solid var(--ui-primary, #2f3bff);
      outline-offset: 1px;
    }
    .upload {
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(8rem, 14rem);
      gap: 0.75rem;
      align-items: center;
      font-size: var(--ui-font-size-sm, 0.875rem);
    }
    .name {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .link {
      color: var(--ui-primary, #2f3bff);
    }
    .code {
      font-variant-numeric: tabular-nums;
      letter-spacing: 0.1em;
      user-select: all;
    }
    code {
      font-family: inherit;
      background: var(--ui-surface-muted, #f0f0f0);
      padding: 0 0.25rem;
    }
  `
}
