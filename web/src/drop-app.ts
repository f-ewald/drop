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
import '@f-ewald/components/modal-dialog.js'
import '@f-ewald/components/content-divider.js'
import '@f-ewald/components/status-pill.js'
import '@f-ewald/components/search-field.js'
import '@f-ewald/components/radio-pills.js'
import '@f-ewald/components/dropdown-button.js'
import '@f-ewald/components/copy-link-button.js'
import '@f-ewald/components/blur-background.js'
import '@f-ewald/components/icon-button.js'
import '@f-ewald/components/stl-viewer.js'
import { iconCube, iconDocument, iconEye, iconPhoto } from '@f-ewald/components/icons.js'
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
  type Share,
  type Token,
  type UploadLink,
} from './api'
import { createPasskey, passkeysSupported, usePasskey } from './webauthn'

/** The favicon, inline so the arrow can fall through on hover. */
const logo = html`<svg class="logo" viewBox="0 0 16 16" aria-hidden="true">
  <rect width="16" height="16" fill="#2f3bff" />
  <path class="arrow" d="M8 3v7M5 7l3 3 3-3" stroke="white" stroke-width="1.5" fill="none" />
  <path class="line" d="M4 13h8" stroke="white" stroke-width="1.5" fill="none" />
</svg>`

interface Upload {
  id: number
  name: string
  progress: number
  error?: string
  done?: boolean
}

type Ceremony = { id: string; options: unknown }

const NO_FOLDER = '\u0000none'

/** Types the server can thumbnail; other images get a placeholder. */
const THUMB_TYPES = new Set(['image/jpeg', 'image/png', 'image/gif'])
const ext = (name: string) => name.slice(name.lastIndexOf('.') + 1).toLowerCase()
const isStl = (f: FileMeta) => ext(f.name) === 'stl'
// Cells render inside data-table's shadow DOM, where this component's styles don't reach: style them inline.
const THUMB_STYLE =
  'display:flex;align-items:center;justify-content:center;width:3rem;height:3rem;object-fit:cover;background:var(--ui-surface-muted,#f0f0f0);color:var(--ui-text-muted,#686763)'
const isImage = (f: FileMeta) => f.content_type.startsWith('image/') || ['heic', 'heif', 'avif'].includes(ext(f.name))

const EXPIRY_OPTIONS = [
  { value: '1', label: '1 hour' },
  { value: '24', label: '1 day' },
  { value: '168', label: '7 days' },
  { value: '720', label: '30 days' },
]

/** A readable default name for a new passkey, e.g. "Safari on iPhone". */
function guessDeviceName(): string {
  const ua = navigator.userAgent
  const os = /iPhone|iPad/.test(ua) ? 'iPhone' : /Android/.test(ua) ? 'Android' : /Mac/.test(ua) ? 'Mac' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : 'device'
  const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser'
  return `${browser} on ${os}`
}

const iso = (unixSeconds: number) => new Date(unixSeconds * 1000).toISOString()

@customElement('drop-app')
export class DropApp extends LitElement {
  @state() private view: 'loading' | 'signed-out' | 'app' = 'loading'
  @state() private enrolled = true
  @state() private trusted = false
  @state() private busy = false
  @state() private error = ''
  @state() private remember = false
  @state() private enrollRemember = true
  @state() private showEnroll = false
  @state() private code = ''
  @state() private deviceName = guessDeviceName()

  @state() private list: FileList = { files: [], used: 0, quota: 0, max_file: 100 << 20 }
  @state() private passkeys: Passkey[] = []
  @state() private shares: Share[] = []
  @state() private tokens: Token[] = []
  @state() private uploadLinks: UploadLink[] = []
  @state() private ulOpen = false
  @state() private ulHours = '24'
  @state() private ulMax = '25'
  @state() private ulFolder = ''
  @state() private ulNote = ''
  @state() private ulResult: { url: string; expires: number } | null = null
  @state() private uploads: Upload[] = []
  @state() private uploadFolder = ''
  @state() private search = ''
  @state() private folderFilter = ''

  @state() private enrollCode: { code: string; expires: number } | null = null
  @state() private toDelete: FileMeta | null = null
  @state() private deleting = false
  @state() private shareFor: FileMeta | null = null
  @state() private shareHours = '24'
  @state() private shareMax = ''
  @state() private shareResult: { url: string; expires: number; max: number } | null = null
  @state() private moveFor: FileMeta | null = null
  @state() private moveTo = ''
  @state() private renameFor: FileMeta | null = null
  @state() private renameTo = ''
  @state() private previewFor: FileMeta | null = null
  @state() private noThumb = new Set<string>()
  @state() private tokenName = ''
  @state() private newToken: { name: string; token: string } | null = null

  @query('drop-zone') private zone?: HTMLElement & { files: File[] }
  private nextUpload = 1
  private queue: Promise<void> = Promise.resolve()

  connectedCallback() {
    super.connectedCallback()
    document.addEventListener('paste', this.onPaste)
    this.refreshSession()
  }

  disconnectedCallback() {
    document.removeEventListener('paste', this.onPaste)
    super.disconnectedCallback()
  }

  // ---- session ----

  private async refreshSession() {
    try {
      const s = await api<SessionInfo>('/api/session')
      this.enrolled = s.enrolled
      this.trusted = s.trusted
      this.view = s.authenticated ? 'app' : 'signed-out'
      if (s.authenticated) await this.loadAll()
    } catch {
      this.view = 'signed-out'
      this.error = 'Could not reach the server.'
    }
  }

  private async loadAll() {
    try {
      const [list, passkeys, shares, uploadLinks] = await Promise.all([
        api<FileList>('/api/files'),
        api<Passkey[]>('/api/credentials'),
        api<Share[]>('/api/shares'),
        api<UploadLink[]>('/api/upload-links'),
      ])
      this.list = list
      this.passkeys = passkeys
      this.shares = shares
      this.uploadLinks = uploadLinks
      if (this.trusted) this.tokens = await api<Token[]>('/api/tokens')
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
    notifyError(title, e instanceof Error ? e.message : String(e))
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
        `/api/register/finish?id=${encodeURIComponent(c.id)}&name=${encodeURIComponent(this.deviceName)}&remember=${this.enrollRemember ? 1 : 0}`,
        { method: 'POST', json: credential },
      )
      this.code = ''
      this.showEnroll = false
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

  private async createToken() {
    try {
      const r = await api<{ name: string; token: string }>('/api/tokens', { method: 'POST', json: { name: this.tokenName } })
      this.newToken = r
      this.tokenName = ''
      await this.loadAll()
    } catch (e) {
      this.handleError(e, 'Could not create token')
    }
  }

  private async revokeToken(t: Token) {
    try {
      await api(`/api/tokens/${t.id}`, { method: 'DELETE' })
      await this.loadAll()
    } catch (e) {
      this.handleError(e, 'Could not revoke token')
    }
  }

  private async signOut() {
    await api('/api/logout', { method: 'POST' }).catch(() => undefined)
    this.view = 'signed-out'
    this.uploads = []
    this.enrollCode = null
    this.newToken = null
    this.shareResult = null
    this.ulResult = null
    this.trusted = false
  }

  // ---- uploads ----

  private onFiles(e: CustomEvent<{ files: File[] }>) {
    const files = [...e.detail.files]
    if (!files.length) return
    queueMicrotask(() => this.zone && (this.zone.files = [])) // the zone is just a picker; uploads show below
    this.enqueue(files)
  }

  private enqueue(files: File[]) {
    const folder = this.uploadFolder.trim()
    for (const file of files) {
      const u: Upload = { id: this.nextUpload++, name: file.name, progress: 0 }
      this.uploads = [u, ...this.uploads].slice(0, 8)
      // One at a time: friendlier to slow links and to the server's quota check.
      this.queue = this.queue.then(() => this.send(file, folder, u))
    }
  }

  /** Paste an image or some text anywhere on the page to upload it. */
  private onPaste = (e: ClipboardEvent) => {
    if (this.view !== 'app') return
    const target = e.composedPath()[0]
    if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) return
    const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19)
    let files = [...(e.clipboardData?.files ?? [])]
    if (files.length) {
      files = files.map((f, i) => {
        const ext = f.name.includes('.') ? f.name.slice(f.name.lastIndexOf('.')) : `.${f.type.split('/')[1] || 'png'}`
        // Clipboard images are all called "image.png"; give them distinct, sortable names.
        return /^image\.\w+$/.test(f.name) ? new File([f], `pasted-${stamp}${files.length > 1 ? `-${i + 1}` : ''}${ext}`, { type: f.type }) : f
      })
    } else {
      const text = e.clipboardData?.getData('text/plain') ?? ''
      if (!text.trim()) return
      files = [new File([text], `paste-${stamp}.txt`, { type: 'text/plain' })]
    }
    e.preventDefault()
    this.enqueue(files)
  }

  private patch(u: Upload, change: Partial<Upload>) {
    this.uploads = this.uploads.map((x) => (x.id === u.id ? { ...x, ...change } : x))
  }

  private async send(file: File, folder: string, u: Upload) {
    try {
      const m = await uploadFile(file, folder, (p) => this.patch(u, { progress: p }))
      this.patch(u, { progress: 1, done: true })
      setTimeout(() => (this.uploads = this.uploads.filter((x) => x.id !== u.id)), 5000)
      await this.loadAll()
      this.flash(m.id)
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) return this.handleError(e)
      this.patch(u, { error: e instanceof Error ? e.message : String(e) })
    }
  }

  /** Fades a yellow background out of a just-uploaded file's row. */
  private async flash(id: string) {
    await this.updateComplete
    const table = this.renderRoot.querySelector<LitElement>('data-table.files')
    await table?.updateComplete
    const i = this.visibleFiles.findIndex((f) => f.id === id)
    // shortcut: reaches into data-table's shadow DOM; switch to a row part/class hook if the component gains one.
    const row = i < 0 ? undefined : table?.shadowRoot?.querySelectorAll('tbody tr')[i]
    row?.animate([{ backgroundColor: 'rgb(255 221 0 / 0.5)' }, { backgroundColor: 'transparent' }], { duration: 3000, easing: 'ease-in' })
  }

  private rejected(e: CustomEvent<{ rejected: { file: File; reason: string }[] }>) {
    for (const r of e.detail.rejected) notifyError(`Skipped ${r.file.name}`, String(r.reason))
  }

  // ---- file actions ----

  private publicUrl(f: FileMeta) {
    return `${location.origin}/p/f/${f.id}/${encodeURIComponent(f.name)}`
  }

  private async copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text)
      notifySuccess('Copied', what)
    } catch {
      notifyError('Could not copy', 'Select and copy it manually.')
    }
  }

  private async setPublished(f: FileMeta, published: boolean) {
    try {
      await api(`/api/files/${f.id}`, { method: 'PATCH', json: { published } })
      await this.loadAll()
      if (published) await this.copy(this.publicUrl({ ...f, published }), 'Public link copied. Anyone with it can open this file.')
      else notifySuccess('Unpublished', f.name)
    } catch (e) {
      this.handleError(e, published ? 'Could not publish' : 'Could not unpublish')
    }
  }

  private async confirmMove() {
    if (!this.moveFor) return
    try {
      await api(`/api/files/${this.moveFor.id}`, { method: 'PATCH', json: { folder: this.moveTo } })
      this.moveFor = null
      await this.loadAll()
    } catch (e) {
      this.handleError(e, 'Could not move')
    }
  }

  private async confirmRename() {
    if (!this.renameFor) return
    try {
      await api(`/api/files/${this.renameFor.id}`, { method: 'PATCH', json: { name: this.renameTo } })
      this.renameFor = null
      await this.loadAll()
    } catch (e) {
      this.handleError(e, 'Could not rename')
    }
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

  private openShare(f: FileMeta) {
    this.shareFor = f
    this.shareResult = null
    this.shareHours = '24'
    this.shareMax = ''
  }

  private async createShare() {
    if (!this.shareFor) return
    const max = this.shareMax.trim() === '' ? 0 : Number(this.shareMax)
    if (!Number.isInteger(max) || max < 0) {
      notifyError('Invalid download limit', 'Use a whole number, or leave it empty for unlimited.')
      return
    }
    try {
      const r = await api<{ share: Share; path: string }>(`/api/files/${this.shareFor.id}/shares`, {
        method: 'POST',
        json: { hours: Number(this.shareHours), max_downloads: max },
      })
      this.shareResult = { url: location.origin + r.path, expires: r.share.expires_at, max: r.share.max_downloads }
      await this.loadAll()
    } catch (e) {
      this.handleError(e, 'Could not create link')
    }
  }

  private openUploadLink() {
    this.ulOpen = true
    this.ulResult = null
    this.ulHours = '24'
    this.ulNote = ''
  }

  private async createUploadLink() {
    const mb = Math.min(Number(this.ulMax) || 0, Math.floor(this.list.max_file / (1 << 20)))
    if (!Number.isInteger(mb) || mb < 1) {
      notifyError('Invalid size limit', 'Use a whole number of megabytes, at least 1.')
      return
    }
    try {
      const r = await api<{ link: UploadLink; path: string }>('/api/upload-links', {
        method: 'POST',
        json: { hours: Number(this.ulHours), max_mb: mb, folder: this.ulFolder, note: this.ulNote },
      })
      this.ulResult = { url: location.origin + r.path, expires: r.link.expires_at }
      await this.loadAll()
    } catch (e) {
      this.handleError(e, 'Could not create upload link')
    }
  }

  private async revokeUploadLink(l: UploadLink) {
    try {
      await api(`/api/upload-links/${l.id}`, { method: 'DELETE' })
      await this.loadAll()
    } catch (e) {
      this.handleError(e, 'Could not revoke upload link')
    }
  }

  private async revokeShare(s: Share) {
    try {
      await api(`/api/shares/${s.id}`, { method: 'DELETE' })
      await this.loadAll()
    } catch (e) {
      this.handleError(e, 'Could not revoke link')
    }
  }

  private onRowAction(f: FileMeta, value: string) {
    switch (value) {
      case 'share':
        return this.openShare(f)
      case 'publish':
        return this.setPublished(f, true)
      case 'unpublish':
        return this.setPublished(f, false)
      case 'copy-public':
        return this.copy(this.publicUrl(f), 'Public link')
      case 'rename':
        this.renameTo = f.name
        this.renameFor = f
        return
      case 'move':
        this.moveTo = f.folder
        this.moveFor = f
        return
      case 'delete':
        this.toDelete = f
    }
  }

  // ---- derived ----

  private get folders(): string[] {
    return [...new Set(this.list.files.map((f) => f.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b))
  }

  /** Search and folder filtering run entirely in the browser. */
  private get visibleFiles(): FileMeta[] {
    const q = this.search.trim().toLowerCase()
    return this.list.files.filter((f) => {
      if (this.folderFilter === NO_FOLDER ? f.folder !== '' : this.folderFilter && f.folder !== this.folderFilter) return false
      return !q || f.name.toLowerCase().includes(q) || f.folder.toLowerCase().includes(q)
    })
  }

  // ---- rendering ----

  render() {
    if (this.view === 'loading') return html`<main><p class="muted">loading…</p></main>`
    return html`<div class="bg"><blur-background contained></blur-background></div>
      <main>${this.view === 'app' ? this.renderApp() : this.renderSignedOut()}</main>
      <toast-notification></toast-notification>`
  }

  private renderSignedOut() {
    if (!passkeysSupported()) {
      return html`<div class="brand">${logo}<page-header heading="drop"></page-header></div>
        <ui-admonition variant="danger">This browser does not support passkeys.</ui-admonition>`
    }
    // Once a passkey exists, enrolling is rare: keep it out of the way behind a link.
    const showForm = !this.enrolled || this.showEnroll
    return html`
      <div class="brand">${logo}<page-header heading="drop" description="Private and secure file sharing"></page-header></div>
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
            `
          : html`<ui-admonition variant="info">
              No passkey exists yet. On the server run <code>docker compose exec drop /drop enroll</code> and enter the code below.
            </ui-admonition>`}
        ${this.enrolled && !this.showEnroll
          ? html`<button class="textlink" @click=${() => (this.showEnroll = true)}>Enroll a new device</button>`
          : nothing}
        ${showForm
          ? html`
              ${this.enrolled ? html`<content-divider label="enroll a new device"></content-divider>` : html`<comment-label>enroll_this_device</comment-label>`}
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
                <ui-checkbox
                  label="Remember this device for 30 days"
                  .checked=${this.enrollRemember}
                  @change=${(e: CustomEvent<{ checked: boolean }>) => (this.enrollRemember = e.detail.checked)}
                ></ui-checkbox>
                <div class="row">
                  <ui-button variant="secondary" type="submit" ?busy=${this.busy} ?disabled=${!this.code.trim()}>Enroll</ui-button>
                  ${this.enrolled ? html`<button type="button" class="textlink" @click=${() => (this.showEnroll = false)}>Cancel</button>` : nothing}
                </div>
              </form>
            `
          : nothing}
      </section>
    `
  }

  private renderApp() {
    const { used, quota, max_file } = this.list
    const visible = this.visibleFiles
    return html`
      <div class="brand">${logo}<page-header heading="drop" description="Uploads are private to your login.">
        <ui-button slot="actions" variant="secondary" @click=${() => this.signOut()}>Sign out</ui-button>
      </page-header></div>

      <section class="panel">
        <comment-label>upload</comment-label>
        <drop-zone
          multiple
          max-size=${max_file}
          label="Drag and drop files here"
          hint=${`Images, PDFs, documents, media. Up to ${formatBytes(max_file)} each. You can also paste an image or text anywhere on this page.`}
          @change=${(e: CustomEvent<{ files: File[] }>) => this.onFiles(e)}
          @files-reject=${(e: CustomEvent) => this.rejected(e)}
        ></drop-zone>
        <form-field label="Upload into folder" hint="Optional. Leave empty for no folder.">
          <input
            class="input"
            list="folders"
            placeholder="No folder"
            .value=${this.uploadFolder}
            @input=${(e: InputEvent) => (this.uploadFolder = (e.target as HTMLInputElement).value)}
          />
        </form-field>
        <datalist id="folders">${this.folders.map((f) => html`<option value=${f}></option>`)}</datalist>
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
          ? html`
              <search-field
                placeholder="Search names and folders…"
                label="Search files"
                .value=${this.search}
                @input=${(e: CustomEvent<{ value: string }>) => (this.search = e.detail.value)}
              ></search-field>
              ${this.renderFolderPills()}
              ${visible.length
                ? html`<div class="files-scroll">${this.renderFiles(visible)}</div>`
                : html`<empty-state size="sm" heading="No matches" description="Try a different search or folder."></empty-state>`}
            `
          : html`<empty-state heading="Nothing here yet" description="Dropped files show up here."></empty-state>`}
      </section>

      ${this.shares.length
        ? html`<section class="panel">
            <comment-label>share_links</comment-label>
            <div class="scroll">${this.renderShares()}</div>
          </section>`
        : nothing}

      <section class="panel">
        <comment-label>upload_links</comment-label>
        <p class="muted">
          Let someone without a login send you one file. The link works once, expires, and can't show them anything.
        </p>
        ${this.uploadLinks.length ? html`<div class="scroll">${this.renderUploadLinks()}</div>` : nothing}
        <div class="row"><ui-button variant="secondary" @click=${() => this.openUploadLink()}>New upload link</ui-button></div>
      </section>

      <section class="panel">
        <comment-label>access</comment-label>
        ${this.trusted ? this.renderAccess() : this.renderUntrusted()}
      </section>

      ${this.renderDialogs()}
    `
  }

  private renderFolderPills() {
    const folders = this.folders
    if (!folders.length) return nothing
    const count = (pred: (f: FileMeta) => boolean) => this.list.files.filter(pred).length
    const options = [
      { value: '', label: `All (${this.list.files.length})` },
      ...(count((f) => !f.folder) ? [{ value: NO_FOLDER, label: `No folder (${count((f) => !f.folder)})` }] : []),
      ...folders.map((name) => ({ value: name, label: `${name} (${count((f) => f.folder === name)})` })),
    ]
    return html`<radio-pills
      .options=${options}
      .value=${this.folderFilter}
      @change=${(e: CustomEvent<{ value: string }>) => (this.folderFilter = e.detail.value)}
    ></radio-pills>`
  }

  private sharesFor(f: FileMeta) {
    return this.shares.filter((s) => s.file_id === f.id).length
  }

  private fileCell = (r: FileMeta, key: string) => {
    switch (key) {
      case 'thumb':
        return THUMB_TYPES.has(r.content_type) && !this.noThumb.has(r.id)
          ? html`<img
              style=${THUMB_STYLE}
              src=${`/api/files/${r.id}/thumb`}
              alt=""
              loading="lazy"
              @error=${() => (this.noThumb = new Set(this.noThumb).add(r.id))}
            />`
          : html`<span style=${THUMB_STYLE}>${isStl(r) ? iconCube(20) : isImage(r) ? iconPhoto(20) : iconDocument(20)}</span>`
      case 'name':
        return r.inline
          ? html`<a class="link" href=${`/api/files/${r.id}`} target="_blank" rel="noopener">${r.name}</a>`
          : r.name
      case 'folder':
        return r.folder || html`<span class="muted">—</span>`
      case 'size':
        return formatBytes(r.size)
      case 'uploaded_at':
        return html`<relative-time datetime=${iso(r.uploaded_at)}></relative-time>`
      case 'status': {
        const links = this.sharesFor(r)
        return html`<span class="row">
          ${r.published ? html`<status-pill color="info" label="public"></status-pill>` : nothing}
          ${links ? html`<status-pill color="neutral" label=${`${links} link${links > 1 ? 's' : ''}`}></status-pill>` : nothing}
        </span>`
      }
      default:
        return html`<span style="display:flex;align-items:center;gap:0.5rem">
          ${isStl(r) ? html`<icon-button label="Preview" .icon=${iconEye(18)} @click=${() => (this.previewFor = r)}></icon-button>` : nothing}
          <ui-button size="sm" variant="secondary" href=${`/api/files/${r.id}?download=1`}>Download</ui-button>
          <dropdown-button
            size="sm"
            label="More"
            .options=${[
              { value: 'share', label: 'Share link…' },
              r.published ? { value: 'unpublish', label: 'Unpublish' } : { value: 'publish', label: 'Publish (public link)' },
              ...(r.published ? [{ value: 'copy-public', label: 'Copy public link' }] : []),
              { value: 'rename', label: 'Rename…' },
              { value: 'move', label: 'Move to folder…' },
              { value: 'delete', label: 'Delete', danger: true },
            ]}
            @select=${(e: CustomEvent<{ value: string }>) => this.onRowAction(r, e.detail.value)}
          ></dropdown-button>
        </span>`
    }
  }

  private renderFiles(rows: FileMeta[]) {
    return html`<data-table
      class="files"
      .columns=${[
        { key: 'thumb', label: '' },
        { key: 'name', label: 'Name' },
        { key: 'folder', label: 'Folder' },
        { key: 'size', label: 'Size', align: 'end' },
        { key: 'uploaded_at', label: 'Uploaded' },
        { key: 'status', label: '' },
        { key: 'actions', label: '' },
      ]}
      .rows=${rows}
      .rowKey=${(r: FileMeta) => r.id}
      .renderCell=${this.fileCell}
    ></data-table>`
  }

  private shareCell = (r: Share, key: string) => {
    switch (key) {
      case 'file_name':
        return r.file_name
      case 'expires_at':
        return html`<relative-time datetime=${iso(r.expires_at)}></relative-time>`
      case 'downloads':
        return r.max_downloads ? `${r.downloads} / ${r.max_downloads}` : `${r.downloads} / ∞`
      default:
        return html`<ui-button size="sm" variant="secondary" @click=${() => this.revokeShare(r)}>Revoke</ui-button>`
    }
  }

  private renderShares() {
    return html`<data-table
      .columns=${[
        { key: 'file_name', label: 'File' },
        { key: 'expires_at', label: 'Expires' },
        { key: 'downloads', label: 'Downloads', align: 'end' },
        { key: 'actions', label: '' },
      ]}
      .rows=${this.shares}
      .rowKey=${(r: Share) => r.id}
      .renderCell=${this.shareCell}
    ></data-table>`
  }

  private uploadLinkCell = (r: UploadLink, key: string) => {
    switch (key) {
      case 'note':
        return r.note || html`<span class="muted">(no note)</span>`
      case 'folder':
        return r.folder
      case 'state':
        return r.state === 'received'
          ? html`<status-pill color="success" label=${`received: ${r.file_name ?? 'file'}`}></status-pill>`
          : html`<status-pill color=${r.state === 'uploading' ? 'primary' : 'neutral'} label=${r.state === 'uploading' ? 'uploading' : 'waiting'}></status-pill>`
      case 'expires_at':
        return html`<relative-time datetime=${iso(r.expires_at)}></relative-time>`
      default:
        return html`<ui-button size="sm" variant="secondary" @click=${() => this.revokeUploadLink(r)}>${r.state === 'received' ? 'Remove' : 'Revoke'}</ui-button>`
    }
  }

  private renderUploadLinks() {
    return html`<data-table
      .columns=${[
        { key: 'note', label: 'Note' },
        { key: 'folder', label: 'Lands in' },
        { key: 'state', label: 'Status' },
        { key: 'expires_at', label: 'Expires' },
        { key: 'actions', label: '' },
      ]}
      .rows=${this.uploadLinks}
      .rowKey=${(r: UploadLink) => r.id}
      .renderCell=${this.uploadLinkCell}
    ></data-table>`
  }

  private passkeyCell = (r: Passkey, key: string) => {
    const when = (s: number) => (s ? html`<relative-time datetime=${iso(s)}></relative-time>` : 'never')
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

  private tokenCell = (r: Token, key: string) => {
    switch (key) {
      case 'name':
        return r.name
      case 'created_at':
        return html`<relative-time datetime=${iso(r.created_at)}></relative-time>`
      case 'last_used_at':
        return r.last_used_at ? html`<relative-time datetime=${iso(r.last_used_at)}></relative-time>` : 'never'
      default:
        return html`<ui-button size="sm" variant="secondary" @click=${() => this.revokeToken(r)}>Revoke</ui-button>`
    }
  }

  private renderUntrusted() {
    return html`<ui-admonition variant="info">
      This session is short-lived, so managing passkeys and upload tokens is off. Sign in with “Remember this device” on a device you own
      to use them.
    </ui-admonition>`
  }

  private renderAccess() {
    return html`
      <h3>Passkeys</h3>
      <div class="scroll">
        <data-table
          .columns=${[
            { key: 'name', label: 'Passkey' },
            { key: 'created_at', label: 'Added' },
            { key: 'last_used_at', label: 'Last used' },
            { key: 'actions', label: '' },
          ]}
          .rows=${this.passkeys}
          .rowKey=${(r: Passkey) => r.id}
          .renderCell=${this.passkeyCell}
        ></data-table>
      </div>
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

      <content-divider></content-divider>
      <h3>Upload tokens</h3>
      <p class="muted">
        For scripts and phone Shortcuts. A token can only upload files, nothing else, until you revoke it.
      </p>
      ${this.tokens.length
        ? html`<div class="scroll">
            <data-table
              .columns=${[
                { key: 'name', label: 'Token' },
                { key: 'created_at', label: 'Created' },
                { key: 'last_used_at', label: 'Last used' },
                { key: 'actions', label: '' },
              ]}
              .rows=${this.tokens}
              .rowKey=${(r: Token) => r.id}
              .renderCell=${this.tokenCell}
            ></data-table>
          </div>`
        : nothing}
      <form
        class="row"
        @submit=${(e: Event) => {
          e.preventDefault()
          this.createToken()
        }}
      >
        <input
          class="input grow"
          placeholder="Token name, e.g. iPhone Shortcut"
          aria-label="Token name"
          .value=${this.tokenName}
          @input=${(e: InputEvent) => (this.tokenName = (e.target as HTMLInputElement).value)}
        />
        <ui-button variant="secondary" type="submit">Create token</ui-button>
      </form>
      ${this.newToken
        ? html`<ui-admonition variant="success">
            <div>
              Token “${this.newToken.name}” (shown once, copy it now):
              <strong class="code wrap">${this.newToken.token}</strong>
              <copy-link-button value=${this.newToken.token} label="Copy token"></copy-link-button>
            </div>
            <pre class="snippet">curl -H "Authorization: Bearer ${this.newToken.token}" \\
  -F file=@photo.jpg "${location.origin}/api/files?folder=Phone"</pre>
            <div class="muted">
              In Shortcuts: “Get Contents of URL” → POST → Request Body “Form” → add a File field named <code>file</code>, and
              a header <code>Authorization: Bearer …</code>.
            </div>
          </ui-admonition>`
        : nothing}
    `
  }

  private renderDialogs() {
    return html`
      <confirm-dialog
        ?open=${!!this.toDelete}
        ?busy=${this.deleting}
        confirm-label="Delete"
        @confirm=${() => this.confirmDelete()}
        @cancel=${() => (this.toDelete = null)}
      >
        Delete <strong>${this.toDelete?.name}</strong>? Its share links stop working too. This can't be undone.
      </confirm-dialog>

      <modal-dialog heading="Move to folder" ?open=${!!this.moveFor} @panel-close=${() => (this.moveFor = null)}>
        <form
          class="stack"
          @submit=${(e: Event) => {
            e.preventDefault()
            this.confirmMove()
          }}
        >
          <p class="muted">${this.moveFor?.name}</p>
          <form-field label="Folder" hint="Empty removes it from any folder.">
            <input
              class="input"
              list="folders"
              .value=${this.moveTo}
              @input=${(e: InputEvent) => (this.moveTo = (e.target as HTMLInputElement).value)}
            />
          </form-field>
          <div class="row"><ui-button type="submit" variant="primary">Move</ui-button></div>
        </form>
      </modal-dialog>

      <modal-dialog size="lg" heading=${this.previewFor?.name ?? 'Preview'} ?open=${!!this.previewFor} @panel-close=${() => (this.previewFor = null)}>
        ${this.previewFor
          ? html`<div class="stack">
              <stl-viewer src=${`/api/files/${this.previewFor.id}?download=1`} label=${this.previewFor.name}></stl-viewer>
            </div>`
          : nothing}
      </modal-dialog>

      <modal-dialog heading="Rename" ?open=${!!this.renameFor} @panel-close=${() => (this.renameFor = null)}>
        <form
          class="stack"
          @submit=${(e: Event) => {
            e.preventDefault()
            this.confirmRename()
          }}
        >
          <form-field label="Name" hint="The extension stays the same.">
            <input class="input" autofocus .value=${this.renameTo} @input=${(e: InputEvent) => (this.renameTo = (e.target as HTMLInputElement).value)} />
          </form-field>
          <div class="row"><ui-button type="submit" variant="primary" ?disabled=${!this.renameTo.trim()}>Rename</ui-button></div>
        </form>
      </modal-dialog>

      <modal-dialog heading="New upload link" ?open=${this.ulOpen} @panel-close=${() => (this.ulOpen = false)}>
        <div class="stack">
          ${this.ulResult
            ? html`
                <ui-admonition variant="success">
                  Link ready. It works once and expires <relative-time datetime=${iso(this.ulResult.expires)}></relative-time>.
                </ui-admonition>
                <div class="row">
                  <input class="input grow" readonly aria-label="Upload link" .value=${this.ulResult.url} @focus=${(e: FocusEvent) => (e.target as HTMLInputElement).select()} />
                  <copy-link-button value=${this.ulResult.url} label="Copy link"></copy-link-button>
                </div>
                <p class="muted">Shown once. Send it to the person; you can revoke it from the list until it's used.</p>
              `
            : html`
                <form-field label="Note for the sender" hint="Shown on the page, e.g. “Photos from the trip”. Optional.">
                  <input class="input" maxlength="100" .value=${this.ulNote} @input=${(e: InputEvent) => (this.ulNote = (e.target as HTMLInputElement).value)} />
                </form-field>
                <form-field label="Expires after">
                  <radio-pills
                    .options=${EXPIRY_OPTIONS}
                    .value=${this.ulHours}
                    @change=${(e: CustomEvent<{ value: string }>) => (this.ulHours = e.detail.value)}
                  ></radio-pills>
                </form-field>
                <form-field label="Max file size (MB)" hint=${`Up to ${Math.floor(this.list.max_file / (1 << 20))} MB.`}>
                  <input class="input" type="number" min="1" .value=${this.ulMax} @input=${(e: InputEvent) => (this.ulMax = (e.target as HTMLInputElement).value)} />
                </form-field>
                <form-field label="Received file goes into folder" hint="Empty uses “Inbox”. It stays private.">
                  <input class="input" list="folders" placeholder="Inbox" .value=${this.ulFolder} @input=${(e: InputEvent) => (this.ulFolder = (e.target as HTMLInputElement).value)} />
                </form-field>
                <div class="row"><ui-button variant="primary" @click=${() => this.createUploadLink()}>Create link</ui-button></div>
              `}
        </div>
      </modal-dialog>

      <modal-dialog heading="Share link" ?open=${!!this.shareFor} @panel-close=${() => (this.shareFor = null)}>
        <div class="stack">
          <p class="muted">${this.shareFor?.name}</p>
          ${this.shareResult
            ? html`
                <ui-admonition variant="success">
                  Link ready. It expires <relative-time datetime=${iso(this.shareResult.expires)}></relative-time>${this.shareResult.max
                    ? ` or after ${this.shareResult.max} download${this.shareResult.max > 1 ? 's' : ''}`
                    : ''}.
                </ui-admonition>
                <div class="row">
                  <input class="input grow" readonly aria-label="Share link" .value=${this.shareResult.url} @focus=${(e: FocusEvent) => (e.target as HTMLInputElement).select()} />
                  <copy-link-button value=${this.shareResult.url} label="Copy link"></copy-link-button>
                </div>
                <p class="muted">Shown once. You can revoke it later from the share links list.</p>
              `
            : html`
                <form-field label="Expires after">
                  <radio-pills
                    .options=${EXPIRY_OPTIONS}
                    .value=${this.shareHours}
                    @change=${(e: CustomEvent<{ value: string }>) => (this.shareHours = e.detail.value)}
                  ></radio-pills>
                </form-field>
                <form-field label="Max downloads" hint="Empty means unlimited until it expires.">
                  <input
                    class="input"
                    type="number"
                    min="1"
                    max="10000"
                    placeholder="Unlimited"
                    .value=${this.shareMax}
                    @input=${(e: InputEvent) => (this.shareMax = (e.target as HTMLInputElement).value)}
                  />
                </form-field>
                <div class="row"><ui-button variant="primary" @click=${() => this.createShare()}>Create link</ui-button></div>
              `}
        </div>
      </modal-dialog>
    `
  }

  static styles = css`
    .brand { display: flex; align-items: flex-start; gap: 0.75rem; }
    .logo { width: 2rem; height: 2rem; margin-top: 0.15rem; flex: none; }
    .logo:hover .line { opacity: 0; }
    /* Falls out the bottom and back in from the top; 13 of 23 units is the way out, so the speed stays constant. */
    .logo:hover .arrow { animation: fall 1s linear infinite; }
    @keyframes fall {
      0% { transform: translateY(0); }
      56.5% { transform: translateY(13px); }
      56.51% { transform: translateY(-10px); }
      100% { transform: translateY(0); }
    }
    @media (prefers-reduced-motion: reduce) {
      .logo:hover .arrow { animation: none; }
    }
    .brand page-header { flex: 1; min-width: 0; }
    :host {
      display: block;
      position: relative;
      isolation: isolate;
    }
    /* The glow covers the first screen and scrolls away with the page. */
    .bg {
      position: absolute;
      inset: 0 0 auto 0;
      height: 100svh;
      z-index: -1;
    }
    /* modal-dialog leaves its body unpadded on purpose; the content pads itself. */
    modal-dialog > .stack {
      padding: 1rem;
    }
    /* Only scroll the files table on narrow screens: a scroll box clips the row menus. */
    @media (max-width: 40rem) {
      .files-scroll { overflow-x: auto; }
    }
    main {
      max-width: 56rem;
      margin: 0 auto;
      padding: 2rem 1rem 4rem;
      display: flex;
      flex-direction: column;
      gap: 1.5rem;
    }
    h3 {
      margin: 0;
      font-size: var(--ui-font-size, 1rem);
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
    .input.grow {
      flex: 1;
      width: auto;
      min-width: 12rem;
    }
    .input:focus-visible,
    .textlink:focus-visible {
      outline: 2px solid var(--ui-primary, #2f3bff);
      outline-offset: 1px;
    }
    .textlink {
      align-self: flex-start;
      padding: 0;
      border: 0;
      background: none;
      font: inherit;
      font-size: var(--ui-font-size-sm, 0.875rem);
      color: var(--ui-text-muted, #686763);
      text-decoration: underline;
      cursor: pointer;
    }
    .textlink:hover {
      color: var(--ui-primary, #2f3bff);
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
      letter-spacing: 0.05em;
      user-select: all;
    }
    .wrap {
      word-break: break-all;
    }
    .snippet {
      margin: 0.5rem 0;
      padding: 0.5rem;
      overflow-x: auto;
      font: inherit;
      font-size: var(--ui-font-size-xs, 0.75rem);
      background: var(--ui-surface-muted, #f0f0f0);
      white-space: pre-wrap;
      word-break: break-all;
    }
    code {
      font-family: inherit;
      background: var(--ui-surface-muted, #f0f0f0);
      padding: 0 0.25rem;
    }
  `
}
