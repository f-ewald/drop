export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export interface FileMeta {
  id: string
  name: string
  size: number
  content_type: string
  inline: boolean
  uploaded_at: number
  folder: string
  published: boolean
}

export interface Share {
  id: string
  file_id: string
  file_name: string
  created_at: number
  expires_at: number
  max_downloads: number
  downloads: number
}

export interface UploadLink {
  id: string
  note: string
  folder: string
  created_at: number
  expires_at: number
  max_bytes: number
  state: 'open' | 'uploading' | 'received'
  file_name?: string
}

export interface Token {
  id: string
  name: string
  created_at: number
  last_used_at: number
}

export interface FileList {
  files: FileMeta[]
  used: number
  quota: number
  max_file: number
}

export interface Passkey {
  id: string
  name: string
  created_at: number
  last_used_at: number
}

export interface SessionInfo {
  authenticated: boolean
  trusted: boolean
  enrolled: boolean
}

async function parse(res: Response) {
  const body = await res.json().catch(() => ({}))
  if (!res.ok) throw new ApiError(res.status, body.error ?? `request failed (${res.status})`)
  return body
}

export async function api<T = unknown>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const { json, ...rest } = init
  if (json !== undefined) {
    rest.body = JSON.stringify(json)
    rest.headers = { 'Content-Type': 'application/json' }
  }
  return parse(await fetch(path, { credentials: 'same-origin', ...rest }))
}

/** Uploads one file with progress; one request per file keeps each under Cloudflare's body limit. */
export function uploadFile(file: File, folder: string, onProgress: (fraction: number) => void): Promise<FileMeta> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', '/api/files' + (folder ? `?folder=${encodeURIComponent(folder)}` : ''))
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total)
    xhr.onerror = () => reject(new ApiError(0, 'network error'))
    xhr.onload = () => {
      let body: { error?: string } = {}
      try {
        body = JSON.parse(xhr.responseText)
      } catch {
        // Cloudflare's own error pages (e.g. 413) aren't JSON.
      }
      if (xhr.status === 201) resolve(body as FileMeta)
      else reject(new ApiError(xhr.status, body.error ?? `upload failed (${xhr.status})`))
    }
    const form = new FormData()
    form.append('file', file, file.name)
    xhr.send(form)
  })
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`
}
