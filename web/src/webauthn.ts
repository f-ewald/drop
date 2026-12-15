// Passkey ceremonies against the server's JSON options, with explicit base64url
// conversion so it also works in browsers that predate parse*OptionsFromJSON.

const b64 = {
  decode(s: string): ArrayBuffer {
    const pad = '='.repeat((4 - (s.length % 4)) % 4)
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad)
    return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer
  },
  encode(buf: ArrayBuffer | null): string | undefined {
    if (!buf) return undefined
    let s = ''
    for (const byte of new Uint8Array(buf)) s += String.fromCharCode(byte)
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  },
}

interface Descriptor {
  id: string
  type: 'public-key'
  transports?: AuthenticatorTransport[]
}

// The server's JSON options: byte fields arrive as base64url strings.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Options = any

function descriptors(list?: Descriptor[]): PublicKeyCredentialDescriptor[] | undefined {
  return list?.map((d) => ({ ...d, id: b64.decode(d.id) }))
}

export function passkeysSupported(): boolean {
  return typeof PublicKeyCredential !== 'undefined' && !!navigator.credentials
}

function toJSON(cred: PublicKeyCredential) {
  const r = cred.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse
  const response: Record<string, unknown> = { clientDataJSON: b64.encode(r.clientDataJSON) }
  if (r.attestationObject) {
    response.attestationObject = b64.encode(r.attestationObject)
    response.transports = r.getTransports?.() ?? []
  } else {
    response.authenticatorData = b64.encode(r.authenticatorData)
    response.signature = b64.encode(r.signature)
    response.userHandle = b64.encode(r.userHandle)
  }
  return {
    id: cred.id,
    rawId: b64.encode(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response,
  }
}

export async function createPasskey(options: Options): Promise<unknown> {
  const publicKey: PublicKeyCredentialCreationOptions = {
    ...options,
    challenge: b64.decode(options.challenge),
    user: { ...options.user, id: b64.decode(options.user.id) },
    excludeCredentials: descriptors(options.excludeCredentials),
  }
  const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null
  if (!cred) throw new Error('No passkey was created')
  return toJSON(cred)
}

export async function usePasskey(options: Options): Promise<unknown> {
  const publicKey: PublicKeyCredentialRequestOptions = {
    ...options,
    challenge: b64.decode(options.challenge),
    allowCredentials: descriptors(options.allowCredentials),
  }
  const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null
  if (!cred) throw new Error('No passkey was returned')
  return toJSON(cred)
}
