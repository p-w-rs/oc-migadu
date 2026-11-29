import { domainToASCII } from "node:url"
import { validName } from "oc-secure-kit"

export const ACCOUNTS_FORMAT = "oc-migadu-accounts/1"
export const LOCAL_FORMAT = "oc-migadu-local/1"

/** Migadu's REST API (paths are relative to it, e.g. /domains). Overridable for tests. */
export const DEFAULT_API = "https://api.migadu.com/v1"
/** Where users create API keys (Migadu admin → My Account → API Keys). */
export const KEYS_URL = "https://admin.migadu.com/account/api/keys"
export const ADMIN_URL = "https://admin.migadu.com"

/**
 * A Migadu user (an admin of an organization, or a domain admin). The API signs in with the user's email address and
 * an API key the user creates in the Migadu admin; one person with several Migadu logins has one account per login.
 */
export interface Account {
  readonly id: string
  /** The Migadu login (email address) the API key belongs to. Not a secret: it is the HTTP Basic user name. */
  readonly email: string
  readonly label?: string
  readonly notes?: string
  readonly updatedAt: string
}

export interface DomainSummary {
  readonly name: string
  readonly state?: string
  readonly mailboxes?: number
  readonly aliases?: number
  readonly rewrites?: number
  readonly tags?: readonly string[]
}

/** What the plugin learned about an account. Rediscovered; never exported. */
export interface Discovery {
  readonly domains?: readonly DomainSummary[]
  /** When the domains were last listed. */
  readonly checkedAt?: string
  /** When mailboxes, aliases and rewrites were last counted. */
  readonly countedAt?: string
  /** A full check claimed by some OpenCode window (see AccountStore.claimCheck). */
  readonly checkingSince?: string
  readonly error?: string
}

// ------------------------------------------------------------------ permissions

/**
 * What an agent may do, per account. `domains-write` is the organizing metadata of a domain (tags, description);
 * `domains-admin` is everything that changes how mail flows or what Migadu hosts (adding or activating a domain, spam,
 * catch-all, allow/deny lists, mailbox defaults). Forwardings copy mail to addresses outside the organization, so
 * creating one (or any alias, rewrite or mailbox that sends mail to another domain) is its own capability.
 */
export const CAPABILITIES = [
  "domains-read", "domains-write", "domains-admin",
  "mailboxes-read", "mailboxes-write", "mailboxes-delete",
  "addresses-read", "addresses-write", "addresses-delete",
  "forwardings-read", "forwardings-write", "forwardings-delete",
  "other-read", "other-write", "other-delete",
  "manage", "remove",
] as const
export type Capability = (typeof CAPABILITIES)[number]

/** Starting point only; users change it in the table. Deletes, mail-flow settings, external copies and unknown writes ask. */
export function defaultEffect(capability: string): "allow" | "ask" {
  return /-delete$/.test(capability) || ["domains-admin", "forwardings-write", "other-write", "remove"].includes(capability) ? "ask" : "allow"
}

/** Vault secret names (entity = account id). */
export const API_KEY = "api-key"
export const SECRET_NAMES = [API_KEY] as const

// ------------------------------------------------------------------ validation

const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const CONTROL = /[\u0000-\u001f\u007f]/
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,253}$/
const fail = (message: string): never => { throw new Error(message) }
const text = (value: unknown, field: string, max: number): string | undefined => {
  if (value === undefined || value === null || value === "") return undefined
  if (typeof value !== "string" || value.length > max || CONTROL.test(value)) fail(`${field} must be a single-line string up to ${max} characters`)
  return value as string
}

export function validAccountId(id: unknown): string {
  if (typeof id !== "string" || !ID.test(id)) return fail(`account id ${JSON.stringify(id)} must be 1-64 letters, digits, '.', '_' or '-'`)
  return validName("account", id)
}

export function validEmail(value: unknown, field = "email"): string {
  if (typeof value !== "string" || !EMAIL.test(value.trim())) return fail(`${field} must be an email address, e.g. you@example.com`)
  return value.trim()
}

export function normalizeAccount(input: unknown, now = new Date()): Account {
  if (!input || typeof input !== "object" || Array.isArray(input)) return fail("account must be an object")
  const raw = input as Record<string, unknown>
  for (const key of Object.keys(raw)) if (!["id", "email", "label", "notes", "updatedAt"].includes(key)) fail(`Unknown account field ${JSON.stringify(key)}`)
  const id = validAccountId(raw.id)
  const email = validEmail(raw.email, "email (the Migadu login)")
  const label = text(raw.label, "label", 120)
  const notes = typeof raw.notes === "string" && raw.notes.length <= 4000 ? raw.notes : raw.notes == null ? undefined : fail("notes must be text up to 4000 characters")
  return { id, email, ...(label && { label }), ...(notes && { notes }), updatedAt: now.toISOString() }
}

export function mergeAccount(existing: Account | undefined, patch: Record<string, unknown>): Record<string, unknown> {
  const base: Record<string, unknown> = existing ? { ...existing } : {}
  delete base.updatedAt
  for (const [key, value] of Object.entries(patch)) {
    if (value === null) delete base[key]
    else base[key] = value
  }
  return base
}

/** Migadu API keys are long random strings; anything shorter is probably a password or a typo. */
export const looksLikeApiKey = (value: string) => /^\S{20,}$/.test(value.trim())

// ------------------------------------------------------------------ names and addresses

/** A domain as the API wants it in paths: lower case, international names in punycode (what Migadu returns). */
export function domainName(value: unknown, field = "domain"): string {
  if (typeof value !== "string" || !value.trim() || /[\s/@]/.test(value.trim())) return fail(`${field} must be a domain name like example.com`)
  const ascii = domainToASCII(value.trim().replace(/\.$/, "").toLowerCase())
  if (!ascii || !ascii.includes(".")) return fail(`${field} ${JSON.stringify(value)} is not a valid domain name`)
  return ascii
}

/** The part before @. Accepts a full address on the given domain too (bob@example.com → bob). */
export function localPart(value: unknown, domain: string, field = "local_part"): string {
  if (typeof value !== "string" || !value.trim()) return fail(`${field} must be the part before @, e.g. bob`)
  const trimmed = value.trim().toLowerCase()
  const at = trimmed.lastIndexOf("@")
  if (at >= 0) {
    if (domainName(trimmed.slice(at + 1)) !== domain) fail(`${field} ${JSON.stringify(value)} is not on ${domain}`)
    return localPart(trimmed.slice(0, at), domain, field)
  }
  if (/[\s/]/.test(trimmed) || trimmed.length > 64) fail(`${field} ${JSON.stringify(value)} is not a valid local part`)
  return trimmed
}

/** An email address with its domain in punycode. */
export function address(value: unknown, field = "address"): string {
  const email = validEmail(value, field).toLowerCase()
  const at = email.lastIndexOf("@")
  return `${email.slice(0, at)}@${domainName(email.slice(at + 1), field)}`
}

/** Destinations as a list (the API accepts an array or a comma-separated string). */
export function addressList(value: unknown, field = "destinations"): string[] {
  const items = Array.isArray(value) ? value : typeof value === "string" ? value.split(",") : fail(`${field} must be a list of email addresses`)
  const list = (items as unknown[]).map(item => typeof item === "string" ? item.trim() : item).filter(item => item !== "")
  if (!list.length) fail(`${field} must name at least one address`)
  return list.map(item => address(item, field))
}

/** Addresses in a list that are not on the given domain (mail to them leaves the organization's domain). */
export const external = (addresses: readonly string[], domain: string) => addresses.filter(item => item.slice(item.lastIndexOf("@") + 1) !== domain)

/** Path segment for an address (Migadu's examples keep the @ as it is). */
export const segment = (value: string) => encodeURIComponent(value).replace(/%40/g, "@")

// ------------------------------------------------------------------ secrets in requests and responses

/**
 * Passwords never pass through an agent: Migadu stores what it is given, and the conversation is not the place for
 * a mailbox password. Returns the offending field names (password, or a nested one).
 */
export function passwordFields(value: unknown, path = ""): string[] {
  if (Array.isArray(value)) return value.flatMap((item, index) => passwordFields(item, `${path}[${index}]`))
  if (!value || typeof value !== "object") return []
  return Object.entries(value as Record<string, unknown>).flatMap(([key, inner]) => {
    const here = path ? `${path}.${key}` : key
    return /^(password|new_password|current_password)$/i.test(key) && inner !== undefined && inner !== null && inner !== "" ? [here] : passwordFields(inner, here)
  })
}

export const PASSWORD_HELP = "Agents never set passwords. Create mailboxes with password_method \"invitation\" and password_recovery_email (the person sets their own password from Migadu's email), or ask the user to set it in OpenCode (Settings → Migadu → Set password) or with `pixi run password-set <account> <address>` in the oc-migadu folder."

/** Removes password values from anything the API returned (it should not return them; this makes sure). */
export function withoutSecrets<T>(value: T): T {
  if (Array.isArray(value)) return value.map(withoutSecrets) as T
  if (!value || typeof value !== "object") return value
  return Object.fromEntries(Object.entries(value as Record<string, unknown>).filter(([key]) => !/^(password|new_password|current_password)$/i.test(key)).map(([key, inner]) => [key, withoutSecrets(inner)])) as T
}

// ------------------------------------------------------------------ REST classification

/** Permission a raw REST call needs (paths relative to the API base, e.g. /domains/x/mailboxes/y). */
export function classifyRest(method: string, path: string, body?: unknown): Capability {
  const m = method.toUpperCase()
  const p = path.split("?")[0]!.replace(/\/+$/, "") || "/"
  const area = /\/forwardings(\/|$)/.test(p) ? "forwardings"
    : /\/(aliases|rewrites|identities)(\/|$)/.test(p) ? "addresses"
    : /^\/domains\/[^/]+\/mailboxes(\/|$)/.test(p) ? "mailboxes"
    : /^\/domains(\/|$)/.test(p) ? "domains" : "other"
  if (m === "GET" || m === "HEAD") {
    // Activation is a GET that changes the domain.
    if (/^\/domains\/[^/]+\/activate$/.test(p)) return "domains-admin"
    return `${area}-read`
  }
  if (m === "DELETE") return area === "domains" ? "domains-admin" : `${area}-delete`
  if (area === "domains") {
    const keys = body && typeof body === "object" && !Array.isArray(body) ? Object.keys(body) : []
    return m === "PATCH" && /^\/domains\/[^/]+$/.test(p) && keys.length > 0 && keys.every(key => key === "tags" || key === "description") ? "domains-write" : "domains-admin"
  }
  if (area === "mailboxes" && body && typeof body === "object" && "forwarding_to" in (body as object)) return "forwardings-write"
  if (area === "addresses") {
    const domain = /^\/domains\/([^/]+)/.exec(p)?.[1]
    const destinations = body && typeof body === "object" ? (body as { destinations?: unknown }).destinations : undefined
    if (domain && destinations !== undefined) {
      try { if (external(addressList(destinations), domainName(decodeURIComponent(domain))).length) return "forwardings-write" } catch {}
    }
  }
  return `${area}-write` as Capability
}
