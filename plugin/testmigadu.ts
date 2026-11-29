// Test helper: a fake Migadu API (https://api.migadu.com/v1 as documented on 2024-12-09, with the answers seen on the
// real API in Nov 2026: list wrappers, diagnostics {status, checks}, mailbox dates as display strings, null for unset
// fields, 200 + the object for DELETE), with HTTP Basic logins,
// Migadu's 403 "Request forbidden by administrative rules" when requests come too fast, and switches for the HTTP 500
// on DELETE that one third-party client reports and for transient gateway errors.
// Seeded with one tidy-ish active domain (with known problems an audit must find) and one inactive domain.
import { randomBytes } from "node:crypto"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"

type Row = Record<string, unknown>
interface Mailbox { row: Row; identities: Map<string, Row>; forwardings: Map<string, Row> }
/** dnsFailing: the diagnostics checks that fail (empty: DNS is ready). */
interface Domain { row: Row; mailboxes: Map<string, Mailbox>; aliases: Map<string, Row>; rewrites: Map<string, Row>; dnsFailing: string[] }

export interface FakeMigaduOptions {
  /** Status a successful DELETE answers with (200 + the object, as documented; 500 = the quirk one client reports). */
  deleteStatus: number
  /** After this many requests in total, every request gets 403 "Request forbidden by administrative rules". */
  forbidAfter?: number
  /** Answers to send instead of handling the next requests (optionally only for one method). */
  failures: { status: number; method?: string }[]
}

export interface FakeMigadu {
  /** API base, like https://api.migadu.com/v1. */
  readonly base: string
  readonly domains: Map<string, Domain>
  /** Every request: method, path, body (password values replaced) and the status sent. */
  readonly log: { method: string; path: string; body?: unknown; status: number; user?: string }[]
  /** Passwords Migadu received, by mailbox address (never returned by the API). */
  readonly passwords: Map<string, string>
  readonly options: FakeMigaduOptions
  /** The organization's admin login. */
  readonly admin: string
  /** Issues an API key for a login (as if created in My Account → API Keys). */
  keyFor(email?: string): string
  /** DNS ready (true), or not: false fails every record check, a list fails those checks. */
  setDns(domain: string, ok: boolean | string[]): void
  stop(): Promise<void>
}

const DAY = 86_400_000
/** The checks the real diagnostics answer has; record checks are the ones a domain without DNS fails. */
const CHECKS = ["verify", "nameservers", "spf", "mx", "dkim"]
const RECORD_CHECKS = ["verify", "spf", "mx", "dkim"]
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z")
const date = (ms: number) => new Date(ms).toISOString().slice(0, 10)
/** Mailbox dates as Migadu shows them: "HH:MM" for today, else "DD/MM/YY" (UTC assumed). */
const shown = (ms: number) => { const value = new Date(ms).toISOString(); return value.slice(0, 10) === date(Date.now()) ? value.slice(11, 16) : `${value.slice(8, 10)}/${value.slice(5, 7)}/${value.slice(2, 4)}` }
const list = (value: unknown): string[] => Array.isArray(value) ? value.map(String) : typeof value === "string" ? value.split(",").map(item => item.trim()).filter(Boolean) : []
const bool = (value: unknown, fallback: boolean) => value === undefined ? fallback : value === true || value === "true"
const hidePasswords = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(hidePasswords)
  if (!value || typeof value !== "object") return value
  return Object.fromEntries(Object.entries(value as Row).map(([key, inner]) => [key, /password$/i.test(key) && key !== "password_recovery_email" && key !== "password_method" && key !== "password_use" ? "<redacted>" : hidePasswords(inner)]))
}

function domainRow(name: string, active: boolean, extra: Row = {}): Row {
  return {
    name, state: active ? "active" : "inactive", description: "", tags: [], activated_at: active ? iso(Date.now() - 400 * DAY) : null, deactivated_at: null,
    recipient_denylist: [], sender_allowlist: [], sender_denylist: [], spam_aggressiveness: "default", greylisting_enabled: true,
    can_access: active, mx_proxy_enabled: false, can_receive: active, can_send: active, catchall_destinations: [], subject_rewriting_enabled: false,
    junk_subject_keyword_spam: true, hosted_dns: false, mailbox_default_incoming_limit: 0, mailbox_default_outgoing_limit: 0, mailbox_default_storage_limit: 0,
    mailbox_default_sending_enabled: true, mailbox_default_receiving_enabled: true, mailbox_default_imap_enabled: true, mailbox_default_pop3_enabled: true,
    mailbox_default_managesieve_enabled: true, ...extra,
  }
}

function mailboxRow(domain: string, local: string, extra: Row = {}): Row {
  return {
    address: `${local}@${domain}`, delegations: [], domain_name: domain, local_part: local, expireable: false, expires_on: null, remove_upon_expiry: false,
    may_access_imap: true, may_access_managesieve: true, may_access_pop3: true, may_receive: true, may_send: true, is_internal: false, wildcard_sender: false,
    name: local, password_recovery_email: null, recipient_denylist: [], sender_allowlist: [], sender_denylist: [], spam_action: "folder", spam_aggressiveness: "default",
    storage_usage: 0, is_active: true, activated_at: shown(Date.now()), changed_at: shown(Date.now()), daily_incoming_limit: 0, daily_outgoing_limit: 0, weekly_incoming_limit: 0,
    weekly_outgoing_limit: 0, monthly_incoming_limit: 0, monthly_outgoing_limit: 0, ...extra,
  }
}

const identityRow = (domain: string, local: string, extra: Row = {}): Row => ({ local_part: local, address: `${local}@${domain}`, domain_name: domain, password_use: "none", may_access_imap: true, may_access_managesieve: false, may_access_pop3: true, may_receive: true, may_send: true, name: local, ...extra })
const forwardingRow = (address: string, extra: Row = {}): Row => ({ address, blocked_at: null, confirmation_sent_at: iso(Date.now()), confirmed_at: null, expires_on: null, is_active: true, remove_upon_expiry: null, ...extra })
const aliasRow = (domain: string, local: string, destinations: string[], extra: Row = {}): Row => ({ address: `${local}@${domain}`, domain_name: domain, local_part: local, expireable: false, expires_on: null, remove_upon_expiry: false, is_internal: false, destinations, ...extra })

function seed(): Map<string, Domain> {
  const now = Date.now()
  const example: Domain = { row: domainRow("example.com", true, { description: "Main domain", tags: ["work"] }), mailboxes: new Map(), aliases: new Map(), rewrites: new Map(), dnsFailing: [] }
  const alice: Mailbox = { row: mailboxRow("example.com", "alice", { name: "Alice Example", password_recovery_email: "alice@personal.example", storage_usage: 1.25, activated_at: shown(now - 400 * DAY) }), identities: new Map(), forwardings: new Map() }
  alice.identities.set("sales", identityRow("example.com", "sales", { name: "Sales" }))
  alice.identities.set("billing", identityRow("example.com", "billing", { name: "Billing", password_use: "mailbox" }))
  alice.forwardings.set("alice.backup@gmail.com", forwardingRow("alice.backup@gmail.com", { confirmation_sent_at: iso(now - 31 * DAY), confirmed_at: iso(now - 30 * DAY) }))
  // Bob left: his mailbox can neither send nor receive, and the forwarding to his old address was never confirmed.
  const bob: Mailbox = { row: mailboxRow("example.com", "bob", { name: "Bob Former", may_send: false, may_receive: false, storage_usage: 0.4 }), identities: new Map(), forwardings: new Map() }
  bob.forwardings.set("bob@old.example", forwardingRow("bob@old.example", { confirmation_sent_at: iso(now - 10 * DAY) }))
  example.mailboxes.set("alice", alice)
  example.mailboxes.set("bob", bob)
  example.aliases.set("postmaster", aliasRow("example.com", "postmaster", ["alice@example.com"]))
  example.aliases.set("info", aliasRow("example.com", "info", ["alice@example.com", "bob@example.com"]))
  example.aliases.set("old", aliasRow("example.com", "old", ["ghost@example.com"]))
  example.aliases.set("promo-2026", aliasRow("example.com", "promo-2026", ["alice@example.com"], { expireable: true, expires_on: date(now - 5 * DAY) }))
  example.rewrites.set("shops", { name: "shops", order_num: 1, local_part_rule: "shop-*", destinations: ["alice@example.com"] })
  const fresh: Domain = { row: domainRow("newdomain.org", false), mailboxes: new Map(), aliases: new Map(), rewrites: new Map(), dnsFailing: [...RECORD_CHECKS] }
  return new Map([["example.com", example], ["newdomain.org", fresh]])
}

export async function startFakeMigadu(options: Partial<FakeMigaduOptions> = {}): Promise<FakeMigadu> {
  const domains = seed()
  const admin = "admin@example.com"
  const keys = new Map<string, string>()
  const log: FakeMigadu["log"] = []
  const passwords = new Map<string, string>()
  const settings: FakeMigaduOptions = { deleteStatus: 200, failures: [], ...options }
  let requests = 0
  const keyFor = (email = admin) => { const key = randomBytes(24).toString("base64url"); keys.set(key, email); return key }

  const read = async (req: IncomingMessage) => { const chunks: Buffer[] = []; for await (const chunk of req) chunks.push(chunk as Buffer); return Buffer.concat(chunks).toString() }

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url!, "http://127.0.0.1")
    const method = req.method ?? "GET"
    const raw = await read(req)
    const entry: FakeMigadu["log"][number] = { method, path: url.pathname, status: 0 }
    log.push(entry)
    const send = (status: number, data: unknown) => {
      entry.status = status
      res.writeHead(status, { "content-type": typeof data === "string" ? "text/plain" : "application/json" })
      res.end(typeof data === "string" ? data : JSON.stringify(data))
    }
    requests++
    if (settings.forbidAfter !== undefined && requests > settings.forbidAfter) return send(403, "Request forbidden by administrative rules.")
    let body: Row = {}
    if (raw) {
      try { body = JSON.parse(raw) } catch { return send(400, { error: "invalid JSON" }) }
      entry.body = hidePasswords(body)
    }
    const failure = settings.failures[0]
    if (failure && (!failure.method || failure.method === method)) { settings.failures.shift(); return send(failure.status, { error: "temporarily unavailable" }) }
    const [scheme, encoded] = (req.headers.authorization ?? "").split(" ")
    const [user, ...rest] = scheme === "Basic" && encoded ? Buffer.from(encoded, "base64").toString().split(":") : []
    if (!user || keys.get(rest.join(":")) !== user) return send(401, { error: "the token is invalid or expired" })
    entry.user = user
    if (!url.pathname.startsWith("/v1/")) return send(404, { error: "not found" })
    const parts = url.pathname.slice(4).split("/").filter(Boolean).map(part => decodeURIComponent(part))
    /** Migadu's 404 texts: "no such domain", "no such mailbox: bob", "no such alias: x", "no such mailbox identity: x". */
    const notFound = (what?: string, key?: string) => send(404, { error: what ? `no such ${what}${key ? `: ${key}` : ""}` : "not found" })
    const bad = (error: string) => send(400, { error })
    const removed = (object: unknown) => settings.deleteStatus === 200 ? send(200, object) : send(settings.deleteStatus, { error: "internal server error" })

    if (parts[0] !== "domains") return notFound()
    if (parts.length === 1) {
      if (method === "GET") return send(200, { domains: [...domains.values()].map(domain => domain.row) })
      if (method !== "POST") return notFound()
      const name = String(body.name ?? "").toLowerCase()
      if (!/^[a-z0-9.-]+\.[a-z0-9-]+$/.test(name)) return bad("name is invalid")
      if (domains.has(name)) return bad("name has already been taken")
      const row = domainRow(name, false, { hosted_dns: bool(body.hosted_dns, false), ...(typeof body.description === "string" && { description: body.description }), ...(Array.isArray(body.tags) && { tags: body.tags }) })
      domains.set(name, { row, mailboxes: new Map(), aliases: new Map(), rewrites: new Map(), dnsFailing: [...RECORD_CHECKS] })
      return send(200, row)
    }
    const domain = domains.get(parts[1]!)
    if (!domain) return notFound("domain")
    const name = String(domain.row.name)
    const sameDomain = (addresses: string[]) => addresses.every(item => item.toLowerCase().endsWith(`@${name}`))
    const taken = (local: string) => domain.mailboxes.has(local) || domain.aliases.has(local) || [...domain.mailboxes.values()].some(mailbox => mailbox.identities.has(local))

    if (parts.length === 2) {
      if (method === "GET") return send(200, domain.row)
      if (method !== "PATCH") return notFound()
      for (const [key, value] of Object.entries(body)) if (!["name", "state", "can_send", "can_receive", "can_access", "activated_at", "deactivated_at"].includes(key)) domain.row[key] = value
      return send(200, domain.row)
    }
    if (parts.length === 3 && method === "GET" && ["records", "diagnostics", "activate", "usage"].includes(parts[2]!)) {
      if (parts[2] === "records") return send(200, {
        domain_name: name,
        dkim: [1, 2, 3].map(n => ({ name: `key${n}._domainkey`, type: "cname", value: `key${n}.${name}._domainkey.migadu.com.` })),
        dmarc: { name: "_dmarc", type: "txt", value: "v=DMARC1; p=quarantine;" }, dns_verification: { name: "@", type: "txt", value: `hosted-email-verify=${name.length}abc` },
        mx_records: [{ name: "@", priority: 10, type: "mx", value: "aspmx1.migadu.com" }, { name: "@", priority: 20, type: "mx", value: "aspmx2.migadu.com" }],
        spf: { name: "@", type: "txt", value: "v=spf1 include:spf.migadu.com -all" },
      })
      // Only passing checks were seen on the real API ("ok"); the value of a failing one is an assumption.
      if (parts[2] === "diagnostics") return send(200, { status: domain.dnsFailing.length ? "failed" : "ok", checks: Object.fromEntries(CHECKS.map(check => [check, domain.dnsFailing.includes(check) ? "missing" : "ok"])) })
      if (parts[2] === "activate") {
        if (domain.dnsFailing.length) return send(422, { error: "dns_check_failed", message: "DNS checks failed, please check your DNS and try activating domain." })
        Object.assign(domain.row, { state: "active", activated_at: iso(Date.now()), can_send: true, can_receive: true, can_access: true })
        return send(200, domain.row)
      }
      return send(200, { domain_name: name, incoming: 75, outgoing: 20, storage: 0.5 })
    }

    const section = parts[2]
    if (section === "mailboxes") {
      const view = (mailbox: Mailbox) => ({ ...mailbox.row, identities: [...mailbox.identities.values()], forwardings: [...mailbox.forwardings.values()] })
      if (parts.length === 3) {
        if (method === "GET") return send(200, { mailboxes: [...domain.mailboxes.values()].map(view) })
        if (method !== "POST") return notFound()
        const local = String(body.local_part ?? "").toLowerCase()
        if (!local) return bad("local_part can't be blank")
        if (!body.name) return bad("name can't be blank")
        if (taken(local)) return bad("local_part has already been taken")
        const method_ = String(body.password_method ?? "password")
        if (method_ === "invitation" && !body.password_recovery_email) return bad("password_recovery_email can't be blank")
        if (method_ === "password" && !body.password) return bad("password can't be blank")
        const { password, password_method: _, forwarding_to, ...fields } = body
        const mailbox: Mailbox = { row: mailboxRow(name, local, { ...fields, local_part: local, address: `${local}@${name}`, domain_name: name, ...(fields.is_internal !== undefined && { is_internal: bool(fields.is_internal, false) }) }), identities: new Map(), forwardings: new Map() }
        if (typeof password === "string") passwords.set(`${local}@${name}`, password)
        if (typeof forwarding_to === "string") mailbox.forwardings.set(forwarding_to.toLowerCase(), forwardingRow(forwarding_to.toLowerCase()))
        domain.mailboxes.set(local, mailbox)
        return send(200, view(mailbox))
      }
      const mailbox = domain.mailboxes.get(parts[3]!.toLowerCase())
      if (!mailbox) return notFound("mailbox", parts[3])
      const address = String(mailbox.row.address)
      if (parts.length === 4) {
        if (method === "GET") return send(200, view(mailbox))
        if (method === "PUT") {
          const { password, ...fields } = body
          if (typeof password === "string") passwords.set(address, password)
          for (const [key, value] of Object.entries(fields)) if (!["local_part", "domain_name", "address", "identities", "forwardings", "storage_usage", "is_active", "activated_at", "changed_at", "expireable"].includes(key)) mailbox.row[key] = value
          mailbox.row.changed_at = shown(Date.now())
          return send(200, view(mailbox))
        }
        if (method === "DELETE") { domain.mailboxes.delete(parts[3]!.toLowerCase()); return removed(view(mailbox)) }
        return notFound()
      }
      if (parts.length === 5 && parts[4] === "usage" && method === "GET") return send(200, { incoming: 12, outgoing: 3, storage: 152.38 })
      if (parts[4] === "identities") {
        if (parts.length === 5) {
          if (method === "GET") return send(200, { identities: [...mailbox.identities.values()] })
          if (method !== "POST") return notFound()
          const local = String(body.local_part ?? "").toLowerCase()
          if (!local || !body.name) return bad("local_part and name can't be blank")
          if (taken(local)) return bad("local_part has already been taken")
          const use = String(body.password_use ?? "none")
          if (use === "custom" && !body.password) return bad("password can't be blank")
          const { password, ...fields } = body
          if (typeof password === "string") passwords.set(`${local}@${name}`, password)
          const row = identityRow(name, local, { ...fields, local_part: local, password_use: use })
          mailbox.identities.set(local, row)
          return send(200, row)
        }
        const identity = mailbox.identities.get(parts[5]!.toLowerCase())
        if (!identity || parts.length !== 6) return notFound("mailbox identity", parts[5])
        if (method === "GET") return send(200, identity)
        if (method === "PUT") { const { password, ...fields } = body; if (typeof password === "string") passwords.set(String(identity.address), password); Object.assign(identity, fields); return send(200, identity) }
        if (method === "DELETE") { mailbox.identities.delete(parts[5]!.toLowerCase()); return removed(identity) }
        return notFound()
      }
      if (parts[4] === "forwardings") {
        if (parts.length === 5) {
          if (method === "GET") return send(200, { forwardings: [...mailbox.forwardings.values()] })
          if (method !== "POST") return notFound()
          const target = String(body.address ?? "").toLowerCase()
          if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(target)) return bad("address is invalid")
          if (mailbox.forwardings.size >= 25) return bad("too many forwardings")
          // Active domains of the same organization need no confirmation (Migadu's forwarding guide).
          const own = domains.get(target.slice(target.indexOf("@") + 1))
          const row = forwardingRow(target, { ...(own?.row.state === "active" && { confirmation_sent_at: null, confirmed_at: iso(Date.now()) }), ...(typeof body.expires_on === "string" && { expires_on: body.expires_on }), ...(body.remove_upon_expiry !== undefined && { remove_upon_expiry: body.remove_upon_expiry }) })
          mailbox.forwardings.set(target, row)
          return send(200, row)
        }
        const forwarding = mailbox.forwardings.get(parts[5]!.toLowerCase())
        if (!forwarding || parts.length !== 6) return notFound()
        if (method === "GET") return send(200, forwarding)
        if (method === "PUT") {
          if (typeof body.expires_on === "string" && body.expires_on <= date(Date.now())) return bad("expires_on must be in the future")
          for (const key of ["is_active", "expires_on", "remove_upon_expiry"]) if (key in body) forwarding[key] = body[key]
          return send(200, forwarding)
        }
        if (method === "DELETE") { mailbox.forwardings.delete(parts[5]!.toLowerCase()); return removed(forwarding) }
        return notFound()
      }
      return notFound()
    }
    if (section === "aliases") {
      if (parts.length === 3) {
        if (method === "GET") return send(200, { address_aliases: [...domain.aliases.values()] })
        if (method !== "POST") return notFound()
        const local = String(body.local_part ?? "").toLowerCase()
        const destinations = list(body.destinations).map(item => item.toLowerCase())
        if (!local || !destinations.length) return bad("local_part and destinations can't be blank")
        if (!sameDomain(destinations)) return bad("destinations must be on the same domain")
        if (taken(local)) return bad("local_part has already been taken")
        // Seen on the real API: an alias created without is_internal answers "is_internal": null.
        const row = aliasRow(name, local, destinations, { is_internal: body.is_internal === undefined ? null : bool(body.is_internal, false), ...(typeof body.expires_on === "string" && { expires_on: body.expires_on, expireable: true }), ...(body.remove_upon_expiry !== undefined && { remove_upon_expiry: bool(body.remove_upon_expiry, false) }) })
        domain.aliases.set(local, row)
        return send(200, row)
      }
      const alias = domain.aliases.get(parts[3]!.toLowerCase())
      if (!alias || parts.length !== 4) return notFound("alias", parts[3])
      if (method === "GET") return send(200, alias)
      if (method === "PUT") {
        if (body.destinations !== undefined) {
          const destinations = list(body.destinations).map(item => item.toLowerCase())
          if (!destinations.length || !sameDomain(destinations)) return bad("destinations must be addresses on the same domain")
          alias.destinations = destinations
        }
        for (const key of ["is_internal", "expires_on", "remove_upon_expiry"]) if (key in body) alias[key] = body[key]
        if (typeof alias.expires_on === "string") alias.expireable = true
        return send(200, alias)
      }
      if (method === "DELETE") { domain.aliases.delete(parts[3]!.toLowerCase()); return removed(alias) }
      return notFound()
    }
    if (section === "rewrites") {
      if (parts.length === 3) {
        if (method === "GET") return send(200, { rewrites: [...domain.rewrites.values()] })
        if (method !== "POST") return notFound()
        const slug = String(body.name ?? "")
        const destinations = list(body.destinations).map(item => item.toLowerCase())
        if (!slug || !body.local_part_rule || !destinations.length) return bad("name, local_part_rule and destinations can't be blank")
        if (domain.rewrites.has(slug)) return bad("name has already been taken")
        const row = { name: slug, order_num: Math.max(0, ...[...domain.rewrites.values()].map(item => Number(item.order_num))) + 1, local_part_rule: String(body.local_part_rule), destinations }
        domain.rewrites.set(slug, row)
        return send(200, row)
      }
      const rewrite = domain.rewrites.get(parts[3]!)
      if (!rewrite || parts.length !== 4) return notFound()
      if (method === "GET") return send(200, rewrite)
      if (method === "PUT") {
        if (body.destinations !== undefined) rewrite.destinations = list(body.destinations).map(item => item.toLowerCase())
        for (const key of ["local_part_rule", "order_num"]) if (key in body) rewrite[key] = body[key]
        if (typeof body.name === "string" && body.name !== rewrite.name) { domain.rewrites.delete(String(rewrite.name)); rewrite.name = body.name; domain.rewrites.set(body.name, rewrite) }
        return send(200, rewrite)
      }
      if (method === "DELETE") { domain.rewrites.delete(parts[3]!); return removed(rewrite) }
      return notFound()
    }
    return notFound()
  })
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve))
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/v1`
  return {
    base, domains, log, passwords, options: settings, admin, keyFor,
    setDns: (name, ok) => { const domain = domains.get(name); if (domain) domain.dnsFailing = ok === true ? [] : ok === false ? [...RECORD_CHECKS] : [...ok] },
    async stop() { server.closeAllConnections?.(); await new Promise(resolve => server.close(resolve)) },
  }
}
