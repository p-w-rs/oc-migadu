// The Migadu actions agents can run (migadu_find_actions / migadu_run): every documented API operation, with the
// permission it needs, plus read-only helpers for keeping an organization tidy (overview, find-address, audit,
// snapshot).
import type { MigaduApi } from "./api.js"
import { MigaduApiError } from "./api.js"
import { address, addressList, domainName, external, localPart, passwordFields, PASSWORD_HELP, segment, withoutSecrets, type Account, type Capability } from "./model.js"

export interface ActionContext { readonly api: MigaduApi; readonly account: Account; readonly signal?: AbortSignal }
export type Args = Record<string, unknown>
export type Group = "domains" | "mailboxes" | "identities" | "forwardings" | "aliases" | "rewrites" | "organization"

export interface Action {
  readonly name: string
  readonly group: Group
  readonly summary: string
  readonly parameters: Record<string, unknown>
  /** Permission these arguments need. */
  capability(args: Args): Capability
  /** What the approval prompt shows (never secrets). */
  describe?(args: Args): Record<string, unknown>
  /** Facts for the approval prompt that need a lookup first (e.g. what a delete would remove). */
  inspect?(ctx: ActionContext, args: Args): Promise<Record<string, unknown>>
  run(ctx: ActionContext, args: Args): Promise<unknown>
  /** Changes what the inventory shows (domains, mailbox counts). */
  readonly changes?: boolean
}

// ------------------------------------------------------------------ arguments

const fail = (message: string): never => { throw new Error(message) }
const required = (args: Args, key: string): string => typeof args[key] === "string" && (args[key] as string).trim() ? (args[key] as string).trim() : fail(`${key} is required`)
const object = (args: Args, key = "fields"): Record<string, unknown> => {
  const value = args[key]
  if (value === undefined) return {}
  if (!value || typeof value !== "object" || Array.isArray(value)) return fail(`${key} must be an object of fields to set`)
  return { ...(value as Record<string, unknown>) }
}
/** Agents never send passwords (see PASSWORD_HELP). */
export function refusePasswords(value: unknown): void {
  const found = passwordFields(value)
  if (found.length) fail(`${found.join(", ")}: ${PASSWORD_HELP}`)
}
const domainOf = (args: Args) => domainName(args.domain)
const localOf = (args: Args, domain: string, key = "local_part") => localPart(required(args, key), domain, key)
const dpath = (domain: string) => `/domains/${segment(domain)}`
const mpath = (domain: string, local: string) => `${dpath(domain)}/mailboxes/${segment(local)}`
const full = (args: Args) => args.full === true

// ------------------------------------------------------------------ schemas

const S = {
  domain: { type: "string", description: "Domain name, e.g. example.com" },
  local: { type: "string", description: "The part before @ (a full address on this domain also works)" },
  mailbox: { type: "string", description: "The mailbox it belongs to: its local part or full address" },
  full: { type: "boolean", description: "Every field instead of a compact summary" },
  destinations: { type: ["array", "string"], items: { type: "string" }, description: "Addresses mail goes to (array or comma-separated)" },
  expires: { type: "string", description: "Date YYYY-MM-DD (future dates only)" },
}
const params = (properties: Record<string, unknown>, needed: string[] = []) => ({ type: "object", properties, required: needed, additionalProperties: false })
const fieldsOf = (description: string) => ({ type: "object", additionalProperties: true, description })

const DOMAIN_FIELDS = "Fields to set. Organizing (permission domains-write): description, tags (list). Mail flow (domains-admin): spam_aggressiveness, greylisting_enabled, subject_rewriting_enabled, junk_subject_keyword_spam, mx_proxy_enabled, sender_denylist, sender_allowlist, recipient_denylist, catchall_destinations, mailbox_default_incoming_limit, mailbox_default_outgoing_limit, mailbox_default_storage_limit, mailbox_default_sending_enabled, mailbox_default_receiving_enabled, mailbox_default_imap_enabled, mailbox_default_pop3_enabled, mailbox_default_managesieve_enabled."
const MAILBOX_FIELDS = "Fields to set: name, is_internal (only Migadu's own servers may deliver to it), wildcard_sender, may_send, may_receive, may_access_imap, may_access_pop3, may_access_managesieve, password_recovery_email, spam_action, spam_aggressiveness, sender_denylist, sender_allowlist, recipient_denylist, delegations (other users who may access this mailbox), expires_on, remove_upon_expiry, daily_incoming_limit, daily_outgoing_limit, weekly_incoming_limit, weekly_outgoing_limit, monthly_incoming_limit, monthly_outgoing_limit. Not in Migadu's API documentation but used by its admin and third-party clients (may be ignored): autorespond_active, autorespond_subject, autorespond_body, autorespond_expires_on, footer_active, footer_plain_body, footer_html_body. Never a password."
const IDENTITY_FIELDS = "Fields to set: name, may_send, may_receive, may_access_imap, may_access_pop3, may_access_managesieve, password_use (\"none\": a sender persona only; \"mailbox\": signs in with the mailbox password; \"custom\" needs its own password, which only the user sets). Never a password."
const FORWARDING_FIELDS = "Fields to set: is_active, expires_on (future date YYYY-MM-DD), remove_upon_expiry."
const ALIAS_FIELDS = "Fields to set: destinations (array or comma-separated; Migadu allows only addresses on the same domain), is_internal, expires_on, remove_upon_expiry."
const REWRITE_FIELDS = "Fields to set: name (renames the rewrite), local_part_rule (pattern with *, e.g. shop-*), destinations, order_num (lower runs first)."

// ------------------------------------------------------------------ compact views

type Row = Record<string, unknown>
const pick = (item: Row, keys: string[]) => Object.fromEntries(keys.filter(key => item[key] !== undefined && item[key] !== null && !(Array.isArray(item[key]) && (item[key] as unknown[]).length === 0) && item[key] !== "").map(key => [key, item[key]]))
const addressesOf = (value: unknown): string[] => Array.isArray(value) ? value.map(item => typeof item === "string" ? item : (item as Row)?.address as string).filter(Boolean) : []
const compact = {
  domain: (item: Row) => pick(item, ["name", "state", "description", "tags", "can_send", "can_receive", "hosted_dns", "catchall_destinations", "activated_at"]),
  mailbox: (item: Row) => ({ ...pick(item, ["address", "name", "is_active", "is_internal", "may_send", "may_receive", "storage_usage", "password_recovery_email", "expires_on", "delegations"]), ...(addressesOf(item.identities).length && { identities: addressesOf(item.identities) }), ...(addressesOf(item.forwardings).length && { forwardings: addressesOf(item.forwardings) }) }),
  identity: (item: Row) => pick(item, ["address", "name", "may_send", "may_receive", "password_use"]),
  forwarding: (item: Row) => pick(item, ["address", "is_active", "confirmed_at", "confirmation_sent_at", "blocked_at", "expires_on", "remove_upon_expiry"]),
  alias: (item: Row) => pick(item, ["address", "destinations", "is_internal", "expires_on", "remove_upon_expiry"]),
  rewrite: (item: Row) => pick(item, ["name", "local_part_rule", "destinations", "order_num"]),
}
const listed = (items: Row[], view: (item: Row) => Row, args: Args, extra: Row = {}) => ({ ...extra, count: items.length, items: full(args) ? items.map(item => withoutSecrets(item)) : items.map(view) })

// ------------------------------------------------------------------ the catalog

function destinationsCapability(args: Args, write: Capability): Capability {
  try {
    const domain = domainOf(args)
    const fields = object(args)
    const list = args.destinations ?? fields.destinations
    if (list !== undefined && external(addressList(list), domain).length) return "forwardings-write"
  } catch {}
  return write
}

const domainActions: Action[] = [
  {
    name: "list-domains", group: "domains", summary: "All domains of the organization (those this Migadu user may see) with their state.",
    parameters: params({ full: S.full }), capability: () => "domains-read",
    run: async (ctx, args) => listed(await ctx.api.list<Row>("/domains", ctx.signal), compact.domain, args),
  },
  {
    name: "get-domain", group: "domains", summary: "One domain's settings: state, spam settings, allow/deny lists, catch-all, mailbox defaults.",
    parameters: params({ domain: S.domain }, ["domain"]), capability: () => "domains-read",
    run: async (ctx, args) => withoutSecrets(await ctx.api.request("GET", dpath(domainOf(args)), undefined, ctx.signal)),
  },
  {
    name: "create-domain", group: "domains", changes: true,
    summary: "Add a domain to the organization (inactive until its DNS records are set and it is activated). Uses external DNS and creates the required postmaster/abuse/admin addresses unless told otherwise.",
    parameters: params({ domain: S.domain, create_default_addresses: { type: "boolean", description: "Create postmaster, abuse and admin addresses (default true; standards require them)" }, hosted_dns: { type: "boolean", description: "Migadu's DNS hosting (default false; Migadu recommends against it and plans to stop offering it)" }, description: { type: "string" }, tags: { type: "array", items: { type: "string" } } }, ["domain"]),
    capability: () => "domains-admin", describe: args => ({ operation: "add a domain", domain: args.domain }),
    run: async (ctx, args) => {
      const body = { name: domainOf(args), create_default_addresses: args.create_default_addresses !== false, hosted_dns: args.hosted_dns === true, ...(typeof args.description === "string" && { description: args.description }), ...(Array.isArray(args.tags) && { tags: args.tags }) }
      const created = withoutSecrets(await ctx.api.request<Row>("POST", "/domains", body, ctx.signal))
      return { created, next: `Set the DNS records from domain-dns-records (domain=${body.name}) at your DNS provider, check with domain-diagnostics, then activate-domain.` }
    },
  },
  {
    name: "update-domain", group: "domains", changes: true,
    summary: "Change a domain's settings (PATCH: only the fields given change). Tags and description are organizing data; everything else changes how mail is handled.",
    parameters: params({ domain: S.domain, fields: fieldsOf(DOMAIN_FIELDS) }, ["domain", "fields"]),
    capability: args => { const keys = Object.keys(object(args)); return keys.length && keys.every(key => key === "tags" || key === "description") ? "domains-write" : "domains-admin" },
    describe: args => ({ domain: args.domain, fields: Object.keys(object(args)).join(", ") }),
    run: async (ctx, args) => {
      const fields = object(args)
      if (!Object.keys(fields).length) fail("fields must name at least one setting")
      refusePasswords(fields)
      for (const key of ["name", "state", "can_send", "can_receive", "can_access", "activated_at", "deactivated_at"]) if (key in fields) fail(`${key} is read-only`)
      return withoutSecrets(await ctx.api.request("PATCH", dpath(domainOf(args)), fields, ctx.signal))
    },
  },
  {
    name: "domain-dns-records", group: "domains", summary: "The DNS records Migadu needs for a domain: MX, SPF, DKIM (CNAMEs), DMARC and the verification TXT.",
    parameters: params({ domain: S.domain }, ["domain"]), capability: () => "domains-read",
    run: async (ctx, args) => ctx.api.request("GET", `${dpath(domainOf(args))}/records`, undefined, ctx.signal),
  },
  {
    name: "domain-diagnostics", group: "domains", summary: "Migadu's check of a domain's DNS against the records it needs (run after changing DNS).",
    parameters: params({ domain: S.domain }, ["domain"]), capability: () => "domains-read",
    run: async (ctx, args) => ctx.api.request("GET", `${dpath(domainOf(args))}/diagnostics`, undefined, ctx.signal),
  },
  {
    name: "activate-domain", group: "domains", changes: true, summary: "Activate a domain once its DNS records pass diagnostics (Migadu re-checks DNS and refuses if they do not).",
    parameters: params({ domain: S.domain }, ["domain"]), capability: () => "domains-admin", describe: args => ({ operation: "activate a domain", domain: args.domain }),
    run: async (ctx, args) => {
      const domain = domainOf(args)
      try { return withoutSecrets(await ctx.api.request("GET", `${dpath(domain)}/activate`, undefined, ctx.signal)) }
      catch (error) {
        if (error instanceof MigaduApiError && error.status === 422) fail(`${error.message} Compare domain-dns-records with domain-diagnostics for ${domain}; DNS changes can take a while to be visible.`)
        throw error
      }
    },
  },
  {
    name: "domain-usage", group: "domains", summary: "Today's message counts and storage for a domain (storage in gigabytes).",
    parameters: params({ domain: S.domain }, ["domain"]), capability: () => "domains-read",
    run: async (ctx, args) => ({ ...(await ctx.api.request<Row>("GET", `${dpath(domainOf(args))}/usage`, undefined, ctx.signal)), unit: "storage in GB" }),
  },
]

const mailboxActions: Action[] = [
  {
    name: "list-mailboxes", group: "mailboxes", summary: "Mailboxes of a domain with their identities, forwardings and storage.",
    parameters: params({ domain: S.domain, full: S.full }, ["domain"]), capability: () => "mailboxes-read",
    run: async (ctx, args) => { const domain = domainOf(args); return listed(await ctx.api.list<Row>(`${dpath(domain)}/mailboxes`, ctx.signal), compact.mailbox, args, { domain }) },
  },
  {
    name: "get-mailbox", group: "mailboxes", summary: "One mailbox: settings, identities, forwardings, limits, storage.",
    parameters: params({ domain: S.domain, local_part: S.local }, ["domain", "local_part"]), capability: () => "mailboxes-read",
    run: async (ctx, args) => { const domain = domainOf(args); return withoutSecrets(await ctx.api.request("GET", mpath(domain, localOf(args, domain)), undefined, ctx.signal)) },
  },
  {
    name: "create-mailbox", group: "mailboxes", changes: true,
    summary: "Create a mailbox. Migadu emails an invitation to password_recovery_email so the person sets their own password (agents never set passwords). forwarding_to also copies its mail to an external address.",
    parameters: params({
      domain: S.domain, local_part: S.local, name: { type: "string", description: "Display name (shown in the admin and as sender name)" },
      password_recovery_email: { type: "string", description: "Where the invitation goes (an address the person reads today, not the new one)" },
      forwarding_to: { type: "string", description: "Optional external address that gets a copy of all mail (needs forwardings-write; the recipient must confirm)" },
      fields: fieldsOf(MAILBOX_FIELDS),
    }, ["domain", "local_part", "name", "password_recovery_email"]),
    capability: args => args.forwarding_to !== undefined || "forwarding_to" in object(args) ? "forwardings-write" : "mailboxes-write",
    describe: args => ({ operation: "create a mailbox", address: `${args.local_part}@${args.domain}`, invitation: args.password_recovery_email, ...(args.forwarding_to !== undefined && { forwardsTo: args.forwarding_to }) }),
    run: async (ctx, args) => {
      const domain = domainOf(args)
      const fields = object(args)
      refusePasswords({ ...args, fields })
      if (fields.password_method !== undefined && fields.password_method !== "invitation") fail(`password_method must be "invitation". ${PASSWORD_HELP}`)
      const body: Row = {
        ...fields, local_part: localOf(args, domain), name: required(args, "name"), password_method: "invitation",
        password_recovery_email: address(required(args, "password_recovery_email"), "password_recovery_email"),
        ...(args.forwarding_to !== undefined && { forwarding_to: address(args.forwarding_to, "forwarding_to") }),
      }
      const created = withoutSecrets(await ctx.api.request<Row>("POST", `${dpath(domain)}/mailboxes`, body, ctx.signal))
      return { created, note: `Migadu sends an invitation to ${body.password_recovery_email}; the mailbox owner sets the password from it.${body.forwarding_to ? ` ${body.forwarding_to} must confirm the forwarding before copies arrive.` : ""}` }
    },
  },
  {
    name: "update-mailbox", group: "mailboxes", changes: true, summary: "Change a mailbox's settings (only the fields given change). Not for passwords (see migadu_request_password).",
    parameters: params({ domain: S.domain, local_part: S.local, fields: fieldsOf(MAILBOX_FIELDS) }, ["domain", "local_part", "fields"]),
    capability: () => "mailboxes-write", describe: args => ({ address: `${args.local_part}@${args.domain}`, fields: Object.keys(object(args)).join(", ") }),
    run: async (ctx, args) => {
      const domain = domainOf(args)
      const fields = object(args)
      if (!Object.keys(fields).length) fail("fields must name at least one setting")
      refusePasswords(fields)
      if ("forwarding_to" in fields) fail("forwarding_to only works when creating a mailbox; use create-forwarding")
      return withoutSecrets(await ctx.api.request("PUT", mpath(domain, localOf(args, domain)), fields, ctx.signal))
    },
  },
  {
    name: "delete-mailbox", group: "mailboxes", changes: true, summary: "Delete a mailbox AND ALL ITS MAIL (cannot be undone; its identities and forwardings go with it). Prefer disabling (may_receive/may_send false) or an alias to another mailbox when unsure.",
    parameters: params({ domain: S.domain, local_part: S.local }, ["domain", "local_part"]), capability: () => "mailboxes-delete",
    describe: args => ({ operation: "DELETE a mailbox and all its mail (cannot be undone)", address: `${args.local_part}@${args.domain}` }),
    inspect: async (ctx, args) => {
      const domain = domainOf(args)
      const mailbox = await ctx.api.request<Row>("GET", mpath(domain, localOf(args, domain)), undefined, ctx.signal)
      return { storage: `${mailbox.storage_usage ?? "?"} GB of mail`, identities: addressesOf(mailbox.identities).join(", ") || "none", forwardings: addressesOf(mailbox.forwardings).join(", ") || "none" }
    },
    run: async (ctx, args) => { const domain = domainOf(args); return ctx.api.delete(mpath(domain, localOf(args, domain)), ctx.signal) },
  },
  {
    name: "mailbox-usage", group: "mailboxes", summary: "Today's message counts and storage for a mailbox (storage in megabytes).",
    parameters: params({ domain: S.domain, local_part: S.local }, ["domain", "local_part"]), capability: () => "mailboxes-read",
    run: async (ctx, args) => { const domain = domainOf(args); return { ...(await ctx.api.request<Row>("GET", `${mpath(domain, localOf(args, domain))}/usage`, undefined, ctx.signal)), unit: "storage in MB" } },
  },
]

const identityPath = (args: Args) => { const domain = domainOf(args); return { domain, base: `${mpath(domain, localOf(args, domain, "mailbox"))}/identities` } }
const identityActions: Action[] = [
  {
    name: "list-identities", group: "identities", summary: "Identities of a mailbox: extra addresses it can send (and receive) as.",
    parameters: params({ domain: S.domain, mailbox: S.mailbox, full: S.full }, ["domain", "mailbox"]), capability: () => "addresses-read",
    run: async (ctx, args) => listed(await ctx.api.list<Row>(identityPath(args).base, ctx.signal), compact.identity, args),
  },
  {
    name: "get-identity", group: "identities", summary: "One identity of a mailbox.",
    parameters: params({ domain: S.domain, mailbox: S.mailbox, local_part: S.local }, ["domain", "mailbox", "local_part"]), capability: () => "addresses-read",
    run: async (ctx, args) => { const { domain, base } = identityPath(args); return withoutSecrets(await ctx.api.request("GET", `${base}/${segment(localOf(args, domain))}`, undefined, ctx.signal)) },
  },
  {
    name: "create-identity", group: "identities",
    summary: "Add an identity (another address on the same domain) to a mailbox: password_use \"none\" (default) is a sender persona; \"mailbox\" also lets it sign in with the mailbox password.",
    parameters: params({ domain: S.domain, mailbox: S.mailbox, local_part: S.local, name: { type: "string", description: "Sender name" }, fields: fieldsOf(IDENTITY_FIELDS) }, ["domain", "mailbox", "local_part", "name"]),
    capability: () => "addresses-write", describe: args => ({ operation: "add an identity", identity: `${args.local_part}@${args.domain}`, mailbox: args.mailbox }),
    run: async (ctx, args) => {
      const { domain, base } = identityPath(args)
      const fields = object(args)
      refusePasswords({ ...args, fields })
      if (fields.password_use === "custom") fail(`password_use "custom" needs a password: create it with "none" or "mailbox", then ask the user to set its own password. ${PASSWORD_HELP}`)
      return withoutSecrets(await ctx.api.request("POST", base, { ...fields, local_part: localOf(args, domain), name: required(args, "name") }, ctx.signal))
    },
  },
  {
    name: "update-identity", group: "identities", summary: "Change an identity of a mailbox.",
    parameters: params({ domain: S.domain, mailbox: S.mailbox, local_part: S.local, fields: fieldsOf(IDENTITY_FIELDS) }, ["domain", "mailbox", "local_part", "fields"]),
    capability: () => "addresses-write", describe: args => ({ identity: `${args.local_part}@${args.domain}`, fields: Object.keys(object(args)).join(", ") }),
    run: async (ctx, args) => {
      const { domain, base } = identityPath(args)
      const fields = object(args)
      if (!Object.keys(fields).length) fail("fields must name at least one setting")
      refusePasswords(fields)
      if (fields.password_use === "custom") fail(`password_use "custom" needs a password. ${PASSWORD_HELP}`)
      return withoutSecrets(await ctx.api.request("PUT", `${base}/${segment(localOf(args, domain))}`, fields, ctx.signal))
    },
  },
  {
    name: "delete-identity", group: "identities", summary: "Remove an identity from a mailbox (mail to that address is then no longer accepted unless something else routes it).",
    parameters: params({ domain: S.domain, mailbox: S.mailbox, local_part: S.local }, ["domain", "mailbox", "local_part"]),
    capability: () => "addresses-delete", describe: args => ({ operation: "remove an identity", identity: `${args.local_part}@${args.domain}`, mailbox: args.mailbox }),
    run: async (ctx, args) => { const { domain, base } = identityPath(args); return ctx.api.delete(`${base}/${segment(localOf(args, domain))}`, ctx.signal) },
  },
]

const forwardingPath = (args: Args) => { const domain = domainOf(args); return `${mpath(domain, localOf(args, domain, "mailbox"))}/forwardings` }
const forwardingActions: Action[] = [
  {
    name: "list-forwardings", group: "forwardings", summary: "Forwardings of a mailbox: external addresses that get a copy of its mail, with confirmation state.",
    parameters: params({ domain: S.domain, mailbox: S.mailbox, full: S.full }, ["domain", "mailbox"]), capability: () => "forwardings-read",
    run: async (ctx, args) => listed(await ctx.api.list<Row>(forwardingPath(args), ctx.signal), compact.forwarding, args),
  },
  {
    name: "get-forwarding", group: "forwardings", summary: "One forwarding of a mailbox (by the target address).",
    parameters: params({ domain: S.domain, mailbox: S.mailbox, address: { type: "string", description: "The address mail is forwarded to" } }, ["domain", "mailbox", "address"]), capability: () => "forwardings-read",
    run: async (ctx, args) => ctx.api.request("GET", `${forwardingPath(args)}/${segment(address(args.address))}`, undefined, ctx.signal),
  },
  {
    name: "create-forwarding", group: "forwardings", summary: "Copy a mailbox's incoming mail to another address. Migadu emails that address to confirm; copies start after it does.",
    parameters: params({ domain: S.domain, mailbox: S.mailbox, address: { type: "string", description: "Where copies go" }, expires_on: S.expires, remove_upon_expiry: { type: "boolean" } }, ["domain", "mailbox", "address"]),
    capability: () => "forwardings-write", describe: args => ({ operation: "forward a mailbox's mail", mailbox: `${args.mailbox}`, to: args.address }),
    run: async (ctx, args) => {
      const created = await ctx.api.request<Row>("POST", forwardingPath(args), { address: address(args.address), ...(typeof args.expires_on === "string" && { expires_on: args.expires_on }), ...(typeof args.remove_upon_expiry === "boolean" && { remove_upon_expiry: args.remove_upon_expiry }) }, ctx.signal)
      return { created, note: `${address(args.address)} must confirm the forwarding from Migadu's email before copies arrive.` }
    },
  },
  {
    name: "update-forwarding", group: "forwardings", summary: "Pause, resume or set an expiry for a forwarding.",
    parameters: params({ domain: S.domain, mailbox: S.mailbox, address: { type: "string" }, fields: fieldsOf(FORWARDING_FIELDS) }, ["domain", "mailbox", "address", "fields"]),
    capability: () => "forwardings-write", describe: args => ({ mailbox: args.mailbox, to: args.address, fields: Object.keys(object(args)).join(", ") }),
    run: async (ctx, args) => {
      const fields = object(args)
      if (!Object.keys(fields).length) fail("fields must name at least one setting")
      return ctx.api.request("PUT", `${forwardingPath(args)}/${segment(address(args.address))}`, fields, ctx.signal)
    },
  },
  {
    name: "delete-forwarding", group: "forwardings", summary: "Stop forwarding a mailbox's mail to an address.",
    parameters: params({ domain: S.domain, mailbox: S.mailbox, address: { type: "string" } }, ["domain", "mailbox", "address"]),
    capability: () => "forwardings-delete", describe: args => ({ operation: "remove a forwarding", mailbox: args.mailbox, to: args.address }),
    run: async (ctx, args) => ctx.api.delete(`${forwardingPath(args)}/${segment(address(args.address))}`, ctx.signal),
  },
]

const aliasActions: Action[] = [
  {
    name: "list-aliases", group: "aliases", summary: "Aliases of a domain: addresses without a mailbox that deliver to other addresses on the domain.",
    parameters: params({ domain: S.domain, full: S.full }, ["domain"]), capability: () => "addresses-read",
    run: async (ctx, args) => { const domain = domainOf(args); return listed(await ctx.api.list<Row>(`${dpath(domain)}/aliases`, ctx.signal), compact.alias, args, { domain }) },
  },
  {
    name: "get-alias", group: "aliases", summary: "One alias and its destinations.",
    parameters: params({ domain: S.domain, local_part: S.local }, ["domain", "local_part"]), capability: () => "addresses-read",
    run: async (ctx, args) => { const domain = domainOf(args); return ctx.api.request("GET", `${dpath(domain)}/aliases/${segment(localOf(args, domain))}`, undefined, ctx.signal) },
  },
  {
    name: "create-alias", group: "aliases", summary: "Create an alias that delivers to one or more addresses on the same domain (expires_on makes it temporary, e.g. for a sign-up).",
    parameters: params({ domain: S.domain, local_part: S.local, destinations: S.destinations, is_internal: { type: "boolean", description: "Only accept mail sent through Migadu's own servers" }, expires_on: S.expires, remove_upon_expiry: { type: "boolean" } }, ["domain", "local_part", "destinations"]),
    capability: args => destinationsCapability(args, "addresses-write"), describe: args => ({ operation: "create an alias", alias: `${args.local_part}@${args.domain}`, destinations: Array.isArray(args.destinations) ? args.destinations.join(", ") : args.destinations }),
    run: async (ctx, args) => {
      const domain = domainOf(args)
      const body: Row = { local_part: localOf(args, domain), destinations: addressList(args.destinations), ...(typeof args.is_internal === "boolean" && { is_internal: args.is_internal }), ...(typeof args.expires_on === "string" && { expires_on: args.expires_on }), ...(typeof args.remove_upon_expiry === "boolean" && { remove_upon_expiry: args.remove_upon_expiry }) }
      return ctx.api.request("POST", `${dpath(domain)}/aliases`, body, ctx.signal)
    },
  },
  {
    name: "update-alias", group: "aliases", summary: "Change an alias's destinations or expiry.",
    parameters: params({ domain: S.domain, local_part: S.local, fields: fieldsOf(ALIAS_FIELDS) }, ["domain", "local_part", "fields"]),
    capability: args => destinationsCapability(args, "addresses-write"), describe: args => ({ alias: `${args.local_part}@${args.domain}`, fields: Object.keys(object(args)).join(", ") }),
    run: async (ctx, args) => {
      const domain = domainOf(args)
      const fields = object(args)
      if (!Object.keys(fields).length) fail("fields must name at least one setting")
      if (fields.destinations !== undefined) fields.destinations = addressList(fields.destinations)
      return ctx.api.request("PUT", `${dpath(domain)}/aliases/${segment(localOf(args, domain))}`, fields, ctx.signal)
    },
  },
  {
    name: "delete-alias", group: "aliases", summary: "Delete an alias (mail to it is then rejected unless a rewrite or the catch-all takes it).",
    parameters: params({ domain: S.domain, local_part: S.local }, ["domain", "local_part"]),
    capability: () => "addresses-delete", describe: args => ({ operation: "delete an alias", alias: `${args.local_part}@${args.domain}` }),
    run: async (ctx, args) => { const domain = domainOf(args); return ctx.api.delete(`${dpath(domain)}/aliases/${segment(localOf(args, domain))}`, ctx.signal) },
  },
]

const rewriteActions: Action[] = [
  {
    name: "list-rewrites", group: "rewrites", summary: "Rewrites of a domain: pattern rules (e.g. shop-*) that deliver matching addresses to destinations, in order.",
    parameters: params({ domain: S.domain, full: S.full }, ["domain"]), capability: () => "addresses-read",
    run: async (ctx, args) => { const domain = domainOf(args); return listed(await ctx.api.list<Row>(`${dpath(domain)}/rewrites`, ctx.signal), compact.rewrite, args, { domain }) },
  },
  {
    name: "get-rewrite", group: "rewrites", summary: "One rewrite (by its name).",
    parameters: params({ domain: S.domain, name: { type: "string", description: "The rewrite's name (slug)" } }, ["domain", "name"]), capability: () => "addresses-read",
    run: async (ctx, args) => ctx.api.request("GET", `${dpath(domainOf(args))}/rewrites/${segment(required(args, "name"))}`, undefined, ctx.signal),
  },
  {
    name: "create-rewrite", group: "rewrites", summary: "Create a rewrite: addresses whose local part matches local_part_rule (with *, e.g. shop-*) go to the destinations.",
    parameters: params({ domain: S.domain, name: { type: "string", description: "A short name (slug), e.g. shops" }, local_part_rule: { type: "string", description: "Pattern for the part before @, with * as wildcard" }, destinations: S.destinations }, ["domain", "name", "local_part_rule", "destinations"]),
    capability: args => destinationsCapability(args, "addresses-write"), describe: args => ({ operation: "create a rewrite", rule: `${args.local_part_rule}@${args.domain}`, destinations: Array.isArray(args.destinations) ? args.destinations.join(", ") : args.destinations }),
    run: async (ctx, args) => ctx.api.request("POST", `${dpath(domainOf(args))}/rewrites`, { name: required(args, "name"), local_part_rule: required(args, "local_part_rule"), destinations: addressList(args.destinations) }, ctx.signal),
  },
  {
    name: "update-rewrite", group: "rewrites", summary: "Change a rewrite's pattern, destinations, order or name.",
    parameters: params({ domain: S.domain, name: { type: "string" }, fields: fieldsOf(REWRITE_FIELDS) }, ["domain", "name", "fields"]),
    capability: args => destinationsCapability(args, "addresses-write"), describe: args => ({ rewrite: args.name, domain: args.domain, fields: Object.keys(object(args)).join(", ") }),
    run: async (ctx, args) => {
      const fields = object(args)
      if (!Object.keys(fields).length) fail("fields must name at least one setting")
      if (fields.destinations !== undefined) fields.destinations = addressList(fields.destinations)
      return ctx.api.request("PUT", `${dpath(domainOf(args))}/rewrites/${segment(required(args, "name"))}`, fields, ctx.signal)
    },
  },
  {
    name: "delete-rewrite", group: "rewrites", summary: "Delete a rewrite.",
    parameters: params({ domain: S.domain, name: { type: "string" } }, ["domain", "name"]),
    capability: () => "addresses-delete", describe: args => ({ operation: "delete a rewrite", rewrite: args.name, domain: args.domain }),
    run: async (ctx, args) => ctx.api.delete(`${dpath(domainOf(args))}/rewrites/${segment(required(args, "name"))}`, ctx.signal),
  },
]

// ------------------------------------------------------------------ organization helpers

interface DomainData { domain: Row; mailboxes: Row[]; aliases: Row[]; rewrites: Row[] }

async function domainsFor(ctx: ActionContext, args: Args): Promise<Row[]> {
  if (args.domain !== undefined) return [await ctx.api.request<Row>("GET", dpath(domainOf(args)), undefined, ctx.signal)]
  return ctx.api.list<Row>("/domains", ctx.signal)
}

async function load(ctx: ActionContext, domain: Row): Promise<DomainData> {
  const name = String(domain.name)
  const [mailboxes, aliases, rewrites] = await Promise.all([
    ctx.api.list<Row>(`${dpath(name)}/mailboxes`, ctx.signal),
    ctx.api.list<Row>(`${dpath(name)}/aliases`, ctx.signal),
    ctx.api.list<Row>(`${dpath(name)}/rewrites`, ctx.signal),
  ])
  return { domain, mailboxes, aliases, rewrites }
}

/** Glob match for rewrite rules: * matches any run of characters. */
export function ruleMatches(rule: string, local: string): boolean {
  const pattern = new RegExp(`^${rule.toLowerCase().split("*").map(part => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`)
  return pattern.test(local.toLowerCase())
}

const localOfAddress = (value: string) => value.slice(0, value.lastIndexOf("@")).toLowerCase()
const dateOnly = (value: unknown) => typeof value === "string" && /^\d{4}-\d{2}-\d{2}/.test(value) ? value.slice(0, 10) : undefined
const daysUntil = (date: string) => Math.round((Date.parse(`${date}T00:00:00Z`) - Date.now()) / 86_400_000)

/** How mail to an address is routed, from data already loaded. */
export function route(data: DomainData, target: string): Row {
  const local = localOfAddress(target)
  const matches: Row[] = []
  const exact = (candidate: string) => {
    for (const mailbox of data.mailboxes) {
      if (String(mailbox.local_part ?? localOfAddress(String(mailbox.address ?? ""))).toLowerCase() === candidate) {
        matches.push({ kind: "mailbox", address: mailbox.address, delivers: mailbox.may_receive === false ? "nowhere: this mailbox may not receive" : "into this mailbox", ...(addressesOf(mailbox.forwardings).length && { alsoForwardsTo: addressesOf(mailbox.forwardings) }), ...(mailbox.is_internal === true && { internalOnly: true }) })
      }
      for (const identity of Array.isArray(mailbox.identities) ? mailbox.identities as unknown[] : []) {
        const identityAddress = typeof identity === "string" ? identity : String((identity as Row).address ?? "")
        if (identityAddress && localOfAddress(identityAddress) === candidate) {
          const receives = typeof identity === "object" && identity !== null ? (identity as Row).may_receive !== false : true
          matches.push({ kind: "identity", address: identityAddress, of: mailbox.address, delivers: receives ? `into ${mailbox.address}` : "nowhere: this identity may not receive" })
        }
      }
    }
    for (const alias of data.aliases) {
      if (String(alias.local_part ?? localOfAddress(String(alias.address ?? ""))).toLowerCase() === candidate) {
        matches.push({ kind: "alias", address: alias.address, delivers: `to ${addressesOf(alias.destinations).join(", ") || "(no destinations)"}`, ...(alias.is_internal === true && { internalOnly: true }), ...(dateOnly(alias.expires_on) && { expiresOn: dateOnly(alias.expires_on) }) })
      }
    }
  }
  exact(local)
  if (!matches.length && local.includes("+")) {
    exact(local.slice(0, local.indexOf("+")))
    for (const match of matches) match.via = "sub-address (the part after + is a tag)"
  }
  if (!matches.length) {
    const rewrite = [...data.rewrites].sort((a, b) => Number(a.order_num ?? 0) - Number(b.order_num ?? 0)).find(item => typeof item.local_part_rule === "string" && ruleMatches(item.local_part_rule, local))
    if (rewrite) matches.push({ kind: "rewrite", name: rewrite.name, rule: rewrite.local_part_rule, delivers: `to ${addressesOf(rewrite.destinations).join(", ")}` })
  }
  const catchall = addressesOf(data.domain.catchall_destinations)
  if (!matches.length) matches.push(catchall.length ? { kind: "catch-all", delivers: `to ${catchall.join(", ")}` } : { kind: "none", delivers: "nowhere: Migadu rejects mail to this address (no mailbox, identity, alias, rewrite or catch-all)" })
  return { address: target, routes: matches, note: "Order used: exact addresses (mailboxes, identities, aliases), then the part before + as a sub-address, then rewrites by order_num, then the catch-all." }
}

const REQUIRED_ADDRESSES = ["postmaster", "abuse"]

/** Findings for one domain (no API calls; diagnostics are passed in). */
export function auditDomain(data: DomainData, diagnostics?: unknown): Row[] {
  const name = String(data.domain.name)
  const findings: Row[] = []
  const add = (severity: "problem" | "warning" | "info", item: string, finding: string, fix?: string) => findings.push({ severity, domain: name, item, finding, ...(fix && { fix }) })
  if (data.domain.state !== undefined && data.domain.state !== "active") add("problem", name, `domain state is ${String(data.domain.state)}`, "set the records from domain-dns-records, check domain-diagnostics, then activate-domain")
  if (data.domain.can_receive === false) add("problem", name, "the domain cannot receive mail")
  if (data.domain.can_send === false) add("warning", name, "the domain cannot send mail")
  if (diagnostics !== undefined) {
    // Migadu does not document the diagnostics format: words that usually mean a failed check are reported for a look.
    const text = JSON.stringify(diagnostics)
    if (/"(failed|failure|missing|error|invalid|wrong|fail|not_found|mismatch)"|"(status|result|state)"\s*:\s*"(?!ok|pass|passed|valid|success|found|match)/i.test(text)) add("warning", name, `Migadu's DNS diagnostics may report a problem: ${text.slice(0, 500)}`, "compare domain-dns-records with domain-diagnostics, then fix the records at the DNS host")
  }
  // Every address that receives mail, for routing checks.
  const known = new Set<string>()
  const mailboxes = new Map<string, Row>()
  for (const mailbox of data.mailboxes) {
    known.add(String(mailbox.address ?? "").toLowerCase())
    mailboxes.set(String(mailbox.address ?? "").toLowerCase(), mailbox)
    for (const identity of addressesOf(mailbox.identities)) known.add(identity.toLowerCase())
  }
  for (const alias of data.aliases) known.add(String(alias.address ?? "").toLowerCase())
  for (const required of REQUIRED_ADDRESSES) {
    const routed = route(data, `${required}@${name}`).routes as Row[]
    if (routed[0]?.kind === "none") add("problem", `${required}@${name}`, `${required}@ does not exist (RFC 2142 expects it; mail providers report problems there)`, `create-alias local_part=${required} destinations=<an admin mailbox>`)
  }
  const catchall = addressesOf(data.domain.catchall_destinations)
  if (catchall.length) add("info", name, `catch-all delivers every unknown address to ${catchall.join(", ")} (it also collects spam to guessed addresses)`)
  const checkDestinations = (owner: string, list: string[]) => {
    for (const destination of list) {
      const lower = destination.toLowerCase()
      if (lower.endsWith(`@${name}`) && !known.has(lower) && (route(data, lower).routes as Row[])[0]?.kind === "none") add("problem", owner, `delivers to ${destination}, which does not exist`, "point it at an existing mailbox or remove it")
      else if (mailboxes.get(lower)?.may_receive === false) add("warning", owner, `delivers to ${destination}, a mailbox that may not receive mail`, "point it at a mailbox that receives, or turn receiving back on")
    }
  }
  for (const alias of data.aliases) {
    const destinations = addressesOf(alias.destinations)
    if (!destinations.length) add("problem", String(alias.address), "alias has no destinations")
    checkDestinations(String(alias.address), destinations)
    const expires = dateOnly(alias.expires_on)
    if (expires && daysUntil(expires) < 0) add("warning", String(alias.address), `expired on ${expires}${alias.remove_upon_expiry ? " (set to be removed)" : ""}`)
    else if (expires && daysUntil(expires) <= 14) add("info", String(alias.address), `expires on ${expires}${alias.remove_upon_expiry ? " and will be removed" : ""}`)
    if (data.mailboxes.some(mailbox => String(mailbox.address).toLowerCase() === String(alias.address).toLowerCase())) add("warning", String(alias.address), "an alias and a mailbox share this address")
  }
  for (const rewrite of data.rewrites) checkDestinations(`rewrite ${String(rewrite.name)} (${String(rewrite.local_part_rule)})`, addressesOf(rewrite.destinations))
  for (const mailbox of data.mailboxes) {
    const where = String(mailbox.address)
    if (mailbox.may_receive === false && mailbox.may_send === false) add("info", where, "mailbox can neither send nor receive (disabled?)", "delete it if it is no longer needed, after keeping any mail worth keeping")
    if (mailbox.wildcard_sender === true) add("warning", where, "wildcard_sender: this mailbox may send as any address on the domain")
    if (!mailbox.password_recovery_email) add("info", where, "no password recovery email set")
    const expires = dateOnly(mailbox.expires_on)
    if (expires && daysUntil(expires) <= 30) add(daysUntil(expires) < 0 ? "warning" : "info", where, `mailbox expires on ${expires}${mailbox.remove_upon_expiry ? " and will be removed with its mail" : ""}`)
    for (const forwarding of Array.isArray(mailbox.forwardings) ? mailbox.forwardings as Row[] : []) {
      if (typeof forwarding !== "object" || forwarding === null) continue
      const target = String(forwarding.address)
      if (forwarding.blocked_at) add("problem", where, `forwarding to ${target} is blocked (since ${String(forwarding.blocked_at)})`, "check the target address; remove or recreate the forwarding")
      else if (!forwarding.confirmed_at) {
        const sent = typeof forwarding.confirmation_sent_at === "string" ? Date.parse(forwarding.confirmation_sent_at) : Number.NaN
        add(Number.isFinite(sent) && Date.now() - sent > 7 * 86_400_000 ? "warning" : "info", where, `forwarding to ${target} is not confirmed yet${Number.isFinite(sent) ? ` (asked ${new Date(sent).toISOString().slice(0, 10)})` : ""}`, "the target must click the link in Migadu's email; resend by deleting and recreating it")
      } else if (forwarding.is_active === false) add("info", where, `forwarding to ${target} is paused`)
    }
  }
  return findings
}

const organizationActions: Action[] = [
  {
    name: "overview", group: "organization", summary: "The whole organization (or one domain) at a glance: domains, mailboxes with identities and forwardings, aliases, rewrites, catch-all. Read-only; about 3 requests per domain.",
    parameters: params({ domain: S.domain }), capability: () => "domains-read",
    run: async (ctx, args) => {
      const result = []
      for (const domain of await domainsFor(ctx, args)) {
        const data = await load(ctx, domain)
        result.push({
          ...compact.domain(domain),
          mailboxes: data.mailboxes.map(compact.mailbox),
          aliases: data.aliases.map(item => `${String(item.address)} → ${addressesOf(item.destinations).join(", ")}${dateOnly(item.expires_on) ? ` (expires ${dateOnly(item.expires_on)})` : ""}`),
          rewrites: [...data.rewrites].sort((a, b) => Number(a.order_num ?? 0) - Number(b.order_num ?? 0)).map(item => `${String(item.order_num ?? "")}. ${String(item.local_part_rule)}@${String(domain.name)} → ${addressesOf(item.destinations).join(", ")} (${String(item.name)})`),
        })
      }
      return { domains: result }
    },
  },
  {
    name: "find-address", group: "organization", summary: "Where mail to an address goes (mailbox, identity, alias, sub-address, rewrite, catch-all, or rejected), and what else uses it. Use before creating or removing addresses.",
    parameters: params({ address: { type: "string", description: "e.g. bob@example.com or shop-amazon@example.com" } }, ["address"]), capability: () => "addresses-read",
    run: async (ctx, args) => {
      const target = address(args.address)
      const domain = target.slice(target.lastIndexOf("@") + 1)
      let row: Row
      try { row = await ctx.api.request<Row>("GET", dpath(domain), undefined, ctx.signal) }
      catch (error) { if (error instanceof MigaduApiError && error.status === 404) return { address: target, routes: [], note: `${domain} is not a domain of this Migadu organization (or this user may not see it).` }; throw error }
      const data = await load(ctx, row)
      const usedBy = [
        ...data.aliases.filter(item => addressesOf(item.destinations).map(value => value.toLowerCase()).includes(target)).map(item => `alias ${String(item.address)}`),
        ...data.rewrites.filter(item => addressesOf(item.destinations).map(value => value.toLowerCase()).includes(target)).map(item => `rewrite ${String(item.name)}`),
        ...(addressesOf(row.catchall_destinations).map(value => value.toLowerCase()).includes(target) ? ["the catch-all"] : []),
      ]
      return { ...route(data, target), ...(usedBy.length && { receivesMailFrom: usedBy }) }
    },
  },
  {
    name: "audit", group: "organization", summary: "Health check of the organization (or one domain): inactive domains, failing DNS, missing postmaster/abuse, aliases or rewrites pointing nowhere, expiring addresses, unconfirmed or blocked forwardings, risky settings. Read-only; about 4 requests per domain.",
    parameters: params({ domain: S.domain, dns: { type: "boolean", description: "Include Migadu's DNS diagnostics (default true; one more request per domain)" } }), capability: () => "domains-read",
    run: async (ctx, args) => {
      const findings: Row[] = []
      const domains = await domainsFor(ctx, args)
      for (const domain of domains) {
        const data = await load(ctx, domain)
        const diagnostics = args.dns === false ? undefined : await ctx.api.request("GET", `${dpath(String(domain.name))}/diagnostics`, undefined, ctx.signal).catch(error => ({ error: (error as Error).message }))
        findings.push(...auditDomain(data, diagnostics))
      }
      const order = { problem: 0, warning: 1, info: 2 } as Record<string, number>
      findings.sort((a, b) => (order[String(a.severity)] ?? 3) - (order[String(b.severity)] ?? 3))
      const count = (severity: string) => findings.filter(item => item.severity === severity).length
      return { domains: domains.length, problems: count("problem"), warnings: count("warning"), info: count("info"), findings }
    },
  },
  {
    name: "snapshot", group: "organization", summary: "The complete configuration (domains with every field, mailboxes, aliases, rewrites; never passwords) as JSON, for a backup or to compare later. Large; prefer overview to look around.",
    parameters: params({ domain: S.domain }), capability: () => "domains-read",
    run: async (ctx, args) => {
      const domains = []
      for (const domain of await domainsFor(ctx, args)) domains.push(withoutSecrets(await load(ctx, domain)))
      return { takenAt: new Date().toISOString(), account: ctx.account.email, domains }
    },
  },
]

export const ACTIONS: readonly Action[] = [...domainActions, ...mailboxActions, ...identityActions, ...forwardingActions, ...aliasActions, ...rewriteActions, ...organizationActions]

export function findAction(name: string): Action | undefined { return ACTIONS.find(action => action.name === name) }

/** Keyword search over names, groups and summaries (plural and singular both match). */
export function searchActions(query: string): Action[] {
  const words = query.toLowerCase().split(/[^a-z0-9]+/).filter(word => word.length > 1).map(word => word.replace(/(es|s)$/, ""))
  if (!words.length) return [...ACTIONS]
  const score = (action: Action) => {
    const name = `${action.name} ${action.group}`, text = `${name} ${action.summary}`.toLowerCase()
    return words.reduce((sum, word) => sum + (name.includes(word) ? 3 : text.includes(word) ? 1 : 0), 0)
  }
  return ACTIONS.map(action => [action, score(action)] as const).filter(([, s]) => s > 0).sort((a, b) => b[1] - a[1]).map(([action]) => action)
}
