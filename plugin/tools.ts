import type { ToolContext } from "@opencode/plugin/promise/tool"
import { ACTIONS, findAction, refusePasswords, searchActions, type Action } from "./actions.js"
import { MigaduApiError } from "./api.js"
import { classifyRest, KEYS_URL, mergeAccount, normalizeAccount, PASSWORD_HELP, validAccountId, withoutSecrets, type Account, type Discovery } from "./model.js"
import type { MigaduService } from "./service.js"

export const TOOL_NAMES = [
  "migadu_list", "migadu_find_actions", "migadu_run", "migadu_rest",
  "migadu_account_upsert", "migadu_account_remove", "migadu_request_key", "migadu_request_password", "migadu_refresh",
] as const

export interface ToolDefinition {
  readonly name: (typeof TOOL_NAMES)[number]
  readonly description: () => string
  readonly input: Record<string, unknown>
  readonly execute: (input: any, context: ToolContext) => Promise<{ content: string }>
}

const MAX_OUTPUT = 60_000
const json = (value: unknown) => ({ content: clip(JSON.stringify(value, null, 2)) })
const clip = (text: string) => text.length > MAX_OUTPUT ? `${text.slice(0, MAX_OUTPUT)}\n…[truncated ${text.length - MAX_OUTPUT} characters; narrow the request (one domain, full=false)]` : text
const summarize = (value: unknown) => { const text = JSON.stringify(value); return text.length > 400 ? `${text.slice(0, 400)}…` : text }
const ACCOUNT = { type: "string", description: "Account id or its Migadu email (optional when there is only one account)" }

export const USAGE = [
  "Load the 'migadu' skill before non-trivial Migadu work (organizing addresses, DNS and activation, deliverability, audits).",
  "Look around: migadu_run action=overview, audit or find-address. Change things: migadu_find_actions (keyword, then names=[...] for parameters) → migadu_run. migadu_rest for any API path (relative to https://api.migadu.com/v1).",
  "Never handle passwords: new mailboxes get an invitation email (password_recovery_email); the user sets passwords in Settings → Migadu. Deleting a mailbox deletes its mail: prefer disabling it or an alias.",
].join("\n")

function describeDomains(discovery: Discovery | undefined): string {
  const domains = discovery?.domains ?? []
  if (!domains.length) return "no domains"
  const one = (domain: NonNullable<Discovery["domains"]>[number]) => {
    const counts = [domain.mailboxes !== undefined && `${domain.mailboxes} mailboxes`, domain.aliases !== undefined && `${domain.aliases} aliases`, domain.rewrites ? `${domain.rewrites} rewrites` : undefined].filter(Boolean).join(", ")
    return `${domain.name} (${[domain.state ?? "?", counts].filter(Boolean).join(", ")})`
  }
  return `${domains.length} domain${domains.length === 1 ? "" : "s"}: ${domains.slice(0, 12).map(one).join("; ")}${domains.length > 12 ? `; …and ${domains.length - 12} more` : ""}`
}

export function inventory(accounts: readonly Account[], discovery: Record<string, Discovery>, signedIn: ReadonlySet<string>): string {
  if (!accounts.length) return "No Migadu accounts are configured yet. Create one with migadu_account_upsert (id and the Migadu login email), then migadu_request_key."
  return ["Migadu accounts (each is a Migadu login; its API key is never shown):", ...accounts.map(account => {
    const found = discovery[account.id]
    const state = !signedIn.has(account.id) ? "no API key yet (migadu_request_key)" : found?.checkedAt ? describeDomains(found) : "connected"
    return `  ${account.id} (${account.email}): ${state}${account.label ? ` — ${account.label}` : ""}${found?.error ? ` [problem: ${found.error.slice(0, 160)}]` : ""}`
  })].join("\n")
}

export function createTools(service: MigaduService): ToolDefinition[] {
  const caller = (context: ToolContext) => ({ sessionID: context.sessionID, agent: context.agent, source: { type: "tool" as const, messageID: context.messageID, id: context.id } })
  /** Asks the permission table; the prompt shows short strings only (never secrets). */
  const check = (context: ToolContext, capability: string, account: Account, metadata: Record<string, unknown> = {}) =>
    service.bridge.check({
      ...caller(context), capability, entities: [account.id],
      metadata: Object.fromEntries(Object.entries({ account: `${account.id} (${account.email})`, ...metadata }).filter(([, value]) => value !== undefined)
        .map(([key, value]) => [key, (typeof value === "string" ? value : JSON.stringify(value) ?? "").slice(0, 400)])),
    })

  const actionView = (action: Action) => ({ name: action.name, group: action.group, permission: action.capability({}), summary: action.summary })

  return [
    {
      name: "migadu_list",
      description: () => {
        const { accounts, discovery } = service.store.cached()
        return `${inventory(accounts, discovery, service.keyed())}\n${USAGE}\nCall this tool for live details and what you may do (allow / ask = the user is prompted / deny).`
      },
      input: { type: "object", properties: { account: ACCOUNT }, additionalProperties: false },
      execute: async (input: { account?: string }, context) => {
        const settings = await service.store.settings()
        const chosen = input.account ? [await service.pick(input.account)] : await service.store.list()
        const accounts = await Promise.all(chosen.map(async account => {
          const signedIn = await service.signedIn(account)
          const discovery = signedIn ? await service.freshen(account).catch(error => ({ error: (error as Error).message })) : await service.store.discovery(account.id)
          const may = Object.fromEntries(await Promise.all(["domains-read", "domains-write", "domains-admin", "mailboxes-write", "mailboxes-delete", "addresses-write", "addresses-delete", "forwardings-write"].map(async capability =>
            [capability, (await service.bridge.effect({ ...caller(context), capability, entity: account.id })).effect] as const)))
          const known = discovery as { domains?: unknown; error?: string; checkedAt?: string; countedAt?: string } | undefined
          return {
            id: account.id, email: account.email, ...(account.label && { label: account.label }), signedIn,
            ...(known?.domains !== undefined && { domains: known.domains }), ...(known?.checkedAt && { domainsListedAt: known.checkedAt }),
            ...(known?.countedAt && { countsFrom: known.countedAt }), ...(known?.error && { problem: known.error }),
            ...(!signedIn && { next: `migadu_request_key account=${account.id}` }),
            ...(settings.defaultAccount === account.id && { default: true }), youMay: may,
          }
        }))
        // Every request counts against Migadu's limit (about 60 per 2 minutes), shared by all accounts on this computer.
        return json({ accounts, requestBudget: await service.budget.status(), usage: USAGE })
      },
    },
    {
      name: "migadu_find_actions",
      description: () => `Find Migadu actions by keyword, e.g. 'mailbox', 'alias', 'forwarding', 'dns', 'activate', 'audit', 'where does mail go'. Returns names, the permission each needs and summaries; pass names=[...] for exact parameters before migadu_run. ${ACTIONS.length} actions.`,
      input: {
        type: "object",
        properties: { query: { type: "string", maxLength: 200 }, names: { type: "array", items: { type: "string" }, maxItems: 20 }, limit: { type: "integer", minimum: 1, maximum: 100 } },
        additionalProperties: false,
      },
      execute: async (input: { query?: string; names?: string[]; limit?: number }) => {
        if (input.names?.length) {
          return json({ actions: input.names.map(name => {
            const action = findAction(name)
            if (!action) { const near = searchActions(name.replace(/[-_]/g, " ")).slice(0, 5).map(item => item.name); return { name, missing: true, ...(near.length && { didYouMean: near }) } }
            return { ...actionView(action), parameters: action.parameters }
          }) })
        }
        const matches = searchActions(input.query ?? "").slice(0, input.limit ?? 25)
        return json({ total: ACTIONS.length, actions: matches.map(actionView), next: "Call migadu_find_actions names=[...] for parameters, then migadu_run." })
      },
    },
    {
      name: "migadu_run",
      description: () => "Run a Migadu action found with migadu_find_actions, e.g. action='overview' arguments={}, action='create-alias' arguments={domain:'example.com', local_part:'info', destinations:['alice@example.com']}. Deletes, mail-flow settings and copies to outside addresses may ask the user first.",
      input: {
        type: "object",
        properties: { account: ACCOUNT, action: { type: "string", minLength: 1, maxLength: 120 }, arguments: { type: "object", additionalProperties: true } },
        required: ["action"], additionalProperties: false,
      },
      execute: async (input: { account?: string; action: string; arguments?: Record<string, unknown> }, context) => {
        const account = await service.pick(input.account)
        const action = findAction(input.action)
        if (!action) {
          const near = searchActions(input.action.replace(/[-_]/g, " ")).slice(0, 5).map(item => item.name)
          throw new Error(`No action ${JSON.stringify(input.action)}.${near.length ? ` Did you mean: ${near.join(", ")}?` : ""} Use migadu_find_actions.`)
        }
        const args = input.arguments ?? {}
        refusePasswords(args)
        const api = service.api(account)
        await service.apiKey(account)
        const capability = action.capability(args)
        let facts: Record<string, unknown> = {}
        if (action.inspect && !capability.endsWith("-read")) {
          try { facts = await action.inspect({ api, account, signal: context.signal }, args) }
          catch (error) {
            if (error instanceof MigaduApiError && error.status === 404) throw error
            facts = { lookup: `could not check first: ${(error as Error).message.slice(0, 200)}` }
          }
        }
        await check(context, capability, account, { action: action.name, ...(action.describe ? action.describe(args) : { arguments: summarize(args) }), ...facts })
        const result = await action.run({ api, account, signal: context.signal }, args)
        if (action.changes || !capability.endsWith("-read")) await service.noteChange(account, action.name, args).catch(() => {})
        return json(withoutSecrets(result ?? { ok: true }))
      },
    },
    {
      name: "migadu_rest",
      description: () => "Call any Migadu API path (relative to https://api.migadu.com/v1), e.g. GET /domains, GET /domains/example.com/mailboxes/bob, PATCH /domains/example.com {tags:[...]}. Use when no action fits. Never send passwords.",
      input: {
        type: "object",
        properties: { account: ACCOUNT, method: { type: "string", enum: ["GET", "POST", "PUT", "PATCH", "DELETE"] }, path: { type: "string", minLength: 1, maxLength: 2000 }, body: {} },
        required: ["method", "path"], additionalProperties: false,
      },
      execute: async (input: { account?: string; method: string; path: string; body?: unknown }, context) => {
        const account = await service.pick(input.account)
        if (/^https?:/i.test(input.path) || !input.path.startsWith("/") || input.path.includes("..")) throw new Error("path must start with / and be relative to the API base, e.g. /domains/example.com/aliases")
        const path = input.path.replace(/^\/v1(?=\/)/, "")
        if (input.body !== undefined) refusePasswords(input.body)
        await service.apiKey(account)
        const capability = classifyRest(input.method, path, input.body)
        await check(context, capability, account, { request: `${input.method} ${path}`, ...(input.body !== undefined && { body: summarize(input.body) }) })
        const api = service.api(account)
        const data = input.method === "DELETE" ? await api.delete(path, context.signal) : await api.request(input.method, path, input.body, context.signal)
        // Keep the inventory right: a domain itself changed (added, tags…) → list the domains again (1 request);
        // a mailbox, alias or rewrite was created or deleted → move its count, like migadu_run does.
        const bare = path.split("?")[0]!.replace(/\/+$/, "")
        if (input.method !== "GET" && /^\/domains(\/[^/]+)?$/.test(bare)) void service.rediscover(account, { counts: false }).catch(() => {})
        const item = /^\/domains\/([^/]+)\/(mailboxes|aliases|rewrites)(\/[^/]+)?$/.exec(bare)
        if (item && ((input.method === "POST" && !item[3]) || (input.method === "DELETE" && item[3]))) {
          const kind = item[2] === "mailboxes" ? "mailbox" : item[2] === "aliases" ? "alias" : "rewrite"
          await service.noteChange(account, `${input.method === "POST" ? "create" : "delete"}-${kind}`, { domain: decodeURIComponent(item[1]!) }).catch(() => {})
        }
        return json(withoutSecrets(data ?? { ok: true }))
      },
    },
    {
      name: "migadu_account_upsert",
      description: () => "Create or update a Migadu account here (fields merge; null clears): one per Migadu login. email: the address the user signs in to Migadu with (the API key belongs to it). Never pass keys or passwords.",
      input: {
        type: "object",
        properties: {
          id: { type: "string", pattern: "^[A-Za-z0-9][A-Za-z0-9._-]*$", maxLength: 64, description: "Name chosen by the user, e.g. personal or work" },
          rename: { type: "string", pattern: "^[A-Za-z0-9][A-Za-z0-9._-]*$", maxLength: 64 },
          email: { type: "string", description: "The Migadu login (email address)" },
          label: { type: ["string", "null"] }, notes: { type: ["string", "null"] },
        },
        required: ["id"], additionalProperties: false,
      },
      execute: async (input: Record<string, unknown> & { id: string; rename?: string }, context) => {
        const { id, rename, ...patch } = input
        validAccountId(id)
        const existing = await service.store.get(id)
        const target = rename ?? id
        const draft = normalizeAccount({ ...mergeAccount(existing, patch), id: target })
        await check(context, "manage", draft, { operation: existing ? (target !== id ? `rename from ${id}` : "update") : "create" })
        if (rename !== undefined && !existing) throw new Error(`Cannot rename: no account ${id}`)
        const saved = await service.store.put(draft, existing && target !== id ? id : undefined)
        if (existing && target !== id) { await service.vault.renameEntity(id, target); await service.policy.renameEntity(id, target) }
        const signedIn = await service.signedIn(saved)
        if (signedIn && (!existing || existing.email !== saved.email)) void service.rediscover(saved).catch(() => {})
        return json({ saved, signedIn, ...(!signedIn && { next: `ask for the key: migadu_request_key account=${saved.id}` }) })
      },
    },
    {
      name: "migadu_account_remove",
      description: () => "Delete a Migadu account from this plugin with its stored key and permission settings. Asks the user by default. Changes nothing in Migadu (the API key stays valid until deleted in the Migadu admin).",
      input: { type: "object", properties: { account: { type: "string" } }, required: ["account"], additionalProperties: false },
      execute: async (input: { account: string }, context) => {
        const account = await service.pick(input.account)
        await check(context, "remove", account)
        await service.store.remove(account.id)
        await service.vault.deleteEntity(account.id)
        await service.policy.removeEntity(account.id)
        return json({ removed: account.id, note: `Its API key still exists in Migadu; delete it at ${KEYS_URL} if it is no longer needed.` })
      },
    },
    {
      name: "migadu_request_key",
      description: () => "Ask the user to enter the Migadu API key for an account. They enter it outside the chat; you only learn whether it is set.",
      input: { type: "object", properties: { account: ACCOUNT, purpose: { type: "string", maxLength: 300 } }, additionalProperties: false },
      execute: async (input: { account?: string; purpose?: string }) => {
        const account = await service.pick(input.account)
        return json({
          status: (await service.signedIn(account)) ? "set (the user may replace it)" : "unset",
          tellUser: `Please create an API key while signed in to Migadu as ${account.email} (${KEYS_URL}: My Account → API Keys → create, give it a name such as "OpenCode") and enter it in OpenCode (Settings → Migadu → ${account.id} → Enter key), or in a terminal in the oc-migadu folder: pixi run key-set ${account.id}${input.purpose ? ` — for: ${input.purpose}` : ""}`,
        })
      },
    },
    {
      name: "migadu_request_password",
      description: () => "Ask the user to set a mailbox's password themselves (agents never handle passwords). Returns what to tell them.",
      input: { type: "object", properties: { account: ACCOUNT, mailbox: { type: "string", description: "The mailbox address, e.g. bob@example.com" }, purpose: { type: "string", maxLength: 300 } }, required: ["mailbox"], additionalProperties: false },
      execute: async (input: { account?: string; mailbox: string; purpose?: string }) => {
        const account = await service.pick(input.account)
        return json({
          tellUser: `Please set the password for ${input.mailbox} in OpenCode (Settings → Migadu → ${account.id} → Set password), in a terminal in the oc-migadu folder (pixi run password-set ${account.id} ${input.mailbox}), or in the Migadu admin. Alternatively the mailbox owner can reset it from Migadu's invitation or recovery email.${input.purpose ? ` — for: ${input.purpose}` : ""}`,
          note: PASSWORD_HELP,
        })
      },
    },
    {
      name: "migadu_refresh",
      description: () => "Check an account again: domains, their state and counts (after the user entered a key or changed something in the Migadu admin).",
      input: { type: "object", properties: { account: ACCOUNT }, additionalProperties: false },
      execute: async (input: { account?: string }) => {
        const account = await service.pick(input.account)
        await service.apiKey(account)
        return json({ account: account.id, email: account.email, ...await service.rediscover(account) })
      },
    },
  ]
}
