import { join } from "node:path"
import { PolicyStore, Redactor, Vault, type PermissionBridge } from "oc-secure-kit"
import { MigaduApi, MigaduApiError, RequestBudget, DEFAULT_LIMIT } from "./api.js"
import { API_KEY, DEFAULT_API, SECRET_NAMES, address, domainName, segment, type Account, type Discovery, type DomainSummary } from "./model.js"
import { AccountStore } from "./store.js"

export const PLUGIN_ID = "oc-migadu"
export const VERSION = "1.1.0"
/** Domains whose mailbox, alias and rewrite counts a full check collects (3 requests each). */
const COUNTED_DOMAINS = 5
/** A full check (with counts) at most this often, shared by every OpenCode window through the local state file. */
export const FULL_CHECK_MS = 30 * 60_000
/** migadu_list reuses what is known for this long, then lists the domains again (1 request). */
const FRESH_MS = 10 * 60_000

const age = (discovery: Discovery | undefined) => discovery?.checkedAt ? Date.now() - Date.parse(discovery.checkedAt) : Number.POSITIVE_INFINITY

/** Accounts, vault, permissions, the request budget and one API client per account, for one data directory. */
export class MigaduService {
  readonly redactor = new Redactor()
  readonly budget: RequestBudget
  #bridge?: PermissionBridge
  #redactorStale = false
  #apis = new Map<string, MigaduApi>()
  #discovering = new Map<string, { work: Promise<Discovery>; counts: boolean }>()
  #keyed: ReadonlySet<string> = new Set()

  private constructor(
    readonly dir: string,
    readonly store: AccountStore,
    readonly vault: Vault,
    readonly policy: PolicyStore,
    readonly apiUrl: string,
    requestLimit: number,
  ) {
    this.budget = new RequestBudget(join(dir, "request-budget.json"), requestLimit)
  }

  static async open(dir: string, options: { apiUrl?: string; requestLimit?: number } = {}): Promise<MigaduService> {
    const [store, vault, policy] = await Promise.all([AccountStore.open(dir), Vault.open({ dir, plugin: PLUGIN_ID }), PolicyStore.open(dir)])
    const service = new MigaduService(dir, store, vault, policy, (options.apiUrl ?? DEFAULT_API).replace(/\/+$/, ""), options.requestLimit ?? DEFAULT_LIMIT)
    await service.refreshRedactor()
    vault.onChange(() => { service.#redactorStale = true })
    // An account's email may have changed: build its client again.
    store.onChange(() => { service.#apis.clear() })
    return service
  }

  attach(bridge: PermissionBridge): void { this.#bridge = bridge }
  get bridge(): PermissionBridge {
    if (!this.#bridge) throw new Error(`${PLUGIN_ID}: permissions are not set up`)
    return this.#bridge
  }

  async pick(id: string | undefined): Promise<Account> {
    const accounts = await this.store.list()
    if (id) {
      const found = accounts.find(account => account.id === id || account.email.toLowerCase() === id.toLowerCase())
      if (!found) throw new Error(`No Migadu account ${JSON.stringify(id)}. Accounts: ${accounts.map(account => `${account.id} (${account.email})`).join(", ") || "(none; create one with migadu_account_upsert)"}`)
      return found
    }
    if (accounts.length === 1) return accounts[0]!
    const fallback = (await this.store.settings()).defaultAccount
    if (fallback) { const found = accounts.find(account => account.id === fallback); if (found) return found }
    if (!accounts.length) throw new Error("No Migadu account is configured yet. Create one with migadu_account_upsert (id and the Migadu login email), then migadu_request_key.")
    throw new Error(`Several Migadu accounts exist (${accounts.map(account => `${account.id} = ${account.email}`).join(", ")}). Pass account=<id>; decide from the conversation or ask the user.`)
  }

  // ------------------------------------------------------------------ credentials

  async apiKey(account: Account): Promise<string> {
    const key = await this.vault.get(account.id, API_KEY)
    if (!key) throw new Error(`${account.id} has no Migadu API key yet: call migadu_request_key account=${account.id}, which tells the user how to enter it (OpenCode's Settings → Migadu, or pixi run key-set ${account.id}).`)
    return key
  }

  async signedIn(account: Account): Promise<boolean> { return this.vault.has(account.id, API_KEY) }

  async setApiKey(account: Account, key: string): Promise<void> {
    await this.vault.set(account.id, API_KEY, key.trim())
    this.#apis.delete(account.id)
    await this.refreshRedactor()
  }

  /** The account's API client. All clients share one request budget. */
  api(account: Account): MigaduApi {
    let api = this.#apis.get(account.id)
    if (!api || api.email !== account.email) {
      api = new MigaduApi(this.apiUrl, account.email, () => this.apiKey(account), this.budget)
      this.#apis.set(account.id, api)
    }
    return api
  }

  /**
   * Sets a mailbox's password. Only for the GUI and the terminal command, never for agents: the password goes from
   * the user to Migadu and is not stored.
   */
  async setMailboxPassword(account: Account, mailbox: string, password: string): Promise<void> {
    const full = address(mailbox, "mailbox address")
    if (password.length < 8) throw new Error("Use at least 8 characters (Migadu may require more)")
    const at = full.lastIndexOf("@")
    const domain = domainName(full.slice(at + 1))
    await this.api(account).request("PUT", `/domains/${segment(domain)}/mailboxes/${segment(full.slice(0, at))}`, { password })
  }

  // ------------------------------------------------------------------ discovery (the inventory agents see)

  /**
   * Lists the account's domains (1 request). With counts, also how many mailboxes, aliases and rewrites the first few
   * domains have (3 requests each); without, the counts already known are kept (merged when the result is written, so
   * changes noted meanwhile are not lost).
   */
  rediscover(account: Account, options: { counts?: boolean } = { counts: true }): Promise<Discovery> {
    const counts = options.counts !== false
    const running = this.#discovering.get(account.id)
    if (running && (running.counts || !counts)) return running.work
    // A plain relist is running and counts are wanted: count once it is done.
    if (running) return running.work.catch(() => undefined).then(() => this.rediscover(account, options))
    const work: Promise<Discovery> = this.#rediscover(account, counts).finally(() => {
      if (this.#discovering.get(account.id)?.work === work) this.#discovering.delete(account.id)
    })
    this.#discovering.set(account.id, { work, counts })
    return work
  }

  async #rediscover(account: Account, counts: boolean): Promise<Discovery> {
    let fresh: DomainSummary[] = []
    let problem: string | undefined
    try {
      const api = this.api(account)
      const domains = await api.list<Record<string, unknown>>("/domains")
      for (const [index, domain] of domains.entries()) {
        const name = String(domain.name ?? "")
        const tags = Array.isArray(domain.tags) ? (domain.tags as unknown[]).map(String) : []
        const base: DomainSummary = { name, ...(typeof domain.state === "string" && { state: domain.state }), ...(tags.length && { tags }) }
        if (!counts || index >= COUNTED_DOMAINS || !name) { fresh.push(base); continue }
        const path = `/domains/${segment(name)}`
        const count = async (suffix: string) => { try { return (await api.list(`${path}/${suffix}`)).length } catch { return undefined } }
        const mailboxes = await count("mailboxes"), aliases = await count("aliases"), rewrites = await count("rewrites")
        fresh.push({ ...base, ...(mailboxes !== undefined && { mailboxes }), ...(aliases !== undefined && { aliases }), ...(rewrites !== undefined && { rewrites }) })
      }
    } catch (error) {
      problem = (error instanceof MigaduApiError || error instanceof Error ? error.message : String(error)).slice(0, 500)
      fresh = []
    }
    const now = new Date().toISOString()
    let result: Discovery = problem ? { error: problem, checkedAt: now } : { domains: fresh, checkedAt: now }
    if (!(await this.store.get(account.id))) return result
    await this.store.updateDiscovery(account.id, current => {
      if (problem) { result = { ...(current ?? {}), error: problem, checkedAt: now }; return result }
      // Counts not taken now come from what is stored at this moment (including changes noted while this ran).
      const domains = fresh.map(domain => {
        if (domain.mailboxes !== undefined || domain.aliases !== undefined || domain.rewrites !== undefined) return domain
        const known = current?.domains?.find(item => item.name === domain.name)
        return { ...domain, ...(known?.mailboxes !== undefined && { mailboxes: known.mailboxes }), ...(known?.aliases !== undefined && { aliases: known.aliases }), ...(known?.rewrites !== undefined && { rewrites: known.rewrites }) }
      })
      result = counts
        ? { domains, checkedAt: now, countedAt: now }
        : { domains, checkedAt: now, ...(current?.countedAt && { countedAt: current.countedAt }), ...(current?.checkingSince && { checkingSince: current.checkingSince }) }
      return result
    })
    return result
  }

  /** What migadu_list shows: recent knowledge as it is, else the domain list again (counts kept). */
  async freshen(account: Account): Promise<Discovery | undefined> {
    const known = await this.store.discovery(account.id)
    if (!known?.domains) return this.rediscover(account)
    if (age(known) < FRESH_MS && !known.error) return known
    return this.rediscover(account, { counts: false })
  }

  /**
   * Background upkeep: a full check when none started in the last half hour (by any OpenCode window; the claim is
   * shared), or ten minutes after a failed one.
   */
  async upkeep(account: Account): Promise<void> {
    const known = await this.store.discovery(account.id)
    if (await this.store.claimCheck(account.id, known?.error ? FRESH_MS : FULL_CHECK_MS)) await this.rediscover(account)
  }

  /**
   * Keeps the inventory right after an agent's change without asking Migadu: counts move by one for creates and
   * deletes (locally, before the tool returns); a change to a domain itself lists the domains again in the background
   * (1 request).
   */
  async noteChange(account: Account, action: string, args: Record<string, unknown>): Promise<void> {
    if (/domain/.test(action)) { void this.rediscover(account, { counts: false }).catch(() => {}); return }
    const kind = /^(create|delete)-(mailbox|alias|rewrite)$/.exec(action)
    if (!kind) return
    let domain: string
    try { domain = domainName(args.domain) } catch { return }
    const field = kind[2] === "mailbox" ? "mailboxes" : kind[2] === "alias" ? "aliases" : "rewrites"
    const step = kind[1] === "create" ? 1 : -1
    await this.store.updateDiscovery(account.id, current => current?.domains
      ? { ...current, domains: current.domains.map(item => item.name === domain && typeof item[field] === "number" ? { ...item, [field]: Math.max(0, item[field]! + step) } : item) }
      : current)
  }

  async signOut(account: Account): Promise<void> {
    await this.vault.delete(account.id, API_KEY)
    await this.store.setDiscovery(account.id, undefined)
    this.#apis.delete(account.id)
    await this.refreshRedactor()
  }

  async syncRedactor(): Promise<void> {
    await this.vault.list()
    if (this.#redactorStale) { this.#redactorStale = false; await this.refreshRedactor() }
  }
  async refreshRedactor(): Promise<void> {
    const values = (await this.vault.values()).filter(item => (SECRET_NAMES as readonly string[]).includes(item.name))
    this.redactor.replaceAll(values.map(item => [`${item.entity}/${item.name}`, item.value] as const))
    this.#keyed = new Set(values.filter(item => item.name === API_KEY).map(item => item.entity))
  }

  /** Accounts with an API key, as of the last vault read (for tool descriptions, which cannot wait for the disk). */
  keyed(): ReadonlySet<string> { return this.#keyed }

  dispose(): void { this.#apis.clear() }
}
