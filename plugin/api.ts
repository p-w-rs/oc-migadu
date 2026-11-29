// Migadu REST client: HTTP Basic (the Migadu login's email + an API key), JSON in and out, a strict request budget
// shared by every OpenCode window and terminal command on this computer, careful retries, and a check after DELETE.
import { readFile } from "node:fs/promises"
import { atomicWrite, withFileLock } from "oc-secure-kit"

/**
 * Migadu Support (quoted in github.com/metio/migadu-client.go pull request 30, 2026): "The threshold for the rate limit
 * is 60 requests in 2 minutes." Going over returns 403 "Request forbidden by administrative rules" and can block the
 * computer's IP for a while. The budget stays below that, in any 2-minute window.
 */
export const DEFAULT_LIMIT = 50
export const WINDOW_MS = 120_000
/** How long all requests pause after Migadu said "administrative rules" (a full window plus a margin). */
export const BLOCK_PAUSE_MS = 180_000

export class MigaduApiError extends Error {
  constructor(message: string, readonly status: number, readonly method: string, readonly path: string, readonly body?: unknown) { super(message) }
}

/** Migadu is limiting this computer: no request may go out before `until`. */
export class RateLimitedError extends Error {
  constructor(readonly until: number) {
    super(`Migadu limits requests to about 60 every 2 minutes and asked this computer to slow down, so the plugin paused all Migadu requests until ${new Date(until).toLocaleTimeString()} (in ${Math.max(1, Math.round((until - Date.now()) / 1000))} s). Do not retry before then; then make one request, and plan bulk work in smaller steps. If Migadu still refuses, it may have blocked this computer for longer: wait and tell the user.`)
  }
}

const sleep = (ms: number, signal?: AbortSignal) => new Promise<void>((resolve, reject) => {
  if (signal?.aborted) return reject(signal.reason)
  const timer = setTimeout(() => { signal?.removeEventListener("abort", stop); resolve() }, ms)
  const stop = () => { clearTimeout(timer); reject(signal!.reason) }
  signal?.addEventListener("abort", stop, { once: true })
})

interface BudgetFile { format: "oc-migadu-budget/1"; sent: number[]; blockedUntil?: number }

/**
 * At most `limit` requests in any `windowMs` (a sliding window, not a refilling bucket, so there is no extra burst),
 * counted in a file that every plugin instance and process sharing the data folder uses. Shared by all accounts:
 * Migadu's limit may apply per computer (IP), not only per login.
 */
export class RequestBudget {
  constructor(readonly file: string, readonly limit = DEFAULT_LIMIT, readonly windowMs = WINDOW_MS) {
    if (!(limit >= 1)) throw new Error("the request limit must be at least 1")
  }

  async #read(): Promise<BudgetFile> {
    try {
      const data = JSON.parse(await readFile(this.file, "utf8")) as Partial<BudgetFile>
      return { format: "oc-migadu-budget/1", sent: Array.isArray(data.sent) ? data.sent.filter(at => typeof at === "number") : [], ...(typeof data.blockedUntil === "number" && { blockedUntil: data.blockedUntil }) }
    } catch { return { format: "oc-migadu-budget/1", sent: [] } }
  }

  /** Waits for a request slot and claims it. Throws RateLimitedError while Migadu's pause lasts. */
  async take(signal?: AbortSignal): Promise<void> {
    for (;;) {
      signal?.throwIfAborted()
      const wait = await withFileLock(this.file, async () => {
        const now = Date.now()
        const state = await this.#read()
        if (state.blockedUntil && state.blockedUntil > now) throw new RateLimitedError(state.blockedUntil)
        // Entries from the future (the clock went back) count as now.
        const sent = state.sent.map(at => Math.min(at, now)).filter(at => at > now - this.windowMs).sort((a, b) => a - b)
        if (sent.length < this.limit) {
          sent.push(now)
          await atomicWrite(this.file, JSON.stringify({ format: state.format, sent }))
          return 0
        }
        return Math.max(25, sent[sent.length - this.limit]! + this.windowMs - now + 25)
      }, { timeoutMs: 60_000, staleMs: 15_000 })
      if (wait === 0) return
      await sleep(Math.min(wait, 10_000), signal)
    }
  }

  /** Migadu refused because of its limit: no requests for `ms`. */
  async block(ms = BLOCK_PAUSE_MS): Promise<number> {
    return withFileLock(this.file, async () => {
      const state = await this.#read()
      const until = Math.max(state.blockedUntil ?? 0, Date.now() + ms)
      await atomicWrite(this.file, JSON.stringify({ ...state, blockedUntil: until }))
      return until
    }, { timeoutMs: 60_000, staleMs: 15_000 })
  }

  /** Requests in the current window and any pause (for the inventory). */
  async status(): Promise<{ used: number; limit: number; windowSeconds: number; pausedUntil?: string }> {
    const now = Date.now()
    const state = await this.#read()
    return { used: state.sent.filter(at => at > now - this.windowMs && at <= now).length, limit: this.limit, windowSeconds: Math.round(this.windowMs / 1000), ...(state.blockedUntil && state.blockedUntil > now && { pausedUntil: new Date(state.blockedUntil).toISOString() }) }
  }
}

/** Throttling and gateway errors that mean "try again"; 403 "administrative rules" is Migadu's limit and is never retried. */
const RETRYABLE = new Set([429, 502, 503, 504])
const parse = (text: string): unknown => { if (!text) return undefined; try { return JSON.parse(text) } catch { return text } }

/** Migadu's error text: {"error": "...", "message": "..."} or plain text. */
function reason(body: unknown): string {
  if (body && typeof body === "object") {
    const { error, message, errors } = body as { error?: unknown; message?: unknown; errors?: unknown }
    const parts = [error, message].filter(item => typeof item === "string" && item) as string[]
    if (errors !== undefined) parts.push(JSON.stringify(errors).slice(0, 600))
    return parts.length ? parts.join(": ") : JSON.stringify(body).slice(0, 600)
  }
  return String(body ?? "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 400) || "(no details)"
}

export class MigaduApi {
  /** Requests this client sent (tests and diagnostics). */
  requests = 0

  constructor(
    readonly base: string,
    readonly email: string,
    private readonly key: () => Promise<string>,
    readonly budget: RequestBudget,
    readonly options: { retries?: number; maxBackoffMs?: number; timeoutMs?: number } = {},
  ) {}

  /** One API call. `path` is relative to the base, e.g. /domains/example.com/mailboxes. Throws MigaduApiError. */
  async request<T = unknown>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    const verb = method.toUpperCase()
    const url = `${this.base}${path.startsWith("/") ? path : `/${path}`}`
    const authorization = `Basic ${Buffer.from(`${this.email}:${await this.key()}`).toString("base64")}`
    const retries = this.options.retries ?? 3
    // A POST or DELETE that failed in transit may still have happened: only safe requests are repeated after that.
    const repeatable = verb === "GET" || verb === "PUT" || verb === "PATCH"
    for (let attempt = 0; ; attempt++) {
      await this.budget.take(signal)
      this.requests++
      let response: Response
      try {
        response = await fetch(url, {
          method: verb,
          headers: { authorization, accept: "application/json", "user-agent": "oc-migadu", ...(body !== undefined && { "content-type": "application/json" }) },
          ...(body !== undefined && { body: JSON.stringify(body) }),
          signal: AbortSignal.any([...(signal ? [signal] : []), AbortSignal.timeout(this.options.timeoutMs ?? 60_000)]),
        })
      } catch (error) {
        if (signal?.aborted || !repeatable || attempt >= retries) throw new MigaduApiError(`Migadu ${verb} ${path} got no answer: ${(error as Error).message}`, 0, verb, path)
        await sleep(this.#backoff(attempt + 1), signal)
        continue
      }
      const data = parse(await response.text())
      if (response.ok) return data as T
      if (response.status === 403 && /administrative rules/i.test(typeof data === "string" ? data : JSON.stringify(data ?? ""))) {
        throw new RateLimitedError(await this.budget.block())
      }
      if (RETRYABLE.has(response.status) && (repeatable || response.status === 429) && attempt < retries) {
        // Retry-After in seconds wins; otherwise exponential backoff.
        const header = response.headers.get("retry-after")
        const after = header === null ? Number.NaN : Number(header)
        await sleep(Number.isFinite(after) && after >= 0 ? Math.min(after * 1000, this.options.maxBackoffMs ?? 30_000) : this.#backoff(attempt + 1), signal)
        continue
      }
      throw this.#error(verb, path, response.status, data)
    }
  }

  #backoff(attempt: number): number { return Math.min(500 * 2 ** (attempt - 1), this.options.maxBackoffMs ?? 30_000) }

  #error(method: string, path: string, status: number, body: unknown): MigaduApiError {
    const hint = status === 401 ? " Migadu rejected the login: check that the account's email is the Migadu login the API key belongs to, and that the key still exists (Migadu admin → My Account → API Keys)."
      : status === 403 ? " This Migadu user may not do that (domain admins reach only their own domains)."
      : status === 404 ? " Not found: check the domain and the local part (the part before @)."
      : status === 429 ? " Migadu is limiting requests; wait two minutes and make fewer calls."
      : ""
    return new MigaduApiError(`Migadu ${method} ${path} → ${status}: ${reason(body)}.${hint}`, status, method, path, body)
  }

  /** A list endpoint as an array, whatever its wrapper ({"mailboxes": [...]}, {"address_aliases": [...]}, …). */
  async list<T = Record<string, unknown>>(path: string, signal?: AbortSignal): Promise<T[]> {
    return unwrapList<T>(await this.request("GET", path, undefined, signal))
  }

  /**
   * Deletes, then makes sure when the answer is not a plain success: after a server error or no answer, a GET tells
   * whether the object is gone (404) or still there (the error stands). A DELETE is never sent twice.
   */
  async delete(path: string, signal?: AbortSignal): Promise<{ deleted: true; object?: unknown; note?: string }> {
    try {
      const object = await this.request("DELETE", path, undefined, signal)
      return { deleted: true, ...(object !== undefined && object !== null && typeof object === "object" && { object }) }
    } catch (error) {
      if (!(error instanceof MigaduApiError) || (error.status !== 0 && error.status < 500)) throw error
      try { await this.request("GET", path, undefined, signal) }
      catch (check) {
        if (check instanceof MigaduApiError && check.status === 404) return { deleted: true, note: `Migadu answered ${error.status || "nothing"}, but the object is gone, so the delete worked.` }
      }
      throw error
    }
  }
}

const LIST_KEYS = ["domains", "mailboxes", "identities", "forwardings", "address_aliases", "aliases", "rewrites"]

/** The array inside a list response (or the response itself when it is one). */
export function unwrapList<T>(data: unknown): T[] {
  if (Array.isArray(data)) return data as T[]
  if (data && typeof data === "object") {
    const record = data as Record<string, unknown>
    for (const key of LIST_KEYS) if (Array.isArray(record[key])) return record[key] as T[]
    const arrays = Object.values(record).filter(Array.isArray)
    if (arrays.length === 1) return arrays[0] as T[]
  }
  return []
}
