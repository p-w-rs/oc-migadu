import { after, test } from "node:test"
import assert from "node:assert/strict"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { MigaduApi, MigaduApiError, RateLimitedError, RequestBudget, unwrapList } from "./api.js"
import { startFakeMigadu } from "./testmigadu.js"

const dirs: string[] = []
after(async () => { await Promise.all(dirs.map(dir => rm(dir, { recursive: true, force: true }))) })
const scratch = async () => { const dir = await mkdtemp(join(tmpdir(), "ocmg-api-")); dirs.push(dir); return dir }

test("the budget is a sliding window shared through its file: no burst beyond the limit, ever", async () => {
  const file = join(await scratch(), "request-budget.json")
  const a = new RequestBudget(file, 3, 600), b = new RequestBudget(file, 3, 600)
  const started = Date.now()
  await a.take(); await a.take(); await b.take()
  assert.ok(Date.now() - started < 300, "three requests go at once")
  assert.deepEqual(await a.status(), { used: 3, limit: 3, windowSeconds: 1 })
  // A fourth request, from either instance (another OpenCode window), waits until the oldest leaves the window.
  await b.take()
  const waited = Date.now() - started
  assert.ok(waited >= 550, `waited ${waited} ms`)
  assert.throws(() => new RequestBudget(file, 0), /at least 1/)
})

test("after Migadu's 'administrative rules' refusal every request pauses, in every instance", async () => {
  const file = join(await scratch(), "request-budget.json")
  const budget = new RequestBudget(file, 50, 600)
  const until = await budget.block(400)
  await assert.rejects(new RequestBudget(file, 50, 600).take(), (error: unknown) => error instanceof RateLimitedError && error.until === until && /paused all Migadu requests until/.test(error.message))
  assert.ok((await budget.status()).pausedUntil)
  await new Promise(r => setTimeout(r, 450))
  await budget.take()
})

test("list responses: the known wrapper, whatever the resource", () => {
  assert.deepEqual(unwrapList({ address_aliases: [1, 2] }), [1, 2])
  assert.deepEqual(unwrapList({ domains: [1], meta: { pages: [] } }), [1])
  assert.deepEqual(unwrapList({ something: [3] }), [3])
  assert.deepEqual(unwrapList([4]), [4])
  assert.deepEqual(unwrapList({ a: [1], b: [2] }), [], "two unknown arrays: no guess")
  assert.deepEqual(unwrapList(undefined), [])
})

test("the client: Basic login, hints on errors, careful retries, deletes checked, Migadu's limit stops everything", async () => {
  const fake = await startFakeMigadu()
  try {
    const budget = new RequestBudget(join(await scratch(), "budget.json"), 1000, 120_000)
    const key = fake.keyFor()
    const api = new MigaduApi(fake.base, fake.admin, async () => key, budget, { maxBackoffMs: 20 })
    assert.deepEqual((await api.list<{ name: string }>("/domains")).map(domain => domain.name), ["example.com", "newdomain.org"])
    assert.equal(fake.log.at(-1)!.user, "admin@example.com")
    const wrong = new MigaduApi(fake.base, fake.admin, async () => "not-the-key", budget)
    await assert.rejects(wrong.request("GET", "/domains"), (error: unknown) => error instanceof MigaduApiError && error.status === 401 && /the token is invalid or expired.*Migadu rejected the login/.test(error.message))
    await assert.rejects(api.request("GET", "/domains/nope.example"), /→ 404: no such domain\. Not found: check the domain/)
    // Gateway errors: a GET is tried again; a POST is not (it may have happened).
    fake.options.failures.push({ status: 503 })
    assert.equal((await api.request<{ name: string }>("GET", "/domains/example.com")).name, "example.com")
    fake.options.failures.push({ status: 503 })
    await assert.rejects(api.request("POST", "/domains/example.com/aliases", { local_part: "x", destinations: ["alice@example.com"] }), /→ 503/)
    assert.ok(!fake.domains.get("example.com")!.aliases.has("x"))
    // DELETE: 200 with the object; the reported 500-on-success is recognised by checking with a GET.
    const deleted = await api.delete("/domains/example.com/aliases/old")
    assert.deepEqual([deleted.deleted, (deleted.object as { address: string }).address], [true, "old@example.com"])
    fake.options.deleteStatus = 500
    const quirk = await api.delete("/domains/example.com/aliases/info")
    assert.match(quirk.note!, /Migadu answered 500, but the object is gone/)
    fake.options.deleteStatus = 200
    fake.options.failures.push({ status: 500, method: "DELETE" })
    await assert.rejects(api.delete("/domains/example.com/aliases/postmaster"), /→ 500/, "still there: the error stands")
    assert.ok(fake.domains.get("example.com")!.aliases.has("postmaster"))
    // Migadu's limit: 403 "administrative rules" pauses the whole budget; nothing more reaches Migadu meanwhile.
    fake.options.forbidAfter = 0
    await assert.rejects(api.request("GET", "/domains"), RateLimitedError)
    const sent = fake.log.length
    await assert.rejects(new MigaduApi(fake.base, "other@example.com", async () => key, budget).request("GET", "/domains"), RateLimitedError)
    assert.equal(fake.log.length, sent, "paused requests are not sent")
  } finally { await fake.stop() }
})
