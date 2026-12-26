import { after, before, test } from "node:test"
import assert from "node:assert/strict"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { Plugin } from "@opencode/plugin"
import { PolicyStore, Vault } from "oc-secure-kit"
import plugin, { createPlugin, parseOptions, PLUGIN_ID } from "./index.js"
import { startFakeMigadu, type FakeMigadu } from "./testmigadu.js"

const dirs: string[] = []
let fake: FakeMigadu
before(async () => { fake = await startFakeMigadu() })
after(async () => { await fake.stop(); await Promise.all(dirs.map(dir => rm(dir, { recursive: true, force: true }))) })

type Effect = "allow" | "ask" | "deny"
type Tool = { name: string; description: string; execute: (input: unknown, context: unknown) => Promise<{ content: string }> }
interface Prompt { action: string; resources: string[]; metadata?: Record<string, unknown> }

async function host(reply: "approve" | "reject" = "approve", options: Record<string, unknown> = {}, server: FakeMigadu = fake) {
  const dir = await mkdtemp(join(tmpdir(), "ocmg-"))
  dirs.push(dir)
  const evaluate: ((event: any) => Promise<void> | void)[] = []
  const transforms: ((editor: any) => void)[] = []
  const skillTransforms: ((editor: any) => void)[] = []
  const tools = new Map<string, Tool>()
  const skills: { id: string; content: string; description: string }[] = []
  const prompts: Prompt[] = []
  let rpc: any
  const registration = (list: unknown[], item: unknown) => { list.push(item); return { dispose: async () => { const i = list.indexOf(item); if (i >= 0) list.splice(i, 1) } } }
  const rebuild = () => { tools.clear(); for (const transform of transforms) transform({ add: (tool: Tool) => tools.set(tool.name, tool) }) }
  const rebuildSkills = () => { skills.length = 0; for (const transform of skillTransforms) transform({ add: (skill: any) => skills.push(skill) }) }
  const ctx = {
    options: { dataDirectory: dir, apiUrl: server.base, requestLimit: 10_000, ...options },
    session: { get: async () => ({ parentID: undefined }), hook: async () => ({ dispose: async () => {} }) },
    permission: {
      hook: async (_: string, callback: any) => registration(evaluate, callback),
      assert: async (input: any) => {
        const event = { ...input, effect: "allow" as Effect }
        for (const hook of evaluate) await hook(event)
        if (event.effect === "deny") throw new Error(event.message ?? "denied")
        if (event.effect === "ask") { prompts.push({ action: input.action, resources: input.resources, metadata: input.metadata }); if (reply === "reject") throw new Error("rejected by user") }
      },
    },
    tool: {
      transform: async (callback: any) => { transforms.push(callback); rebuild(); return { dispose: async () => { transforms.splice(transforms.indexOf(callback), 1); rebuild() } } },
      reload: async () => rebuild(),
      hook: async () => ({ dispose: async () => {} }),
    },
    skill: {
      transform: async (callback: any) => { skillTransforms.push(callback); rebuildSkills(); return { dispose: async () => { skillTransforms.splice(skillTransforms.indexOf(callback), 1); rebuildSkills() } } },
      reload: async () => rebuildSkills(),
    },
    event: { subscribe: () => (async function* () {})() },
    agent: { list: async () => ({ data: [{ id: "build", name: "build", mode: "primary", hidden: false }, { id: "plan", name: "plan", mode: "primary", hidden: false }] }) },
    rpc: { register: async (_: unknown, handlers: any) => { rpc = handlers; return { dispose: async () => { rpc = undefined } } } },
  }
  const cleanup = await createPlugin().setup(ctx as unknown as Plugin.Context) as () => Promise<void>
  let n = 0
  const call = async (name: string, input: unknown, agent = "build") => {
    const tool = tools.get(name)
    if (!tool) throw new Error(`no tool ${name}`)
    const text = (await tool.execute(input, { sessionID: "s", agent, messageID: "m", id: `c${++n}`, signal: new AbortController().signal, progress: async () => {} })).content
    try { return JSON.parse(text) } catch { return text }
  }
  const run = (action: string, args: Record<string, unknown> = {}, agent = "build") => call("migadu_run", { action, arguments: args }, agent)
  /** Adds an account and its key the way the user does (agent tool, then the Settings page). */
  const connect = async (id = "work", email = server.admin) => {
    await call("migadu_account_upsert", { id, email })
    return rpc.setKey({ id, key: server.keyFor(email) })
  }
  return { dir, tools, skills, prompts, call, run, connect, cleanup, rpc: () => rpc, policy: () => PolicyStore.open(dir), vault: () => Vault.open({ dir, plugin: PLUGIN_ID }) }
}

const actions = (prompts: Prompt[]) => prompts.map(prompt => prompt.action.replace(`${PLUGIN_ID}.`, ""))

test("identity, tools, skill, and safe failure", async () => {
  assert.equal(plugin.id, PLUGIN_ID)
  const h = await host()
  assert.deepEqual([...h.tools.keys()].sort(), ["migadu_account_remove", "migadu_account_upsert", "migadu_find_actions", "migadu_list", "migadu_refresh", "migadu_request_key", "migadu_request_password", "migadu_rest", "migadu_run"])
  assert.equal(h.skills[0]!.id, "migadu")
  assert.match(h.skills[0]!.content, /Never handle passwords/)
  assert.match(h.skills[0]!.description, /^Manage Migadu email hosting/)
  assert.match(h.tools.get("migadu_list")!.description, /No Migadu accounts are configured yet/)
  await h.cleanup()
  assert.equal(h.tools.size, 0)
  for (const broken of [{ apiUrl: "ftp://x" }, { requestLimit: 0 }, { requestLimit: "50" }]) assert.equal((await host("approve", broken)).tools.size, 0, JSON.stringify(broken))
  assert.throws(() => parseOptions({ apiUrl: 3 }), /must be a string/)
  assert.deepEqual(parseOptions({ requestLimit: 30, dataDirectory: "/tmp/x" }), { dataDirectory: "/tmp/x", requestLimit: 30 })
})

test("set up an account; the inventory shows domains; reads run without prompts; the key never reaches the agent", async () => {
  const h = await host()
  await assert.rejects(h.call("migadu_account_upsert", { id: "work", email: "not-an-email" }), /must be an email address/)
  const saved = await h.call("migadu_account_upsert", { id: "work", email: fake.admin })
  assert.equal(saved.next, "ask for the key: migadu_request_key account=work")
  const asked = await h.call("migadu_request_key", {})
  assert.match(asked.tellUser, /signed in to Migadu as admin@example\.com .*Settings → Migadu → work → Enter key.*pixi run key-set work/)
  await assert.rejects(h.run("overview"), /work has no Migadu API key yet: call migadu_request_key/)
  const connected = await h.rpc().setKey({ id: "work", key: fake.keyFor() })
  assert.equal(connected.domains, 2)
  const description = h.tools.get("migadu_list")!.description
  assert.match(description, /work \(admin@example\.com\): 2 domains: example\.com \(active\); newdomain\.org \(inactive\)/)
  assert.doesNotMatch(description, /\d+ mailboxes|\d+ aliases/, "counts stay out of the tool description (it would break every session's prompt cache)")
  const list = await h.call("migadu_list", {})
  assert.equal(list.accounts[0].domains.length, 2)
  assert.equal(list.accounts[0].youMay["mailboxes-delete"], "ask")
  assert.equal(list.requestBudget.limit, 10_000)
  const overview = await h.run("overview", { domain: "example.com" })
  assert.deepEqual(overview.domains[0].mailboxes.map((m: { address: string }) => m.address), ["alice@example.com", "bob@example.com"])
  assert.deepEqual(overview.domains[0].mailboxes[0].identities, ["sales@example.com", "billing@example.com"])
  assert.ok(overview.domains[0].aliases.includes("info@example.com → alice@example.com, bob@example.com"))
  assert.deepEqual(overview.domains[0].rewrites, ["1. shop-*@example.com → alice@example.com (shops)"])
  // Compact views show what stands out: usual values are left out, storage has its unit, dates are dates.
  const [alice0, bob0] = overview.domains[0].mailboxes
  assert.deepEqual([alice0.storage_usage, alice0.may_send, alice0.is_internal, bob0.may_send, bob0.may_receive], ["1.25 GB", undefined, undefined, false, false])
  assert.match(overview.domains[0].activated_at, /^\d{4}-\d{2}-\d{2}$/)
  assert.equal(overview.domains[0].can_send, undefined)
  const forwardings = await h.run("list-forwardings", { domain: "example.com", mailbox: "bob" })
  assert.match(forwardings.items[0].state, /^waiting for confirmation \(asked \d{4}-\d{2}-\d{2}\)$/)
  const found = await h.run("find-address", { address: "Shop-Amazon@Example.com" })
  assert.deepEqual([found.routes[0].kind, found.routes[0].name], ["rewrite", "shops"])
  assert.deepEqual([found.endsIn, found.copiesTo], [["alice@example.com"], ["alice.backup@gmail.com"]], "follows the rewrite to the mailbox and its confirmed forwarding")
  const info = await h.run("find-address", { address: "info@example.com" })
  assert.deepEqual([info.endsIn, info.lost], [["alice@example.com"], ["bob@example.com may not receive mail"]])
  const alice = await h.run("find-address", { address: "alice@example.com" })
  assert.deepEqual(alice.receivesMailFrom, ["alias postmaster@example.com", "alias info@example.com", "alias promo-2026@example.com", "rewrite shops"])
  assert.match((await h.run("find-address", { address: "x@unknown.example" })).note, /not a domain of this Migadu organization/)
  const audit = await h.run("audit")
  assert.equal(audit.domains, 2)
  const findings = audit.findings.map((item: { severity: string; item: string; finding: string }) => `${item.severity} ${item.item}: ${item.finding}`)
  for (const expected of [/^problem newdomain\.org: domain state is inactive; failing DNS checks: verify \(missing\), spf \(missing\), mx \(missing\), dkim \(missing\)$/, /^problem postmaster@newdomain\.org: postmaster@ does not exist \(RFC 5321/, /^warning abuse@example\.com: abuse@ does not exist \(RFC 2142/, /^problem old@example\.com: delivers to ghost@example\.com, which does not exist$/, /^warning promo-2026@example\.com: expired on/, /^warning info@example\.com: delivers to bob@example\.com, a mailbox that may not receive mail/]) {
    assert.ok(findings.some((line: string) => expected.test(line)), `${expected} in\n${findings.join("\n")}`)
  }
  assert.equal(findings.filter((line: string) => / newdomain\.org: /.test(line)).length, 1, "an inactive domain is one finding")
  assert.ok(!findings.some((line: string) => /example\.com: Migadu's DNS/.test(line)), "example.com's DNS passes")
  assert.equal(findings.findIndex((line: string) => line.startsWith("warning")) > findings.findLastIndex((line: string) => line.startsWith("problem")), true, "problems first")
  assert.equal(h.prompts.length, 0, "reads never ask")
  const key = (await (await h.vault()).get("work", "api-key"))!
  assert.ok(!JSON.stringify([list, overview, audit, description]).includes(key), "the key never reaches the agent")
  const snapshot = await h.run("snapshot", { domain: "example.com" })
  assert.equal(snapshot.domains[0].mailboxes.length, 2)
  assert.ok(!JSON.stringify(snapshot).includes("password\""), "no password fields")
})

test("changes: everyday edits run, deletes and copies to other domains ask, passwords are refused", async () => {
  const h = await host()
  await h.connect()
  // Organizing and same-domain routing: no prompt.
  await h.run("update-domain", { domain: "example.com", fields: { tags: ["work", "main"], description: "Company mail" } })
  await h.run("create-alias", { domain: "example.com", local_part: "Team@Example.com", destinations: ["alice@example.com"] })
  assert.deepEqual(fake.domains.get("example.com")!.aliases.get("team")!.destinations, ["alice@example.com"])
  await h.run("update-mailbox", { domain: "example.com", local_part: "alice", fields: { name: "Alice A." } })
  assert.equal(h.prompts.length, 0)
  // Mail flow and outside copies ask.
  await h.run("update-domain", { domain: "example.com", fields: { greylisting_enabled: false } })
  await h.run("create-forwarding", { domain: "example.com", mailbox: "alice", address: "alice.archive@gmail.com" })
  assert.deepEqual(actions(h.prompts), ["domains-admin", "forwardings-write"])
  assert.equal(h.prompts[1]!.metadata!.to, "alice.archive@gmail.com")
  // Mailboxes are created with an invitation; passwords never pass through the agent, and nothing reaches Migadu.
  const before = fake.log.length
  await assert.rejects(h.run("create-mailbox", { domain: "example.com", local_part: "carol", name: "Carol", password_recovery_email: "carol@home.example", fields: { password: "Sup3r_s3cr3T" } }), /fields\.password: Agents never set passwords/)
  await assert.rejects(h.call("migadu_rest", { method: "PUT", path: "/domains/example.com/mailboxes/alice", body: { password: "x" } }), /password: Agents never set passwords/)
  await assert.rejects(h.run("create-identity", { domain: "example.com", mailbox: "alice", local_part: "app", name: "App", fields: { password_use: "custom" } }), /password_use "custom" needs a password/)
  assert.equal(fake.log.length, before, "refused before any request")
  const created = await h.run("create-mailbox", { domain: "example.com", local_part: "carol", name: "Carol Example", password_recovery_email: "carol@home.example" })
  assert.match(created.note, /invitation to carol@home\.example/)
  assert.equal(fake.log.findLast(entry => entry.method === "POST")!.body && (fake.log.findLast(entry => entry.method === "POST")!.body as { password_method: string }).password_method, "invitation")
  assert.equal(fake.passwords.size, 0)
  // An alias that sends mail to another domain counts as a forwarding (Migadu itself refuses it; the prompt comes first).
  h.prompts.length = 0
  await assert.rejects(h.run("create-alias", { domain: "example.com", local_part: "out", destinations: ["someone@gmail.com"] }), /destinations must be on the same domain/)
  assert.deepEqual(actions(h.prompts), ["forwardings-write"])
  // Deleting a mailbox asks, with what would be lost.
  h.prompts.length = 0
  const deleted = await h.run("delete-mailbox", { domain: "example.com", local_part: "bob" })
  assert.equal(deleted.deleted, true)
  assert.deepEqual(actions(h.prompts), ["mailboxes-delete"])
  assert.match(String(h.prompts[0]!.metadata!.operation), /DELETE a mailbox and all its mail/)
  assert.equal(h.prompts[0]!.metadata!.forwardings, "bob@old.example")
  assert.equal(h.prompts[0]!.metadata!.storage, "0.4 GB of mail")
  await h.call("migadu_rest", { method: "DELETE", path: "/v1/domains/example.com/aliases/team" })
  assert.deepEqual(actions(h.prompts), ["mailboxes-delete", "addresses-delete"])
  assert.ok(!fake.domains.get("example.com")!.aliases.has("team"))
  // The inventory follows without asking Migadu again.
  const counts = (await h.call("migadu_list", {})).accounts[0].domains.find((d: { name: string }) => d.name === "example.com")
  assert.deepEqual([counts.mailboxes, counts.aliases], [2, 4], "carol in, bob out; team in and out")
  // Activation: refused while DNS is wrong, with a pointer; then works.
  await assert.rejects(h.run("activate-domain", { domain: "newdomain.org" }), /dns_check_failed.*Compare domain-dns-records with domain-diagnostics/)
  fake.setDns("newdomain.org", true)
  assert.equal((await h.run("activate-domain", { domain: "newdomain.org" })).state, "active")
  // A denied cell refuses; a rejected prompt changes nothing.
  await (await h.policy()).setCells([{ entity: "work", row: { agent: "plan" }, capability: "addresses-write", effect: "deny" }])
  await assert.rejects(h.run("create-alias", { domain: "example.com", local_part: "x", destinations: ["alice@example.com"] }, "plan"), /Denied by the oc-migadu permissions table \(addresses-write on work\)/)
  const rejecting = await host("reject")
  await rejecting.connect()
  await assert.rejects(rejecting.run("delete-alias", { domain: "example.com", local_part: "info" }), /rejected by user/)
  assert.ok(fake.domains.get("example.com")!.aliases.has("info"))
})

test("passwords are set by the user in OpenCode; export, import and forgetting a key", async () => {
  const h = await host()
  await h.connect("work")
  const asked = await h.call("migadu_request_password", { mailbox: "alice@example.com" })
  assert.match(asked.tellUser, /Settings → Migadu → work → Set password.*pixi run password-set work alice@example\.com/)
  await h.rpc().setPassword({ id: "work", address: "Alice@Example.com", password: "correct horse battery" })
  assert.equal(fake.passwords.get("alice@example.com"), "correct horse battery")
  await assert.rejects(h.rpc().setPassword({ id: "work", address: "alice@example.com", password: "short" }), /at least 8 characters/)
  const state = await h.rpc().state({ sessionID: "s" })
  assert.deepEqual(state.accounts.map((a: { id: string; email: string; signedIn: boolean }) => [a.id, a.email, a.signedIn]), [["work", fake.admin, true]])
  assert.equal(state.defaults["mailboxes-delete"], "ask")
  await h.rpc().setCells({ changes: [{ entity: "work", capability: "forwardings-write", effect: "deny", agent: "*" }] })
  const exported = await h.rpc().exportBundle({ passphrase: "export passphrase 1" })
  const bundleDir = await mkdtemp(join(tmpdir(), "bundle-"))
  const bundlePath = join(bundleDir, exported.name)
  await writeFile(bundlePath, exported.content)
  assert.deepEqual(exported.counts, { accounts: 1, secrets: 1 })
  const other = await host()
  const preview = await other.rpc().previewImport({ content: exported.content, passphrase: "export passphrase 1" })
  assert.deepEqual(preview.accounts, [{ id: "work", status: "added" }])
  await other.rpc().applyImport({ path: bundlePath, passphrase: "export passphrase 1", mode: "merge" })
  await rm(bundleDir, { recursive: true, force: true })
  assert.equal((await other.call("migadu_list", {})).accounts[0].domains.length, 2, "the imported key works on the new install")
  assert.equal((await other.rpc().state({})).cells.work["*"]["forwardings-write"], "deny")
  await h.rpc().signOut({ id: "work" })
  await assert.rejects(h.run("list-domains"), /no Migadu API key yet/)
})

test("Migadu's request limit: the plugin stops and says when to try again", async () => {
  const limited = await startFakeMigadu()
  try {
    const h = await host("approve", {}, limited)
    await h.connect()
    limited.options.forbidAfter = limited.log.length
    await assert.rejects(h.run("list-domains"), /paused all Migadu requests until .*Do not retry before then/)
    const sent = limited.log.length
    await assert.rejects(h.run("overview"), /paused all Migadu requests/)
    assert.equal(limited.log.length, sent, "nothing more is sent during the pause")
    assert.ok((await h.call("migadu_list", {})).requestBudget.pausedUntil)
  } finally { await limited.stop() }
})
