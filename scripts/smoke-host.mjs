// End-to-end check against a real OpenCode CLI (pinned) in an isolated home, a scripted local model (not a real LLM)
// and a fake Migadu. The account and its key are set up first the way the user does it (the agent cannot enter keys).
// Verifies: tools and the skill load, the inventory reaches the model, reads run, a change and a delete (which asks;
// --auto approves) reach Migadu, a password is refused before any request, and the key never reaches the model.
// --snapshot loads a verified installed snapshot instead of the checkout.
import assert from "node:assert/strict"
import { spawn, spawnSync } from "node:child_process"
import { access, mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises"
import { createServer } from "node:http"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { normalizeAccount } from "../plugin/model.ts"
import { MigaduService } from "../plugin/service.ts"
import { startFakeMigadu } from "../plugin/testmigadu.ts"

const OPENCODE_VERSION = "2.4.5"
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")
const cliPackage = `@opencode/cli-${process.platform}-${process.arch}`
const binary = path.join(root, ".local", `host-${OPENCODE_VERSION}`, "node_modules", cliPackage, "bin", "opencode")
export async function ensureCli() {
  try { await access(binary); return binary } catch {}
  console.log(`Installing ${cliPackage}@${OPENCODE_VERSION} into .local/host-${OPENCODE_VERSION} ...`)
  await mkdir(path.join(root, ".local", `host-${OPENCODE_VERSION}`), { recursive: true })
  const result = spawnSync("npm", ["install", "--no-save", "--no-package-lock", "--ignore-scripts", "--prefix", path.join(root, ".local", `host-${OPENCODE_VERSION}`), "--cache", path.join(root, ".local", "npm-cache"), `${cliPackage}@${OPENCODE_VERSION}`], { stdio: "inherit" })
  if (result.status !== 0) throw new Error(`Could not install ${cliPackage}@${OPENCODE_VERSION}`)
  return binary
}
if (process.argv.includes("--install-cli")) { console.log(`OPENCODE_CLI=${await ensureCli()}`); process.exit(0) }
await ensureCli()

const base = await mkdtemp(path.join(await realpath(os.tmpdir()), "oc-migadu-smoke-"))
const home = path.join(base, "home"), workspace = path.join(base, "workspace")
await mkdir(workspace, { recursive: true }); await mkdir(path.join(home, "config", "opencode"), { recursive: true })
const migadu = await startFakeMigadu()

let pluginPath = root
if (process.argv.includes("--snapshot")) {
  process.env.XDG_DATA_HOME = path.join(home, "data")
  const { deploy, verifyRelease } = await import("./install.mjs")
  pluginPath = await deploy()
  await verifyRelease(pluginPath)
  console.log(`Using snapshot ${pluginPath}`)
}

// What the user does in Settings → Migadu: add the account and enter its key.
const dataDir = path.join(home, "data", "oc-migadu")
const key = migadu.keyFor()
{
  const service = await MigaduService.open(dataDir, { apiUrl: migadu.base })
  const account = await service.store.put(normalizeAccount({ id: "work", email: migadu.admin }))
  await service.setApiKey(account, key)
  await service.rediscover(account)
  service.dispose()
}

const calls = [
  { name: "migadu_list", input: {} },
  { name: "migadu_run", input: { action: "audit", arguments: { domain: "example.com" } } },
  { name: "migadu_run", input: { action: "create-alias", arguments: { domain: "example.com", local_part: "abuse", destinations: ["alice@example.com"] } } },
  { name: "migadu_list", input: {} },
  { name: "migadu_run", input: { action: "create-mailbox", arguments: { domain: "example.com", local_part: "dave", name: "Dave", password_recovery_email: "dave@home.example", fields: { password: "Sup3r_s3cr3T" } } } },
  { name: "migadu_run", input: { action: "delete-alias", arguments: { domain: "example.com", local_part: "old" } } },
  { name: "migadu_run", input: { action: "find-address", arguments: { address: "abuse@example.com" } } },
  { name: "migadu_list", input: {} },
]
const toolResults = []
const descriptions = []
const prompts = []
let modelRequests = 0
const server = createServer(async (req, res) => {
  const chunks = []
  for await (const part of req) chunks.push(part)
  let body
  try { body = JSON.parse(Buffer.concat(chunks).toString()) } catch { res.writeHead(400); res.end(); return }
  const main = Array.isArray(body.tools) && body.tools.some(tool => tool.function?.name === "migadu_list")
  if (main) {
    modelRequests++
    descriptions.push(body.tools.find(tool => tool.function?.name === "migadu_list").function.description)
    prompts.push(JSON.stringify(body.messages ?? []))
    toolResults.length = 0
    for (const message of body.messages ?? []) if (message.role === "tool") toolResults.push(typeof message.content === "string" ? message.content : JSON.stringify(message.content))
  }
  const call = main ? calls.shift() : undefined
  if (!body.stream) {
    res.writeHead(200, { "content-type": "application/json" })
    res.end(JSON.stringify({ id: "x", object: "chat.completion", model: "probe", choices: [{ index: 0, message: { role: "assistant", content: "Smoke" }, finish_reason: "stop" }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } }))
    return
  }
  const chunk = (delta, finish_reason = null) => ({ id: `c${modelRequests}`, object: "chat.completion.chunk", created: 0, model: "probe", choices: [{ index: 0, delta, finish_reason }] })
  const events = call
    ? [chunk({ role: "assistant", tool_calls: [{ index: 0, id: `call-${modelRequests}`, type: "function", function: { name: call.name, arguments: JSON.stringify(call.input) } }] }), chunk({}, "tool_calls")]
    : [chunk({ role: "assistant", content: main ? "OC_MIGADU_SMOKE_COMPLETE" : "Smoke" }), chunk({}, "stop")]
  res.writeHead(200, { "content-type": "text/event-stream" })
  res.end(events.map(value => `data: ${JSON.stringify(value)}\n\n`).join("") + "data: [DONE]\n\n")
})
await new Promise(resolve => server.listen(0, "127.0.0.1", resolve))
await writeFile(path.join(home, "config", "opencode", "opencode.json"), JSON.stringify({
  $schema: "https://opencode.ai/config.json", model: "probe/probe",
  plugins: [{ package: pluginPath, options: { apiUrl: migadu.base } }],
  providers: { probe: {
    package: "@opencode/ai/providers/openai-compatible",
    settings: { baseURL: `http://127.0.0.1:${server.address().port}/v1`, apiKey: "synthetic-not-a-secret" },
    models: { probe: { limit: { context: 32000, output: 1024 }, capabilities: { tools: true, input: ["text"], output: ["text"] } } },
  } },
}))
const env = {
  HOME: home, TMPDIR: home, PATH: [path.join(root, ".pixi/envs/default/bin"), "/usr/bin", "/bin"].join(":"),
  XDG_CONFIG_HOME: path.join(home, "config"), XDG_DATA_HOME: path.join(home, "data"), XDG_CACHE_HOME: path.join(home, "cache"), XDG_STATE_HOME: path.join(home, "state"),
  OPENCODE_DISABLE_CLAUDE_CODE: "true",
}
let stdout = "", stderr = ""
const child = spawn(binary, ["run", "--standalone", "--auto", "--format", "json", "--model", "probe/probe", "oc-migadu smoke"], { cwd: workspace, env, detached: true, stdio: ["ignore", "pipe", "pipe"] })
child.stdout.on("data", data => { stdout += data }); child.stderr.on("data", data => { stderr += data })
const timer = setTimeout(() => { try { process.kill(-child.pid, "SIGKILL") } catch {} }, 150_000)
const code = await new Promise((resolve, reject) => { child.on("error", reject); child.on("close", resolve) })
clearTimeout(timer); server.close(); await migadu.stop()

const logs = path.join(root, ".local", "smoke-host.log")
await mkdir(path.dirname(logs), { recursive: true })
await writeFile(logs, `${stdout}\n----- stderr -----\n${stderr}`, { mode: 0o600 })
try {
  assert.equal(code, 0, `opencode exited ${code}; see ${logs}`)
  assert.equal(calls.length, 0, "every scripted call was made")
  assert.ok(stdout.includes("OC_MIGADU_SMOKE_COMPLETE"), "run completed")
  assert.doesNotMatch(stderr, /\[oc-migadu\] (disabled|could not|tool reload failed|skill not registered|redaction skipped)/, "no plugin warnings")
  assert.match(descriptions[0], /work \(admin@example\.com\): 2 domains: example\.com \(active\); newdomain\.org \(inactive\)/, "inventory in the tool description")
  assert.doesNotMatch(descriptions.at(-1), /\d+ mailboxes|\d+ aliases|\d+ rewrites/, "counts stay out of the tool description (a change would re-read the whole cached request)")
  assert.equal(descriptions.at(-1), descriptions[0], "the description stays the same while the counts change")
  assert.match(prompts[0], /migadu/, "the migadu skill is offered")
  const all = toolResults.join("\n")
  const lists = toolResults.filter(result => result.includes('"requestBudget"'))
  assert.equal(lists.length, 3, "three migadu_list results")
  assert.match(lists[0], /"name": "example\.com",\s*"state": "active",[\s\S]*?"mailboxes": 2,\s*"aliases": 4,\s*"rewrites": 1/, "migadu_list shows the counts")
  const aliases = text => Number(/"name": "example\.com"[\s\S]*?"aliases": (\d+)/.exec(text)?.[1])
  assert.deepEqual(lists.map(aliases), [4, 5, 4], "counts follow the changes (one alias in, one out)")
  assert.match(all, /abuse@ does not exist/, "the audit ran")
  assert.ok(migadu.domains.get("example.com").aliases.has("abuse"), "the alias was created")
  assert.match(all, /Agents never set passwords/, "the password was refused")
  assert.ok(!migadu.domains.get("example.com").mailboxes.has("dave") && migadu.passwords.size === 0, "nothing reached Migadu for it")
  assert.ok(!migadu.domains.get("example.com").aliases.has("old"), "the delete went through after the prompt (approved by --auto)")
  assert.match(all, /"kind": "alias"/, "find-address sees the new alias")
  assert.ok(!all.includes(key) && !prompts.join("\n").includes(key), "the API key never reaches the model")
  if (pluginPath !== root) await (await import("./install.mjs")).verifyRelease(pluginPath)
  console.log(`oc-migadu host smoke passed${pluginPath !== root ? " from a snapshot" : ""} (OpenCode ${OPENCODE_VERSION}, ${process.platform}-${process.arch}, ${modelRequests} model requests).`)
  await rm(base, { recursive: true, force: true })
} catch (error) {
  console.error(`Smoke failed. Scratch home kept at ${base}; logs at ${logs}`)
  throw error
}
