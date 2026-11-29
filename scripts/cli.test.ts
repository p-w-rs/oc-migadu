// The terminal commands (pixi run key-set / password-set) against a fake Migadu, in a scratch data folder
// (OC_MIGADU_DATA_DIR), with input on stdin as when piped. OC_MIGADU_API_URL points them at the fake.
import { after, test } from "node:test"
import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { Vault } from "oc-secure-kit"
import { startFakeMigadu } from "../plugin/testmigadu.ts"

const root = resolve(import.meta.dirname, "..")
const dirs: string[] = []
after(async () => { await Promise.all(dirs.map(dir => rm(dir, { recursive: true, force: true }))) })

function run(script: string, args: string[], input: string, env: Record<string, string>): Promise<{ code: number | null; out: string }> {
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, ["--import", "tsx", join(root, "scripts", script), ...args], { cwd: root, env: { ...process.env, ...env }, stdio: ["pipe", "pipe", "pipe"] })
    let out = ""
    child.stdout.on("data", chunk => { out += chunk }); child.stderr.on("data", chunk => { out += chunk })
    child.on("error", fail)
    child.on("close", code => done({ code, out }))
    child.stdin.end(input)
  })
}

test("key-set stores the key and shows the domains; password-set sends a password straight to Migadu", { timeout: 120_000 }, async () => {
  const fake = await startFakeMigadu()
  try {
    const data = await mkdtemp(join(tmpdir(), "ocmg-cli-"))
    dirs.push(data)
    const env = { OC_MIGADU_DATA_DIR: data, OC_MIGADU_API_URL: fake.base }
    const missing = await run("key-set.mjs", ["work"], "x", env)
    assert.equal(missing.code, 2)
    assert.match(missing.out, /Give the Migadu login too: pixi run key-set work you@example\.com/)
    const key = fake.keyFor()
    const stored = await run("key-set.mjs", ["work", fake.admin], `${key}\n`, env)
    assert.equal(stored.code, 0, stored.out)
    assert.match(stored.out, /Stored\. 2 domain\(s\): example\.com \(active\), newdomain\.org \(inactive\)\./)
    assert.ok(!stored.out.includes(key))
    assert.equal(await (await Vault.open({ dir: data, plugin: "oc-migadu" })).get("work", "api-key"), key)
    const short = await run("password-set.mjs", ["work", "alice@example.com"], "short", env)
    assert.equal(short.code, 1)
    assert.match(short.out, /Not changed: Use at least 8 characters/)
    const set = await run("password-set.mjs", ["work", "Alice@Example.com"], "correct horse battery\n", env)
    assert.equal(set.code, 0, set.out)
    assert.equal(fake.passwords.get("alice@example.com"), "correct horse battery")
    assert.ok(!set.out.includes("correct horse"))
  } finally { await fake.stop() }
})
