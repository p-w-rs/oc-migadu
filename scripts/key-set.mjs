// Enter the Migadu API key for an account (create it in the Migadu admin: My Account → API Keys). Read with echo off,
// or from stdin. A new account needs the Migadu login (email) too.
//   pixi run key-set <account> [migadu-login-email]
import { createInterface } from "node:readline"
import { pluginDataDir } from "oc-secure-kit"
import { looksLikeApiKey, normalizeAccount } from "../plugin/model.ts"
import { MigaduService } from "../plugin/service.ts"

const [id, email] = process.argv.slice(2)
if (!id) { console.error("Usage: pixi run key-set <account> [migadu-login-email]"); process.exit(2) }
const service = await MigaduService.open(pluginDataDir("oc-migadu", process.env.OC_MIGADU_DATA_DIR || undefined), { ...(process.env.OC_MIGADU_API_URL && { apiUrl: process.env.OC_MIGADU_API_URL }) })
let account = await service.store.get(id)
if (!account) {
  if (!email) { console.error(`No account ${id} yet. Give the Migadu login too: pixi run key-set ${id} you@example.com`); process.exit(2) }
  account = await service.store.put(normalizeAccount({ id, email }))
} else if (email && email !== account.email) {
  account = await service.store.put(normalizeAccount({ ...account, email }))
}
function readHidden(prompt) {
  if (!process.stdin.isTTY) return new Promise(resolve => { let data = ""; process.stdin.on("data", c => { data += c }); process.stdin.on("end", () => resolve(data.trim())) })
  return new Promise(resolve => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true })
    let muted = false
    rl._writeToOutput = text => { if (!muted) process.stdout.write(text) }
    rl.question(prompt, answer => { rl.close(); process.stdout.write("\n"); resolve(answer.trim()) })
    muted = true
  })
}
const key = await readHidden(`Migadu API key for ${account.id} (${account.email}): `)
if (!key) { console.error("Empty; nothing stored."); process.exit(1) }
if (!looksLikeApiKey(key)) console.error("Note: that looks short for a Migadu API key. Storing it anyway.")
await service.setApiKey(account, key)
const found = await service.rediscover(account)
console.log(found.error ? `Stored, but Migadu said: ${found.error}` : `Stored. ${found.domains?.length ?? 0} domain(s): ${(found.domains ?? []).map(domain => `${domain.name} (${domain.state ?? "?"})`).join(", ") || "none"}.`)
service.dispose()
