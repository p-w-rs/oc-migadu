// Set a mailbox's password yourself (agents never handle passwords). Read twice with echo off, or once from stdin.
// The password goes straight to Migadu; nothing is stored.
//   pixi run password-set <account> <mailbox address>
import { createInterface } from "node:readline"
import { pluginDataDir } from "oc-secure-kit"
import { MigaduService } from "../plugin/service.ts"

const [id, mailbox] = process.argv.slice(2)
if (!id || !mailbox) { console.error("Usage: pixi run password-set <account> <mailbox address>"); process.exit(2) }
const service = await MigaduService.open(pluginDataDir("oc-migadu", process.env.OC_MIGADU_DATA_DIR || undefined), { ...(process.env.OC_MIGADU_API_URL && { apiUrl: process.env.OC_MIGADU_API_URL }) })
const account = await service.store.get(id)
if (!account) { console.error(`No account ${id}. Accounts: ${(await service.store.list()).map(item => item.id).join(", ") || "(none)"}`); process.exit(2) }
function readHidden(prompt) {
  if (!process.stdin.isTTY) return new Promise(resolve => { let data = ""; process.stdin.on("data", c => { data += c }); process.stdin.on("end", () => resolve(data.replace(/\r?\n$/, ""))) })
  return new Promise(resolve => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true })
    let muted = false
    rl._writeToOutput = text => { if (!muted) process.stdout.write(text) }
    rl.question(prompt, answer => { rl.close(); process.stdout.write("\n"); resolve(answer) })
    muted = true
  })
}
const password = await readHidden(`New password for ${mailbox}: `)
if (process.stdin.isTTY && await readHidden("Repeat it: ") !== password) { console.error("The two entries differ; nothing changed."); process.exit(1) }
try {
  await service.setMailboxPassword(account, mailbox, password)
  console.log(`Password set for ${mailbox.trim().toLowerCase()}. Mail apps and webmail need it from now on (changes can take a few minutes to apply).`)
} catch (error) {
  console.error(`Not changed: ${error.message}`)
  process.exitCode = 1
} finally { service.dispose() }
