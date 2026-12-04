// oc-migadu in the OpenCode TUI: /migadu opens what Settings > Migadu shows in OpenCode Desktop:
// Migadu logins, their API keys and mailbox passwords in a masked field, permissions, export and
// import.
import { accountItems, accountSummary, define, newAccountItem, submenu, type Admin } from "./tui-admin.js"
import { inherited, MigaduRpc, type StateView } from "./rpc.js"

const LABELS: Record<string, string> = { read: "read", write: "change", admin: "mail flow & new domains", delete: "delete", manage: "edit account", remove: "remove account" }
const GROUPS: Record<string, readonly string[]> = {
  Domains: ["domains-read", "domains-write", "domains-admin"],
  Mailboxes: ["mailboxes-read", "mailboxes-write", "mailboxes-delete"],
  "Aliases, identities & rewrites": ["addresses-read", "addresses-write", "addresses-delete"],
  "Forwardings (copies to other addresses)": ["forwardings-read", "forwardings-write", "forwardings-delete"],
  Other: ["other-read", "other-write", "other-delete"],
  Account: ["manage", "remove"],
}
const labels = Object.fromEntries(Object.values(GROUPS).flat().map(capability => [capability, capability === "domains-write" ? "tags & description" : LABELS[capability.replace(/^(domains|mailboxes|addresses|forwardings|other)-/, "")] ?? capability]))

export default define<StateView>({
  id: "oc-migadu.tui",
  title: "Migadu",
  slash: "migadu",
  description: "Migadu email hosting: API keys, mailbox passwords, permissions",
  rpc: MigaduRpc,
  bundle: true,
  menu: state => [
    ...state.accounts.map(account => submenu(account.id, accountSummary(account, account.domains && `${account.domains.length} domain(s)`), "Accounts", () => accountItems(account, {
      credential: { method: "setKey", field: "key", title: "the API key", description: "from the Migadu admin (My Account → API Keys)" },
      setDefault: true, permissions: { groups: GROUPS, labels }, inherited,
      extra: [{
        title: "Set a mailbox's password…", description: "typed here, never seen by the agent",
        run: async (a: Admin) => {
          const address = await a.prompt("Mailbox address", { placeholder: "bob@example.com" })
          if (!address) return
          const password = await a.secret(`New password for ${address}`)
          if (password) await a.try("setPassword", { id: account.id, address: address.trim(), password }, `Password set for ${address}`)
        },
      }],
    }))),
    newAccountItem({ email: "the email you sign in to Migadu with" }),
  ],
})
