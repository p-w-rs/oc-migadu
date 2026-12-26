// oc-migadu in OpenCode Desktop: the Migadu tab of Settings › Accounts (the page itself is shared; see accounts.ts).
import plugin from "@opencode/plugin"
import { setupAccounts } from "./accounts"

export default plugin.defineWindow(ctx => {
  setupAccounts(ctx, { service: "migadu", rpcId: "oc-migadu.admin", title: "Migadu", icon: "globe" })
})
