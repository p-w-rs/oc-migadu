import { Command, MenuItem, Panel, Plugin, SettingsPage, type Context, type MountedSession } from "@opencode/plugin/gui"
import { createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js"
import mail from "./mail.svg?raw"
import { MigaduRpc, inherited, type AccountView, type Effect, type ImportPreview, type StateView } from "./rpc.js"

type Ctx = Context
type Client = MountedSession["server"]["client"]
interface Target { client(): Client; location?(): MountedSession["location"]; sessionID?(): string | undefined }

const TAB = "migadu"
const POLL_MS = 4000
const KEYS_URL = "https://admin.migadu.com/account/api/keys"
const COLORS: Record<Effect, string> = { allow: "#2f9e44", ask: "#e8a317", deny: "#e03131" }
const LABELS: Record<string, string> = { read: "read", write: "change", admin: "mail flow & new domains", delete: "delete", manage: "edit account", remove: "remove account" }
const GROUPS: Record<string, readonly string[]> = {
  Domains: ["domains-read", "domains-write", "domains-admin"],
  Mailboxes: ["mailboxes-read", "mailboxes-write", "mailboxes-delete"],
  "Aliases, identities & rewrites": ["addresses-read", "addresses-write", "addresses-delete"],
  "Forwardings (copies to other addresses)": ["forwardings-read", "forwardings-write", "forwardings-delete"],
  Other: ["other-read", "other-write", "other-delete"],
  Account: ["manage", "remove"],
}
const label = (capability: string) => capability === "domains-write" ? "tags & description" : LABELS[capability.replace(/^(domains|mailboxes|addresses|forwardings|other)-/, "")] ?? capability
const message = (error: unknown) => (error instanceof Error ? error.message : String(error)).replace(/^.*?Error: /, "")
const card: JSX.CSSProperties = { border: "1px solid color-mix(in srgb, currentColor 14%, transparent)", "border-radius": "8px", padding: "10px", display: "flex", "flex-direction": "column", gap: "8px" }
const muted: JSX.CSSProperties = { opacity: 0.7, "font-size": "12px" }
const pickerStyle: JSX.CSSProperties = { font: "inherit", "font-size": "12px", background: "transparent", color: "inherit", border: "1px solid color-mix(in srgb, currentColor 20%, transparent)", "border-radius": "4px", padding: "1px 4px" }
const validEmail = (value: string) => /^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/.test(value.trim())

function createStore(ctx: Ctx, target: Target) {
  const [state, setState] = createSignal<StateView>()
  const [error, setError] = createSignal<string>()
  let inFlight = false
  const api = () => target.client().rpc(MigaduRpc)
  const options = () => ({ ...(target.location?.() && { location: target.location!() }) })
  const sessionInput = () => { const id = target.sessionID?.(); return id ? { sessionID: id } : {} }
  const accept = (next: unknown) => {
    const view = next as StateView
    if (view.fingerprint !== state()?.fingerprint) setState(view)
    setError(undefined)
  }
  const refresh = async () => {
    if (inFlight) return
    inFlight = true
    try { accept(await api().state(sessionInput(), options())) }
    catch (cause) { setError(message(cause)) }
    finally { inFlight = false }
  }
  const run = async <T,>(action: (rpc: ReturnType<typeof api>, opts: ReturnType<typeof options>) => Promise<T>, success?: string): Promise<T | undefined> => {
    try {
      const result = await action(api(), options())
      if (success) ctx.toast.show({ title: success, variant: "success" })
      return result
    } catch (cause) {
      const text = message(cause)
      ctx.toast.show({ title: /now revision/.test(text) ? "Permissions changed elsewhere; reloaded" : "Migadu", description: /now revision/.test(text) ? undefined : text, variant: "error" })
      return undefined
    } finally { await refresh() }
  }
  onMount(() => {
    void refresh()
    const timer = setInterval(() => { if (document.visibilityState === "visible") void refresh() }, POLL_MS)
    onCleanup(() => clearInterval(timer))
  })
  return { state, error, refresh, run, sessionInput, accept }
}
type Store = ReturnType<typeof createStore>

function Field(props: { label: string; children: JSX.Element }) {
  return <label style={{ display: "flex", "flex-direction": "column", gap: "4px" }}><span style={muted}>{props.label}</span>{props.children}</label>
}

/** Rows: Any agent, agents with own cells (or all), This session. Columns: capabilities of one group, for one entity. */
function Grid(props: { store: Store; entity: string; capabilities: readonly string[]; showAll: boolean }) {
  const state = () => props.store.state()!
  const rows = () => [
    { label: "Any agent", agent: "*" as string | undefined, title: "Default for every agent" },
    ...state().agents.filter(agent => props.showAll || props.capabilities.some(capability => state().cells[props.entity]?.[agent.id]?.[capability])).map(agent => ({ label: agent.name, agent: agent.id as string | undefined, title: `${agent.name} (${agent.mode})` })),
    ...(state().session ? [{ label: "This session", agent: undefined, title: "Overrides for the current session and its subagents only" }] : []),
  ]
  const own = (row: { agent?: string }, capability: string) =>
    row.agent ? state().cells[props.entity]?.[row.agent]?.[capability] : state().session?.cells[props.entity]?.[capability]
  const change = (row: { agent?: string }, capability: string, effect: Effect | null) =>
    props.store.run((rpc, opts) => rpc.setCells({
      expectedRevision: state().revision, ...props.store.sessionInput(),
      changes: [{ entity: props.entity, capability, effect, ...(row.agent ? { agent: row.agent } : { session: true }) }],
    }, opts).then(next => props.store.accept(next)))
  const cell: JSX.CSSProperties = { padding: "4px 6px", "border-bottom": "1px solid color-mix(in srgb, currentColor 12%, transparent)", "text-align": "left", "white-space": "nowrap" }
  return (
    <div style={{ "overflow-x": "auto" }}>
      <table style={{ "border-collapse": "collapse", "font-size": "12px", width: "100%" }}>
        <thead><tr><th style={cell} /><For each={props.capabilities}>{capability => <th style={{ ...cell, "font-weight": 500 }}>{label(capability)}</th>}</For></tr></thead>
        <tbody>
          <For each={rows()}>{row => (
            <tr>
              <td style={{ ...cell, opacity: 0.85, "font-style": row.agent ? undefined : "italic" }} title={row.title}>{row.label}</td>
              <For each={props.capabilities}>{capability => {
                const value = () => own(row, capability)
                const shown = () => value() ?? (row.agent ? inherited(state(), props.entity, capability, row.agent) : undefined)
                return (
                  <td style={cell}>
                    <select aria-label={`${capability} for ${row.label}`} value={value() ?? ""} onChange={event => void change(row, capability, (event.currentTarget.value || null) as Effect | null)}
                      style={{ ...pickerStyle, color: shown() ? COLORS[shown()!] : "inherit", "font-weight": value() ? 600 : 400, opacity: value() ? 1 : 0.7 }}>
                      <option value="">{shown() ? `· ${shown()}` : "· inherit"}</option>
                      <option value="allow">allow</option>
                      <option value="ask">ask</option>
                      <option value="deny">deny</option>
                    </select>
                  </td>
                )
              }}</For>
            </tr>
          )}</For>
        </tbody>
      </table>
    </div>
  )
}

function ExportDialog(props: { ctx: Ctx; store: Store; close(): void }) {
  const [passphrase, setPassphrase] = createSignal("")
  const [confirm, setConfirm] = createSignal("")
  const [busy, setBusy] = createSignal(false)
  const valid = () => [...passphrase()].length >= 10 && passphrase() === confirm()
  const go = async () => {
    if (!valid() || busy()) return
    setBusy(true)
    const result = await props.store.run((rpc, opts) => rpc.exportBundle({ passphrase: passphrase() }, opts)) as { name: string; content: string; counts: { accounts: number; secrets: number } } | undefined
    setBusy(false)
    if (result && await props.ctx.system.save({ name: result.name, content: result.content })) {
      props.ctx.toast.show({ title: "Exported", description: `${result.counts.accounts} accounts, ${result.counts.secrets} API keys → ${result.name}`, variant: "success" })
      props.close()
    }
  }
  return (
    <props.ctx.ui.Dialog title="Export Migadu accounts" description="Accounts, agent permissions and API keys in one encrypted file. Keep the passphrase; it is needed to import."
      footer={<><props.ctx.ui.Button variant="ghost" onClick={props.close}>Cancel</props.ctx.ui.Button><props.ctx.ui.Button variant="contrast" busy={busy()} disabled={!valid()} onClick={() => void go()}>Export…</props.ctx.ui.Button></>}>
      <div style={{ display: "flex", "flex-direction": "column", gap: "8px" }}>
        <Field label="Passphrase (10+ characters)"><props.ctx.ui.TextInput label="Passphrase" type="password" value={passphrase()} onInput={setPassphrase} autofocus /></Field>
        <Field label="Repeat passphrase"><props.ctx.ui.TextInput label="Repeat passphrase" type="password" value={confirm()} onInput={setConfirm} invalid={!!confirm() && confirm() !== passphrase()} onSubmit={() => void go()} /></Field>
      </div>
    </props.ctx.ui.Dialog>
  )
}

function ImportDialog(props: { ctx: Ctx; store: Store; close(): void }) {
  const [content, setContent] = createSignal<string>()
  const [file, setFile] = createSignal("")
  const [passphrase, setPassphrase] = createSignal("")
  const [preview, setPreview] = createSignal<ImportPreview>()
  const [mode, setMode] = createSignal<"merge" | "replace">("merge")
  const [busy, setBusy] = createSignal(false)
  let input: HTMLInputElement | undefined
  const pick = async (event: Event) => {
    const chosen = (event.currentTarget as HTMLInputElement).files?.[0]
    if (!chosen) return
    setFile(chosen.name); setPreview(undefined); setContent(await chosen.text())
  }
  const check = async () => {
    if (!content() || !passphrase() || busy()) return
    setBusy(true)
    setPreview(await props.store.run((rpc, opts) => rpc.previewImport({ content: content()!, passphrase: passphrase() }, opts)) as ImportPreview | undefined)
    setBusy(false)
  }
  const apply = async () => {
    if (!preview() || busy()) return
    setBusy(true)
    const result = await props.store.run((rpc, opts) => rpc.applyImport({ content: content()!, passphrase: passphrase(), mode: mode() }, opts), "Imported")
    setBusy(false)
    if (result) { setPassphrase(""); setContent(undefined); props.close() }
  }
  const counts = (items: readonly { status: string }[]) => {
    const by = (status: string) => items.filter(item => item.status === status).length
    return `${by("added")} new, ${by("changed")} changed, ${by("unchanged")} same${by("local-only") ? `, ${by("local-only")} only here (${mode() === "replace" ? "removed" : "kept"})` : ""}`
  }
  return (
    <props.ctx.ui.Dialog title="Import Migadu accounts" description="Nothing changes until you press Import." size="normal"
      footer={<>
        <props.ctx.ui.Button variant="ghost" onClick={props.close}>Cancel</props.ctx.ui.Button>
        <Show when={preview()} fallback={<props.ctx.ui.Button variant="contrast" busy={busy()} disabled={!content() || !passphrase()} onClick={() => void check()}>Preview</props.ctx.ui.Button>}>
          <props.ctx.ui.Button variant={mode() === "replace" ? "danger" : "contrast"} busy={busy()} onClick={() => void apply()}>Import</props.ctx.ui.Button>
        </Show>
      </>}>
      <div style={{ display: "flex", "flex-direction": "column", gap: "8px" }}>
        <input ref={input} type="file" accept=".ocbundle,application/json" style={{ display: "none" }} onChange={event => void pick(event)} />
        <div style={{ display: "flex", gap: "8px", "align-items": "center" }}>
          <props.ctx.ui.Button icon="download" onClick={() => input?.click()}>Choose file…</props.ctx.ui.Button>
          <span style={{ opacity: 0.8 }}>{file() || "No file chosen"}</span>
        </div>
        <Field label="Bundle passphrase"><props.ctx.ui.TextInput label="Bundle passphrase" type="password" value={passphrase()} onInput={value => { setPassphrase(value); setPreview(undefined) }} onSubmit={() => void check()} /></Field>
        <Show when={preview()}>{view => <>
          <div style={{ "font-size": "13px", display: "flex", "flex-direction": "column", gap: "2px" }}>
            <span>Exported {new Date(view().createdAt).toLocaleString()}</span>
            <span>Accounts: {counts(view().accounts)}</span>
            <span>{view().secrets} API keys, permissions for {view().permissionEntities} accounts</span>
          </div>
          <Field label="Mode"><props.ctx.ui.Select label="Mode" value={mode()} onChange={setMode} options={[
            { value: "merge", label: "Merge: add and update; keep everything else" }, { value: "replace", label: "Replace: make this install match the file" },
          ]} /></Field>
        </>}</Show>
      </div>
    </props.ctx.ui.Dialog>
  )
}

function AddAccountDialog(props: { ctx: Ctx; store: Store; close(): void }) {
  const [id, setId] = createSignal("personal")
  const [email, setEmail] = createSignal("")
  const valid = () => /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id()) && validEmail(email())
  const create = async () => {
    if (!valid()) return
    const result = await props.store.run((rpc, opts) => rpc.createAccount({ id: id(), email: email().trim() }, opts), `Added ${id()}`)
    if (!result) return
    props.close()
    props.ctx.dialogs.open(dialog => <KeyDialog ctx={props.ctx} store={props.store} account={id()} email={email().trim()} close={() => dialog.close()} />)
  }
  return (
    <props.ctx.ui.Dialog title="Add Migadu account" description="One per Migadu login. Next you enter an API key created while signed in to Migadu with that login."
      footer={<>
        <props.ctx.ui.Button variant="ghost" onClick={props.close}>Cancel</props.ctx.ui.Button>
        <props.ctx.ui.Button variant="contrast" disabled={!valid()} onClick={() => void create()}>Add</props.ctx.ui.Button>
      </>}>
      <div style={{ display: "flex", "flex-direction": "column", gap: "8px" }}>
        <Field label="Name (e.g. personal, work)"><props.ctx.ui.TextInput label="Name" value={id()} onInput={setId} autofocus /></Field>
        <Field label="Migadu login (the email you sign in to admin.migadu.com with)"><props.ctx.ui.TextInput label="Migadu login" value={email()} onInput={setEmail} invalid={!!email() && !validEmail(email())} onSubmit={() => void create()} /></Field>
      </div>
    </props.ctx.ui.Dialog>
  )
}

function KeyDialog(props: { ctx: Ctx; store: Store; account: string; email: string; close(): void }) {
  const [value, setValue] = createSignal("")
  const [busy, setBusy] = createSignal(false)
  const save = async () => {
    if (!value() || busy()) return
    setBusy(true)
    const result = await props.store.run((rpc, opts) => rpc.setKey({ id: props.account, key: value() }, opts)) as { domains?: number | null; error?: string } | undefined
    setBusy(false)
    if (!result) return
    setValue("")
    props.ctx.toast.show(result.error ? { title: "Key stored, but Migadu rejected it", description: result.error, variant: "error" } : { title: `Connected${result.domains != null ? ` (${result.domains} domain${result.domains === 1 ? "" : "s"})` : ""}`, variant: "success" })
    props.close()
  }
  return (
    <props.ctx.ui.Dialog title={`API key for ${props.account}`} description={`Sign in to Migadu as ${props.email}, open My Account → API Keys, create a key (e.g. "OpenCode") and paste it here. Stored encrypted on this OpenCode server; agents only see that it is set.`}
      footer={<>
        <props.ctx.ui.Button variant="ghost" icon="square-arrow-top-right" onClick={() => props.ctx.system.openExternal(KEYS_URL)}>Open Migadu API keys</props.ctx.ui.Button>
        <props.ctx.ui.Button variant="ghost" onClick={() => { setValue(""); props.close() }}>Cancel</props.ctx.ui.Button>
        <props.ctx.ui.Button variant="contrast" busy={busy()} disabled={!value()} onClick={() => void save()}>Save</props.ctx.ui.Button>
      </>}>
      <Field label="API key"><props.ctx.ui.TextInput label="API key" type="password" value={value()} onInput={setValue} onSubmit={() => void save()} autofocus /></Field>
    </props.ctx.ui.Dialog>
  )
}

function PasswordDialog(props: { ctx: Ctx; store: Store; account: AccountView; close(): void }) {
  const [address, setAddress] = createSignal("")
  const [password, setPassword] = createSignal("")
  const [confirm, setConfirm] = createSignal("")
  const [busy, setBusy] = createSignal(false)
  const valid = () => validEmail(address()) && password().length >= 8 && password() === confirm()
  const save = async () => {
    if (!valid() || busy()) return
    setBusy(true)
    const result = await props.store.run((rpc, opts) => rpc.setPassword({ id: props.account.id, address: address().trim(), password: password() }, opts), `Password set for ${address().trim()}`)
    setBusy(false)
    setPassword(""); setConfirm("")
    if (result) props.close()
  }
  return (
    <props.ctx.ui.Dialog title="Set a mailbox password" description="Sent straight to Migadu; not stored here and never shown to agents. The person using the mailbox needs it for mail apps and webmail."
      footer={<>
        <props.ctx.ui.Button variant="ghost" onClick={() => { setPassword(""); setConfirm(""); props.close() }}>Cancel</props.ctx.ui.Button>
        <props.ctx.ui.Button variant="contrast" busy={busy()} disabled={!valid()} onClick={() => void save()}>Set password</props.ctx.ui.Button>
      </>}>
      <div style={{ display: "flex", "flex-direction": "column", gap: "8px" }}>
        <Field label="Mailbox address"><props.ctx.ui.TextInput label="Mailbox address" placeholder={props.account.domains?.[0] ? `name@${props.account.domains[0].name}` : "name@example.com"} value={address()} onInput={setAddress} autofocus /></Field>
        <Field label="New password (8+ characters)"><props.ctx.ui.TextInput label="New password" type="password" value={password()} onInput={setPassword} /></Field>
        <Field label="Repeat password"><props.ctx.ui.TextInput label="Repeat password" type="password" value={confirm()} onInput={setConfirm} invalid={!!confirm() && confirm() !== password()} onSubmit={() => void save()} /></Field>
      </div>
    </props.ctx.ui.Dialog>
  )
}

type Pickers = Map<string, ReturnType<typeof createSignal<string>>>

function AccountCard(props: { ctx: Ctx; store: Store; account: AccountView; showAll: boolean; pickers: Pickers }) {
  const { ctx, store } = props
  const account = () => props.account
  if (!props.pickers.has(props.account.id)) props.pickers.set(props.account.id, createSignal("Mailboxes"))
  const [group, setGroup] = props.pickers.get(props.account.id)!
  const confirmRemove = () => ctx.dialogs.open(dialog => (
    <ctx.ui.Dialog title={`Remove ${account().id}?`} description="Deletes its stored API key and permission settings from this plugin. Nothing changes in Migadu; delete the API key in the Migadu admin if it is no longer needed."
      footer={<>
        <ctx.ui.Button variant="ghost" onClick={() => dialog.close()}>Cancel</ctx.ui.Button>
        <ctx.ui.Button variant="danger" onClick={() => { dialog.close(); void store.run((rpc, opts) => rpc.removeAccount({ id: account().id }, opts), `Removed ${account().id}`) }}>Remove</ctx.ui.Button>
      </>} />
  ))
  const editEmail = () => ctx.dialogs.open(dialog => {
    const [value, setValue] = createSignal(account().email)
    return (
      <ctx.ui.Dialog title={`Migadu login for ${account().id}`} description="The email you sign in to Migadu with; the API key must belong to it."
        footer={<>
          <ctx.ui.Button variant="ghost" onClick={() => dialog.close()}>Cancel</ctx.ui.Button>
          <ctx.ui.Button variant="contrast" disabled={!validEmail(value())} onClick={() => { dialog.close(); void store.run((rpc, opts) => rpc.setEmail({ id: account().id, email: value().trim() }, opts), "Saved") }}>Save</ctx.ui.Button>
        </>}>
        <Field label="Migadu login"><ctx.ui.TextInput label="Migadu login" value={value()} onInput={setValue} autofocus /></Field>
      </ctx.ui.Dialog>
    )
  })
  const summary = () => [account().email, account().signedIn ? (account().domains ? `${account().domains!.length} domain${account().domains!.length === 1 ? "" : "s"}` : "connected") : "no API key yet", account().label].filter(Boolean).join(" · ")
  return (
    <div style={card}>
      <div style={{ display: "flex", gap: "8px", "align-items": "center", "flex-wrap": "wrap" }}>
        <b>{account().id}</b>
        <span style={{ flex: 1, ...muted }}>{summary()}</span>
        <ctx.ui.Button size="small" variant={account().signedIn ? "ghost" : "contrast"} icon="lock" onClick={() => ctx.dialogs.open(dialog => <KeyDialog ctx={ctx} store={store} account={account().id} email={account().email} close={() => dialog.close()} />)}>{account().signedIn ? "Replace key" : "Enter key"}</ctx.ui.Button>
        <Show when={account().signedIn}>
          <ctx.ui.Button size="small" variant="ghost" onClick={() => ctx.dialogs.open(dialog => <PasswordDialog ctx={ctx} store={store} account={account()} close={() => dialog.close()} />)}>Set password</ctx.ui.Button>
          <ctx.ui.Button size="small" variant="ghost" icon="refresh" onClick={() => void store.run((rpc, opts) => rpc.refresh({ id: account().id }, opts), "Checked")}>Check</ctx.ui.Button>
          <ctx.ui.Button size="small" variant="ghost" onClick={() => void store.run((rpc, opts) => rpc.signOut({ id: account().id }, opts), `Forgot the key of ${account().id}`)}>Forget key</ctx.ui.Button>
        </Show>
        <ctx.ui.Button size="small" variant="ghost" onClick={editEmail}>Login</ctx.ui.Button>
        <Show when={store.state()!.accounts.length > 1}>
          <ctx.ui.Switch label="Default" checked={account().isDefault} onChange={value => void store.run((rpc, opts) => rpc.setDefault({ id: value ? account().id : null }, opts))} />
        </Show>
        <ctx.ui.IconButton icon="trash" label={`Remove ${account().id}`} variant="ghost" size="small" onClick={confirmRemove} />
      </div>
      <Show when={account().error}><span style={{ color: COLORS.deny, "font-size": "12px" }}>{account().error}</span></Show>
      <Show when={account().domains?.length}>
        <span style={muted}>{account().domains!.map(domain => `${domain.name}${domain.state && domain.state !== "active" ? ` (${domain.state})` : ""}${domain.mailboxes !== undefined ? `: ${domain.mailboxes} mailboxes, ${domain.aliases ?? 0} aliases` : ""}`).join(" · ")}</span>
      </Show>
      <div style={{ display: "flex", gap: "8px", "align-items": "center" }}>
        <span style={muted}>Permissions for</span>
        <select aria-label={`Group for ${account().id}`} value={group()} onChange={event => setGroup(event.currentTarget.value)} style={pickerStyle}>
          <For each={Object.keys(GROUPS)}>{name => <option value={name}>{name}</option>}</For>
        </select>
      </div>
      <Grid store={store} entity={account().id} capabilities={GROUPS[group()] ?? []} showAll={props.showAll} />
    </div>
  )
}

function MigaduView(props: { ctx: Ctx; target: Target }) {
  const { ctx } = props
  const store = createStore(ctx, props.target)
  const [showAll, setShowAll] = createSignal(false)
  const pickers: Pickers = new Map()
  return (
    <div style={{ display: "flex", "flex-direction": "column", gap: "16px", padding: "12px", "font-size": "13px", "overflow-y": "auto", height: "100%", "box-sizing": "border-box" }}>
      <div style={{ display: "flex", gap: "6px", "align-items": "center", "flex-wrap": "wrap" }}>
        <span style={{ flex: 1, ...muted }}>Migadu logins your agents can use: domains, mailboxes, aliases, identities, forwardings and rewrites. You own keys, passwords and permissions.</span>
        <ctx.ui.Button size="small" variant="contrast" icon="plus" onClick={() => ctx.dialogs.open(dialog => <AddAccountDialog ctx={ctx} store={store} close={() => dialog.close()} />)}>Add account</ctx.ui.Button>
        <ctx.ui.Button size="small" variant="ghost" icon="download" onClick={() => ctx.dialogs.open(dialog => <ImportDialog ctx={ctx} store={store} close={() => dialog.close()} />)}>Import</ctx.ui.Button>
        <ctx.ui.Button size="small" variant="ghost" icon="cloud-upload" onClick={() => ctx.dialogs.open(dialog => <ExportDialog ctx={ctx} store={store} close={() => dialog.close()} />)}>Export</ctx.ui.Button>
        <ctx.ui.IconButton icon="refresh" label="Refresh" variant="ghost" size="small" onClick={() => void store.refresh()} />
      </div>
      <Show when={store.error() && !store.state()}><div style={{ color: COLORS.deny }}>Migadu unavailable: {store.error()}. Is oc-migadu enabled on this server?</div></Show>
      <Show when={!store.state() && !store.error()}><ctx.ui.Loader /></Show>
      <Show when={store.state()}>{state => <>
        <ctx.ui.Switch label="Show all agents" checked={showAll()} onChange={setShowAll} />
        <Show when={state().accounts.length} fallback={<span style={muted}>No accounts yet. Click Add account, or ask your agent, e.g. “connect my Migadu account”.</span>}>
          <For each={state().accounts}>{account => <AccountCard ctx={ctx} store={store} account={account} showAll={showAll()} pickers={pickers} />}</For>
        </Show>
        <span style={muted}>Cells: allow runs without asking, ask shows a prompt each time, deny refuses. “· x” means inherited. Mailbox deletes remove all mail; forwardings copy mail outside your domains. Migadu's own roles (admin, domain admin) still apply.</span>
      </>}</Show>
    </div>
  )
}

export default Plugin.define({
  icons: { mail },
  setup(ctx) {
    const key = `${ctx.id}:${TAB}`
    const tab = { id: TAB, title: "Migadu" }
    ctx.add(Panel, {
      id: "migadu", region: "side", width: 640,
      mobile: { title: "Migadu", order: 85, kind: "menu", icon: ctx.icons.mail },
      list: input => input.open.includes(TAB) ? [tab] : [],
      render: props => <MigaduView ctx={ctx} target={{ client: () => props.session.server.client, location: () => props.session.location, sessionID: () => props.session.pending ? undefined : props.session.id }} />,
    })
    const open = () => { const session = ctx.sessions.current(); if (session) ctx.layout.open(key, session) }
    ctx.add(MenuItem, { menu: "session.panel", id: "open-migadu", title: "Migadu", icon: ctx.icons.mail, description: "Email accounts, permissions", run: open })
    ctx.add(Command, () => ({ id: "open", title: "Open Migadu accounts", group: "Migadu", slash: { name: "migadu" }, enabled: !!ctx.sessions.current(), run: open }))
    ctx.add(SettingsPage, {
      id: "migadu", title: "Migadu", icon: ctx.icons.mail,
      entries: [{ id: "migadu", title: "Migadu", description: "Migadu email accounts, API keys, mailbox passwords and permissions for agents", keywords: "migadu email mail mailbox alias forwarding domain oc-migadu export import" }],
      render: () => (
        <ctx.ui.SettingsLayout title="Migadu" description="Migadu logins your agents can use, and who may do what.">
          <MigaduView ctx={ctx} target={{ client: () => ctx.client }} />
        </ctx.ui.SettingsLayout>
      ),
    })
  },
})
