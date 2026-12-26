import type { Plugin } from "@opencode/plugin"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { installRedaction, PermissionBridge, pluginDataDir, SECURE_KIT_VERSION, sessionRoots, type PermissionHost } from "oc-secure-kit"
import { createAdmin } from "./admin.js"
import { defaultEffect } from "./model.js"
import { MigaduRpc } from "./rpc.js"
import { MigaduService, PLUGIN_ID } from "./service.js"
import { createTools, TOOL_NAMES } from "./tools.js"

export { PLUGIN_ID, SECURE_KIT_VERSION }

export interface MigaduOptions {
  /** Absolute path; default `$XDG_DATA_HOME/oc-migadu`. */
  readonly dataDirectory?: string
  /** Migadu API base; default https://api.migadu.com/v1. For tests. */
  readonly apiUrl?: string
  /**
   * Requests allowed in any 2 minutes, for all Migadu accounts on this computer together (default 50; Migadu's support
   * names 60 as its threshold, and going over can block the computer's IP for a while).
   */
  readonly requestLimit?: number
}

export function parseOptions(raw: unknown): MigaduOptions {
  const options = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>
  for (const key of ["dataDirectory", "apiUrl"]) if (options[key] !== undefined && typeof options[key] !== "string") throw new Error(`${PLUGIN_ID}: ${key} must be a string`)
  if (options.apiUrl !== undefined && !/^https?:\/\//.test(options.apiUrl as string)) throw new Error(`${PLUGIN_ID}: apiUrl must be an http(s) URL`)
  const limit = options.requestLimit
  if (limit !== undefined && (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > 100_000)) throw new Error(`${PLUGIN_ID}: requestLimit must be a whole number of requests (per 2 minutes)`)
  return {
    ...(typeof options.dataDirectory === "string" && { dataDirectory: options.dataDirectory }),
    ...(typeof options.apiUrl === "string" && { apiUrl: options.apiUrl }),
    ...(typeof limit === "number" && { requestLimit: limit }),
  }
}

const SKILL = fileURLToPath(new URL("../skill/SKILL.md", import.meta.url))
/** How often each window looks whether the shared inventory is due for a check (most look and do nothing). */
const UPKEEP_MS = 10 * 60_000
const warn = (message: string, error?: unknown) =>
  console.warn(`[${PLUGIN_ID}] ${message}${error ? `: ${error instanceof Error ? error.message : String(error)}` : ""}`)

export function createPlugin(): Plugin.Plugin {
  return ({
    id: PLUGIN_ID,
    async setup(ctx) {
      const registrations: { dispose(): Promise<void> | void }[] = []
      const cleanup = async () => { await Promise.allSettled(registrations.splice(0).reverse().map(async item => item.dispose())) }
      try {
        const options = parseOptions(ctx.options)
        const service = await MigaduService.open(pluginDataDir(PLUGIN_ID, options.dataDirectory), {
          ...(options.apiUrl && { apiUrl: options.apiUrl }),
          ...(options.requestLimit && { requestLimit: options.requestLimit }),
        })
        registrations.push({ dispose: () => service.dispose() })
        const root = sessionRoots(async sessionID => (await ctx.session.get({ sessionID: sessionID as never })).parentID ?? undefined)
        const bridge = new PermissionBridge({ plugin: PLUGIN_ID, policy: service.policy, fallback: defaultEffect, root })
        registrations.push(await bridge.install(ctx.permission as unknown as PermissionHost))
        registrations.push(bridge.followReplies(ctx.event as never, error => warn("could not save Allow always", error)))
        service.attach(bridge)

        const tools = createTools(service)
        registrations.push(await ctx.tool.transform(editor => {
          for (const tool of tools) {
            editor.add({
              name: tool.name, description: tool.description(), input: tool.input as never, options: { codemode: false },
              execute: async (input, context) => {
                try { return await tool.execute(input, context) }
                finally { await service.syncRedactor().catch(error => warn("redactor refresh failed", error)) }
              },
            })
          }
        }))
        // The API key can only appear in the plugin's own tool results (e.g. an error that echoes a request): mask it there.
        registrations.push(await installRedaction(ctx.tool as never, service.redactor, new Set<string>(TOOL_NAMES), error => warn("redaction skipped", error)))

        let skillReady = false
        try {
          const content = await readFile(SKILL, "utf8")
          const description = /^description:\s*(.+)$/m.exec(content)?.[1] ?? "Migadu know-how"
          registrations.push(await ctx.skill.transform(editor => {
            editor.add({ id: "migadu" as never, name: "migadu" as never, description, path: SKILL as never, content })
          }))
          skillReady = true
        } catch (error) { warn("skill not registered", error) }

        // Reload only when a tool description would change, not for every refresh of live numbers: each
        // change of the tool list makes providers re-read whole conversations.
        let reloading: Promise<void> | undefined
        const shown = () => JSON.stringify(tools.map(tool => tool.description()))
        let lastShown = shown()
        registrations.push({ dispose: service.store.onChange(() => {
          const now = shown()
          if (now === lastShown) return
          lastShown = now
          reloading ??= Promise.resolve()
            .then(() => Promise.all([ctx.tool.reload(), skillReady ? ctx.skill.reload() : undefined]))
            .then(() => {}).catch(error => warn("tool reload failed", error)).finally(() => { reloading = undefined })
        }) })

        // Keep the inventory current without spending Migadu's request budget: OpenCode loads this plugin once per
        // project location, and they share one state file, so a full check runs at most every half hour in total.
        // Changes made in the Migadu admin show up by then, or at once with migadu_refresh.
        const upkeep = () => void service.store.list().then(async accounts => {
          for (const account of accounts) if (await service.signedIn(account)) await service.upkeep(account)
        }).catch(() => {})
        const first = setTimeout(upkeep, 15_000 + Math.random() * 30_000)
        first.unref?.()
        const timer = setInterval(upkeep, UPKEEP_MS)
        timer.unref?.()
        registrations.push({ dispose: () => { clearTimeout(first); clearInterval(timer) } })

        const admin = createAdmin({
          service, root,
          agents: async () => ((await ctx.agent.list()).data ?? []).filter(agent => !agent.hidden).map(agent => ({ id: agent.id as string, name: agent.name, mode: agent.mode })),
        })
        const handlers = Object.fromEntries(Object.keys(MigaduRpc.methods).map(name => [name, async (input: unknown, context?: { error: (type: "failed", message: string, data?: unknown) => unknown }) => {
          try { return await (admin as Record<string, (input: never) => Promise<unknown>>)[name]!(input as never) }
          catch (error) {
            if (!context?.error) throw error
            const message = error instanceof Error ? error.message : String(error)
            return context.error("failed", message, { message }) }
        }]))
        registrations.push(await ctx.rpc.register(MigaduRpc, handlers as never))
      } catch (error) {
        warn("disabled", error)
        await cleanup()
      }
      return cleanup
    },
  }) satisfies Plugin.Plugin
}

export default createPlugin()
