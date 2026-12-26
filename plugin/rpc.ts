import type { Rpc } from "@opencode/plugin/rpc"

const output = {} as const
/** A handler that throws answers with its message (shown to the user), not the server's generic "RPC call failed". */
const errors = { failed: { type: "object" } } as const
const object = (properties: Record<string, unknown>, required: string[] = []) => ({ type: "object", properties, required, additionalProperties: false }) as const
const sessionID = { type: "string", minLength: 1, maxLength: 200 }
const id = { type: "string", minLength: 1, maxLength: 64 }
const email = { type: "string", minLength: 3, maxLength: 320 }

export const MigaduRpc = {
  id: "oc-migadu.admin",
  methods: {
    state: { input: object({ sessionID }), output, errors },
    setCells: {
      input: object({
        expectedRevision: { type: "integer", minimum: 0 }, sessionID,
        changes: { type: "array", maxItems: 200, items: object({ entity: { type: "string" }, capability: { type: "string" }, effect: { enum: ["allow", "ask", "deny", null] }, agent: { type: "string" }, session: { type: "boolean" } }, ["entity", "capability", "effect"]) },
      }, ["changes"]),
      output, errors,
    },
    createAccount: { input: object({ id, email }, ["id", "email"]), output, errors },
    setEmail: { input: object({ id, email }, ["id", "email"]), output, errors },
    setKey: { input: object({ id, key: { type: "string", minLength: 1, maxLength: 4096 } }, ["id", "key"]), output, errors },
    setPassword: { input: object({ id, address: email, password: { type: "string", minLength: 1, maxLength: 1024 } }, ["id", "address", "password"]), output, errors },
    removeAccount: { input: object({ id }, ["id"]), output, errors },
    refresh: { input: object({ id }, ["id"]), output, errors },
    signOut: { input: object({ id }, ["id"]), output, errors },
    setDefault: { input: object({ id: { type: ["string", "null"] } }, ["id"]), output, errors },
    exportBundle: { input: object({ passphrase: { type: "string" }, save: { type: "boolean" } }, ["passphrase"]), output, errors },
    previewImport: { input: object({ content: { type: "string", maxLength: 67108864 }, path: { type: "string", minLength: 1, maxLength: 4000 }, passphrase: { type: "string" } }, ["passphrase"]), output, errors },
    applyImport: { input: object({ content: { type: "string", maxLength: 67108864 }, path: { type: "string", minLength: 1, maxLength: 4000 }, passphrase: { type: "string" }, mode: { enum: ["merge", "replace"] } }, ["passphrase", "mode"]), output, errors },
  },
  events: {},
} as const satisfies Rpc.PortableDefinition

export type Effect = "allow" | "ask" | "deny"

export interface DomainView {
  readonly name: string
  readonly state?: string
  readonly mailboxes?: number
  readonly aliases?: number
  readonly rewrites?: number
}

export interface AccountView {
  readonly id: string
  readonly email: string
  readonly label?: string
  readonly domains?: readonly DomainView[]
  readonly checkedAt?: string
  readonly error?: string
  readonly signedIn: boolean
  readonly isDefault: boolean
}

export interface StateView {
  readonly revision: number
  readonly fingerprint: string
  readonly accounts: readonly AccountView[]
  readonly agents: readonly { id: string; name: string; mode: string }[]
  readonly defaults: Record<string, Effect>
  readonly cells: Record<string, Record<string, Record<string, Effect>>>
  readonly session?: { readonly root: string; readonly cells: Record<string, Record<string, Effect>> }
}

export interface ImportPreview {
  readonly createdAt: string
  readonly accounts: readonly { id: string; status: string }[]
  readonly secrets: number
  readonly permissionEntities: number
}

export function inherited(state: Pick<StateView, "cells" | "defaults">, entity: string, capability: string, agent: string): Effect {
  if (agent !== "*") { const own = state.cells[entity]?.[agent]?.[capability]; if (own) return own }
  return state.cells[entity]?.["*"]?.[capability] ?? state.defaults[capability] ?? "ask"
}
