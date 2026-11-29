import { test } from "node:test"
import assert from "node:assert/strict"
import { ACTIONS, auditDomain, findAction, route, ruleMatches, searchActions } from "./actions.js"
import { address, addressList, classifyRest, defaultEffect, domainName, external, localPart, normalizeAccount, passwordFields, segment, withoutSecrets } from "./model.js"
import { inventory } from "./tools.js"

test("accounts: an id and the Migadu login, nothing else", () => {
  assert.deepEqual(normalizeAccount({ id: "work", email: " Admin@Example.com " }, new Date(0)), { id: "work", email: "Admin@Example.com", updatedAt: "1970-01-01T00:00:00.000Z" })
  assert.throws(() => normalizeAccount({ id: "work" }), /email \(the Migadu login\) must be an email address/)
  assert.throws(() => normalizeAccount({ id: "work", email: "a@b.c", key: "secret" }), /Unknown account field "key"/)
  assert.throws(() => normalizeAccount({ id: "-bad", email: "a@b.c" }), /account id/)
})

test("names: domains in punycode, local parts from full addresses, destination lists", () => {
  assert.equal(domainName("Bücher.Example."), "xn--bcher-kva.example")
  assert.throws(() => domainName("example"), /not a valid domain/)
  assert.throws(() => domainName("a b.com"), /must be a domain name/)
  assert.equal(localPart("Bob@Example.com", "example.com"), "bob")
  assert.equal(localPart("shop-*", "example.com"), "shop-*")
  assert.throws(() => localPart("bob@other.org", "example.com"), /is not on example.com/)
  assert.equal(address("Info@Bücher.example"), "info@xn--bcher-kva.example")
  assert.deepEqual(addressList("a@example.com, B@Example.com"), ["a@example.com", "b@example.com"])
  assert.deepEqual(external(["a@example.com", "x@gmail.com"], "example.com"), ["x@gmail.com"])
  assert.throws(() => addressList([]), /at least one/)
  assert.equal(segment("bob@old.example"), "bob@old.example")
  assert.equal(segment("a b/c"), "a%20b%2Fc")
})

test("passwords: found anywhere in a request, removed from anything returned", () => {
  assert.deepEqual(passwordFields({ name: "x", fields: { password: "p" }, list: [{ new_password: "q" }], password_use: "custom", password_recovery_email: "a@b.c" }), ["fields.password", "list[0].new_password"])
  assert.deepEqual(passwordFields({ password: "" }), [], "an empty value is not a password")
  assert.deepEqual(withoutSecrets({ a: 1, password: "x", nested: [{ password: "y", b: 2 }] }), { a: 1, nested: [{ b: 2 }] })
})

test("permissions: reads allowed; deletes, mail flow, outside copies and unknown writes ask", () => {
  assert.deepEqual(["domains-read", "domains-write", "mailboxes-write", "addresses-write", "manage"].map(defaultEffect), ["allow", "allow", "allow", "allow", "allow"])
  assert.deepEqual(["domains-admin", "mailboxes-delete", "addresses-delete", "forwardings-write", "forwardings-delete", "other-write", "remove"].map(defaultEffect), Array(7).fill("ask"))
  const cases: [string, string, unknown, string][] = [
    ["GET", "/domains", undefined, "domains-read"],
    ["GET", "/domains/example.com/activate", undefined, "domains-admin"],
    ["POST", "/domains", { name: "x.org" }, "domains-admin"],
    ["PATCH", "/domains/example.com", { tags: ["a"], description: "b" }, "domains-write"],
    ["PATCH", "/domains/example.com", { tags: ["a"], catchall_destinations: ["a@example.com"] }, "domains-admin"],
    ["GET", "/domains/example.com/mailboxes", undefined, "mailboxes-read"],
    ["POST", "/domains/example.com/mailboxes", { local_part: "a", name: "A" }, "mailboxes-write"],
    ["POST", "/domains/example.com/mailboxes", { local_part: "a", forwarding_to: "x@gmail.com" }, "forwardings-write"],
    ["DELETE", "/domains/example.com/mailboxes/a", undefined, "mailboxes-delete"],
    ["GET", "/domains/example.com/mailboxes/a/identities", undefined, "addresses-read"],
    ["POST", "/domains/example.com/mailboxes/a/forwardings", { address: "x@gmail.com" }, "forwardings-write"],
    ["DELETE", "/domains/example.com/mailboxes/a/forwardings/x@gmail.com", undefined, "forwardings-delete"],
    ["PUT", "/domains/example.com/aliases/info", { destinations: ["a@example.com"] }, "addresses-write"],
    ["PUT", "/domains/example.com/aliases/info", { destinations: "a@example.com,x@gmail.com" }, "forwardings-write"],
    ["DELETE", "/domains/example.com/rewrites/shops", undefined, "addresses-delete"],
    ["GET", "/something-new", undefined, "other-read"],
    ["POST", "/something-new", {}, "other-write"],
  ]
  for (const [method, path, body, expected] of cases) assert.equal(classifyRest(method, path, body), expected, `${method} ${path}`)
})

test("the action catalog: every action has a schema and a permission; search finds by group and words", () => {
  assert.equal(ACTIONS.length, 38)
  assert.equal(new Set(ACTIONS.map(action => action.name)).size, ACTIONS.length, "unique names")
  for (const action of ACTIONS) assert.match(action.capability({}), /^(domains|mailboxes|addresses|forwardings|other)-(read|write|admin|delete)$/, action.name)
  assert.deepEqual(searchActions("aliases").slice(0, 5).map(action => action.name).sort(), ["create-alias", "delete-alias", "get-alias", "list-aliases", "update-alias"])
  assert.equal(searchActions("where does mail to an address go")[0]?.name, "find-address")
  assert.equal(findAction("create-mailbox")!.capability({ forwarding_to: "x@gmail.com" }), "forwardings-write")
  assert.equal(findAction("create-alias")!.capability({ domain: "example.com", destinations: ["x@gmail.com"] }), "forwardings-write")
  assert.equal(findAction("create-alias")!.capability({ domain: "example.com", destinations: ["a@example.com"] }), "addresses-write")
  assert.equal(findAction("update-domain")!.capability({ fields: { tags: ["x"] } }), "domains-write")
  assert.equal(findAction("update-domain")!.capability({ fields: { greylisting_enabled: false } }), "domains-admin")
})

const data = () => ({
  domain: { name: "example.com", state: "active", catchall_destinations: [] as string[] },
  mailboxes: [
    { address: "alice@example.com", local_part: "alice", may_receive: true, password_recovery_email: "a@p.example", identities: [{ address: "sales@example.com", may_receive: true }], forwardings: [{ address: "a@gmail.com", confirmed_at: "2026-10-01T00:00:00Z" }] },
    { address: "bob@example.com", local_part: "bob", may_receive: false, may_send: false, identities: [], forwardings: [{ address: "bob@old.example", confirmation_sent_at: new Date(Date.now() - 10 * 86_400_000).toISOString(), confirmed_at: null }] },
  ],
  aliases: [
    { address: "postmaster@example.com", local_part: "postmaster", destinations: ["alice@example.com"] },
    { address: "info@example.com", local_part: "info", destinations: ["alice@example.com", "bob@example.com"] },
    { address: "old@example.com", local_part: "old", destinations: ["ghost@example.com"] },
  ],
  rewrites: [{ name: "late", local_part_rule: "shop-*", order_num: 2, destinations: ["bob@example.com"] }, { name: "shops", local_part_rule: "shop-*", order_num: 1, destinations: ["alice@example.com"] }],
})

test("routing: exact addresses, then the sub-address, then rewrites by order, then the catch-all", () => {
  assert.ok(ruleMatches("shop-*", "Shop-Amazon"))
  assert.ok(!ruleMatches("shop-*", "myshop-x"))
  assert.ok(ruleMatches("a.*.b", "a.x.b") && !ruleMatches("a.*.b", "aXxXb"), "dots are literal")
  const first = (target: string, extra: Partial<ReturnType<typeof data>> = {}) => (route({ ...data(), ...extra }, target).routes as Record<string, unknown>[])[0]!
  assert.equal(first("alice@example.com").kind, "mailbox")
  assert.equal(first("sales@example.com").kind, "identity")
  assert.equal(first("info@example.com").delivers, "to alice@example.com, bob@example.com")
  assert.deepEqual([first("alice+news@example.com").kind, first("alice+news@example.com").via], ["mailbox", "sub-address (the part after + is a tag)"])
  assert.equal(first("shop-amazon@example.com").name, "shops", "lowest order_num wins")
  assert.equal(first("nobody@example.com").kind, "none")
  assert.equal(first("nobody@example.com", { domain: { name: "example.com", state: "active", catchall_destinations: ["alice@example.com"] } }).kind, "catch-all")
  assert.match(String(first("bob@example.com").delivers), /may not receive/)
})

test("audit: missing role addresses, dangling aliases, disabled targets, stale forwardings, inactive domains", () => {
  const findings = auditDomain(data(), { checks: [{ name: "mx", status: "ok" }] })
  const text = findings.map(item => `${item.severity} ${item.item}: ${item.finding}`)
  assert.ok(text.includes("problem abuse@example.com: abuse@ does not exist (RFC 2142 expects it; mail providers report problems there)"), text.join("\n"))
  assert.ok(!text.some(line => line.startsWith("problem postmaster@")), "postmaster exists as an alias")
  assert.ok(text.includes("problem old@example.com: delivers to ghost@example.com, which does not exist"))
  assert.ok(text.includes("warning info@example.com: delivers to bob@example.com, a mailbox that may not receive mail"))
  assert.ok(text.some(line => /^warning bob@example\.com: forwarding to bob@old\.example is not confirmed yet/.test(line)))
  assert.ok(text.includes("info bob@example.com: mailbox can neither send nor receive (disabled?)"))
  assert.ok(!text.some(line => /DNS diagnostics/.test(line)), "ok diagnostics raise nothing")
  const inactive = auditDomain({ domain: { name: "new.org", state: "inactive", can_receive: false }, mailboxes: [], aliases: [], rewrites: [] }, { checks: [{ name: "mx", status: "missing" }] })
  assert.deepEqual(inactive.filter(item => item.severity === "problem").map(item => item.item), ["new.org", "new.org", "postmaster@new.org", "abuse@new.org"])
  assert.ok(inactive.some(item => item.severity === "warning" && /may report a problem/.test(String(item.finding))))
})

test("inventory: accounts, keys and domains at a glance", () => {
  assert.match(inventory([], {}, new Set()), /No Migadu accounts are configured yet/)
  const accounts = [{ id: "work", email: "admin@example.com", updatedAt: "" }, { id: "home", email: "me@home.example", updatedAt: "" }]
  const text = inventory(accounts, { work: { checkedAt: "x", domains: [{ name: "example.com", state: "active", mailboxes: 2, aliases: 4, rewrites: 1 }, { name: "newdomain.org", state: "inactive" }] } }, new Set(["work"]))
  assert.match(text, /work \(admin@example\.com\): 2 domains: example\.com \(active, 2 mailboxes, 4 aliases, 1 rewrites\); newdomain\.org \(inactive\)/)
  assert.match(text, /home \(me@home\.example\): no API key yet \(migadu_request_key\)/)
})
