import { test } from "node:test"
import assert from "node:assert/strict"
import { ACTIONS, auditDomain, findAction, readDiagnostics, route, ruleMatches, searchActions } from "./actions.js"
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

test("routing follows aliases, rewrites, identities and the catch-all to the mailboxes mail ends in", () => {
  const routed = (target: string, change: (d: ReturnType<typeof data>) => void = () => {}) => { const d = data(); change(d); return route(d, target) }
  // An alias of an alias of an identity ends in the identity's mailbox; confirmed forwardings are copies.
  const chain = routed("team@example.com", d => d.aliases.push({ address: "team@example.com", local_part: "team", destinations: ["postmaster@example.com", "sales@example.com"] }))
  assert.deepEqual(chain.endsIn, ["alice@example.com"])
  assert.deepEqual(chain.copiesTo, ["a@gmail.com"], "alice's confirmed forwarding")
  assert.equal(chain.lost, undefined)
  // Mailboxes that may not receive and addresses that do not exist are reported, not counted.
  const info = routed("info@example.com")
  assert.deepEqual([info.endsIn, info.lost], [["alice@example.com"], ["bob@example.com may not receive mail"]])
  assert.deepEqual(routed("old@example.com").lost, ["ghost@example.com does not exist"])
  assert.deepEqual(routed("shop-x@example.com").endsIn, ["alice@example.com"], "a rewrite")
  // Circles end; other domains are listed, not followed.
  const circle = routed("a@example.com", d => d.aliases.push({ address: "a@example.com", local_part: "a", destinations: ["b@example.com"] }, { address: "b@example.com", local_part: "b", destinations: ["a@example.com", "x@other.example"] }))
  assert.deepEqual([circle.endsIn, circle.lost, circle.otherDomains], [[], ["a@example.com → b@example.com → a@example.com goes in a circle"], ["x@other.example"]])
  // The catch-all is followed too; a dangling destination is not passed on to it (not documented).
  const caught = routed("nobody@example.com", d => { d.domain.catchall_destinations = ["postmaster@example.com"] })
  assert.deepEqual([(caught.routes as Record<string, unknown>[])[0]!.kind, caught.endsIn], ["catch-all", ["alice@example.com"]])
  assert.deepEqual(routed("old@example.com", d => { d.domain.catchall_destinations = ["alice@example.com"] }).lost, ["ghost@example.com does not exist (whether the catch-all takes it is not documented)"])
})

test("diagnostics: Migadu's {status, checks} answer, a list of checks, anything else unknown", () => {
  assert.deepEqual(readDiagnostics({ status: "ok", checks: { verify: "ok", nameservers: "ok", spf: "ok", mx: "ok", dkim: "ok" } }), { status: "ok", checks: { verify: "ok", nameservers: "ok", spf: "ok", mx: "ok", dkim: "ok" }, failing: [] })
  assert.deepEqual(readDiagnostics({ status: "failed", checks: { verify: "ok", mx: "missing", spf: { status: "invalid" }, dkim: false } })!.failing, ["mx", "spf", "dkim"])
  assert.deepEqual(readDiagnostics({ checks: [{ name: "mx", status: "ok" }, { name: "dkim", status: "missing" }] })!.failing, ["dkim"])
  for (const other of [null, "ok", [], { domain_name: "example.com" }]) assert.equal(readDiagnostics(other), undefined, JSON.stringify(other))
})

test("audit: missing role addresses, dangling aliases, disabled targets, stale forwardings", () => {
  const passing = { status: "ok", checks: { verify: "ok", nameservers: "ok", spf: "ok", mx: "ok", dkim: "ok" } }
  const lines = (findings: Record<string, unknown>[]) => findings.map(item => `${item.severity} ${item.item}: ${item.finding}`)
  const text = lines(auditDomain(data(), passing))
  assert.ok(text.includes("warning abuse@example.com: abuse@ does not exist (RFC 2142 expects it for complaints, and Migadu's API page says it must exist)"), text.join("\n"))
  assert.ok(!text.some(line => line.includes("postmaster@")), "postmaster exists as an alias")
  assert.ok(text.includes("problem old@example.com: delivers to ghost@example.com, which does not exist"))
  assert.ok(text.includes("warning info@example.com: delivers to bob@example.com, a mailbox that may not receive mail"))
  assert.ok(text.some(line => /^warning bob@example\.com: forwarding to bob@old\.example is not confirmed yet/.test(line)))
  assert.ok(text.includes("info bob@example.com: mailbox can neither send nor receive (disabled?)"))
  assert.ok(!text.some(line => /DNS/.test(line)), "passing diagnostics raise nothing")
  // Without postmaster@ the domain breaks RFC 5321; through the catch-all only, a role address is just a note.
  const bare = { ...data(), aliases: [] }
  assert.ok(lines(auditDomain(bare, passing)).includes("problem postmaster@example.com: postmaster@ does not exist (RFC 5321 §4.5.1 requires it on every domain that receives mail)"))
  const caught = lines(auditDomain({ ...bare, domain: { ...bare.domain, catchall_destinations: ["alice@example.com"] } }, passing))
  assert.ok(caught.includes("info postmaster@example.com: postmaster@ is received only through the catch-all"), caught.join("\n"))
  assert.ok(caught.includes("info example.com: catch-all delivers every unknown address to alice@example.com (it also collects spam sent to guessed addresses)"))
  const pointed = lines(auditDomain({ ...data(), domain: { ...data().domain, catchall_destinations: ["postmaster@example.com"] } }, passing))
  assert.ok(pointed.some(line => line.startsWith("info example.com: catch-all delivers every unknown address to postmaster@example.com, ending in alice@example.com")), pointed.join("\n"))
  assert.ok(pointed.includes("warning old@example.com: delivers to ghost@example.com, which does not exist (only the catch-all might take it)"))
})

test("audit: an inactive domain is one finding with the next step; failing checks on an active domain are named", () => {
  const empty = (state: string, extra: Record<string, unknown> = {}) => ({ domain: { name: "new.org", state, can_send: state === "active", can_receive: state === "active", ...extra }, mailboxes: [], aliases: [], rewrites: [] })
  const domainFindings = (findings: Record<string, unknown>[]) => findings.filter(item => item.item === "new.org").map(item => [item.severity, item.finding, item.fix])
  const ready = { status: "ok", checks: { verify: "ok", nameservers: "ok", spf: "ok", mx: "ok", dkim: "ok" } }
  assert.deepEqual(domainFindings(auditDomain(empty("inactive"), ready)), [["problem", "domain state is inactive; Migadu's DNS checks pass, so it can be activated", "activate-domain domain=new.org (asks the user)"]])
  const notReady = { status: "failed", checks: { verify: "missing", nameservers: "ok", spf: "missing", mx: "missing", dkim: "missing" } }
  assert.deepEqual(domainFindings(auditDomain(empty("inactive"), notReady)).map(item => item.slice(0, 2)), [["problem", "domain state is inactive; failing DNS checks: verify (missing), spf (missing), mx (missing), dkim (missing)"]])
  assert.deepEqual(domainFindings(auditDomain(empty("inactive"))).map(item => item[1]), ["domain state is inactive"], "without diagnostics")
  const findings = auditDomain(empty("inactive"), notReady)
  assert.deepEqual(findings.filter(item => item.severity === "problem").map(item => item.item), ["new.org", "postmaster@new.org"])
  assert.deepEqual(findings.filter(item => item.severity === "warning").map(item => item.item), ["abuse@new.org"])
  // Active: mail-flow checks are problems, the others warnings; a request error is a note.
  const active = domainFindings(auditDomain(empty("active"), { status: "failed", checks: { verify: "missing", nameservers: "wrong", spf: "ok", mx: "ok", dkim: "missing" } }))
  assert.deepEqual(active.map(item => item.slice(0, 2)), [["problem", "Migadu's DNS checks fail: dkim (missing)"], ["warning", "Migadu's DNS checks fail: verify (missing), nameservers (wrong)"]])
  assert.deepEqual(domainFindings(auditDomain(empty("active"), undefined, "Migadu GET /domains/new.org/diagnostics → 500: oops")).map(item => item.slice(0, 2)), [["info", "Migadu's DNS diagnostics could not be read: Migadu GET /domains/new.org/diagnostics → 500: oops"]])
  assert.deepEqual(domainFindings(auditDomain(empty("active", { can_receive: false }), ready)).map(item => item[1]), ["the domain cannot receive mail"])
  // An answer of an unknown shape still gets a look.
  assert.ok(domainFindings(auditDomain(empty("active"), { result: "error", detail: "mx" })).some(item => /may report a problem/.test(String(item[1]))))
})

test("inventory: accounts, keys and domains at a glance", () => {
  assert.match(inventory([], {}, new Set()), /No Migadu accounts are configured yet/)
  const accounts = [{ id: "work", email: "admin@example.com", updatedAt: "" }, { id: "home", email: "me@home.example", updatedAt: "" }]
  const text = inventory(accounts, { work: { checkedAt: "x", domains: [{ name: "example.com", state: "active", mailboxes: 2, aliases: 4, rewrites: 1 }, { name: "newdomain.org", state: "inactive" }] } }, new Set(["work"]))
  assert.match(text, /work \(admin@example\.com\): 2 domains: example\.com \(active\); newdomain\.org \(inactive\)/, "names and state only: counts change too often for a tool description")
  assert.match(text, /home \(me@home\.example\): no API key yet \(migadu_request_key\)/)
})
