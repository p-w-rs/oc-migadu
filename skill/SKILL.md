---
name: migadu
description: Manage Migadu email hosting through the oc-migadu tools — domains (adding, DNS records, diagnostics, activation), mailboxes (invitations, settings, limits, disabling instead of deleting), identities, aliases, forwardings, rewrites and catch-all; where an address delivers; auditing and tidying an organization; onboarding and offboarding people; Migadu's plans, daily limits, API request limit, spam settings and mail-client settings. Load before non-trivial Migadu work.
---

# Working with Migadu

Facts below come from Migadu's own pages (API page updated 2024-12-09, pricing as of Nov 2026, guides mostly from
2020) unless marked *seen* (observed on the real API of one organization in Nov 2026), *third-party* or
*unconfirmed*. Migadu calls its API "early beta".

## Tools

- `migadu_list`: accounts (each one is a Migadu login), their domains with state and counts, the request budget, and
  what you may do. The tool description already shows the inventory.
- `migadu_run action=overview` (whole organization or `domain`), `audit`, `find-address`, `snapshot`: read-only
  helpers for looking around and tidying up.
- `migadu_find_actions` (keyword, then `names=[...]` for parameters) → `migadu_run`: 38 actions covering every API
  operation on domains, mailboxes, identities, forwardings, aliases and rewrites.
- `migadu_rest`: any path relative to `https://api.migadu.com/v1` when no action fits (it still checks permissions and
  refuses passwords).
- Setup: `migadu_account_upsert {id, email}` (email = the Migadu login), `migadu_request_key` (the user enters the API
  key outside the chat), `migadu_refresh`, `migadu_account_remove`.
- Default permissions: reads, domain tags/description, mailbox, alias, identity and rewrite changes run without asking.
  These ask the user: deletes; mail-flow settings (adding or activating a domain, spam, greylisting, catch-all,
  allow/deny lists, mailbox defaults); forwardings and anything else that sends mail to another domain; unknown writes.

## Rules

1. **Never handle passwords.** New mailboxes always get an invitation: Migadu emails `password_recovery_email` (an
   address the person reads today) and they set their own password. For any other password (a reset, an identity with
   `password_use: "custom"`), call `migadu_request_password`: the user sets it in Settings → Migadu → Set password, or
   with `pixi run password-set` in the oc-migadu folder. Requests that contain a password are refused.
2. **Mind the request limit.** Migadu Support stated "The threshold for the rate limit is 60 requests in 2 minutes"
   (quoted in github.com/metio/migadu-client.go pull request 30, 2026; not on Migadu's site). Going over returns HTTP
   403 "Request forbidden by administrative rules" and can block the computer's IP for a while. The plugin allows 50
   requests per 2 minutes for all accounts on this computer together, and pauses everything for 3 minutes after such
   a 403. Costs: `overview` and `snapshot` 1 + 3 per domain, `audit` 1 + 4 per domain, `find-address` 4, most other
   actions 1 (deletes up to 2, and a mailbox delete looks it up first). For bulk work, list once, plan, then change.
   Expect about 2.4 s per request once the budget is used up, and tell the user how long a big job will take.
3. **Look before changing addresses.** Run `find-address` first. `routes` is what receives the address now
   (mailbox, identity, alias, sub-address, rewrite, catch-all or nothing); `endsIn` is the mailboxes the mail ends up
   in after following aliases, rewrites, identities and the catch-all on that domain; `lost` names dead ends (an
   address that does not exist, a mailbox that may not receive, a circle); `copiesTo` lists confirmed forwardings to
   other providers; `receivesMailFrom` is what delivers to the address.
4. **Prefer reversible changes.** Deleting a mailbox deletes its mail; the API cannot undo it. To retire a mailbox,
   turn off `may_receive`/`may_send`, point its address elsewhere with an alias, or set `expires_on`. Delete only when
   the user has confirmed the mail is not needed.
5. **Read back after writes.** PUT changes only the fields it is sent (*seen* for aliases: the destinations stayed
   when only `is_internal` was sent); still send only the fields to change, and read the object back. Migadu noted in
   2020 that changes take about 3 minutes to apply (whether that applies to the API is unconfirmed); wait before
   testing a login or delivery.
6. **Not in the API**: deleting domains (on purpose), users and admin roles, API keys, domain aliases, domain
   transfers, billing and plans, hosted-DNS zones, Sieve filters, messages, calendars, backups. Send the user to the
   Migadu admin (https://admin.migadu.com), webmail, or IMAP/ManageSieve/CalDAV for those.

## Which object for which job

| Need | Use | Notes |
|---|---|---|
| Another address that delivers into existing mailbox(es) on the same domain | alias | same-domain destinations only; no storage, no login |
| Send and reply as info@ or billing@ from a person's mailbox | identity, `password_use: "none"` | a sender persona of that mailbox |
| An extra address that also signs in with the mailbox password | identity, `password_use: "mailbox"` | |
| Separate password per device or person on one mailbox | identity, `password_use: "custom"` | the user sets the password; limit it to the protocols it needs |
| Copy a mailbox's mail to an address at another provider | forwarding on the mailbox | the target must confirm; see Forwardings |
| Many addresses by pattern (shop-*, sec-*) | rewrite | same-domain destinations; lowest `order_num` first (*third-party*) |
| Mail to any unknown address | catch-all (`catchall_destinations` on the domain) | Migadu advises against it: it collects spam and hides typos |
| A person with their own storage, login and limits | mailbox | unlimited mailboxes on every plan |
| A throw-away sign-up address | alias with `expires_on` (+ `remove_upon_expiry`), or plus addressing `name+tag@` | plus addressing files mail into an auto-created folder named after the tag |
| Only Migadu users may write to it (staff list) | alias or mailbox with `is_internal: true` | outside senders are rejected |
| One mailbox that may send as anyone on the domain | `wildcard_sender` on the mailbox | impersonation risk; identities do not inherit it |

Routing as the plugin's `find-address` models it: exact addresses (mailboxes, identities, aliases), then the part
before `+` as a sub-address, then rewrites by `order_num`, then the catch-all, else Migadu rejects the mail. Migadu
lists "aliases, rewrites, mailboxes/identities, catchalls" without stating the exact order (*unconfirmed*), nor
whether an alias or rewrite destination that does not exist falls through to the catch-all (the plugin reports it
as lost). To keep plus-addressed mail in the Inbox instead of a tag folder, Migadu suggests a rewrite `name+*` →
`name@domain`.

## Keeping an organization tidy

- **Check-up**: `audit` lists problems first (an inactive domain, as one finding that says whether its DNS already
  passes so it can be activated; failing `mx`, `spf` or `dkim` checks on an active domain; a missing postmaster@;
  aliases or rewrites delivering to addresses that do not exist; blocked forwardings), then warnings (a missing
  abuse@, other failing DNS checks, deliveries to mailboxes that may not receive, forwardings unconfirmed for over a
  week, expired addresses, `wildcard_sender`), then notes (the catch-all and the mailboxes it ends in, role addresses
  reached only through the catch-all, disabled mailboxes, missing recovery emails, addresses expiring soon,
  diagnostics that could not be read). Fix with the actions it names; ask before deletes.
- **Catch-alls are deliberate**: a domain has none until someone sets `catchall_destinations` (Migadu admin or
  `update-domain`). Where one exists, the user chose it: mention what it collects, but never remove or change it
  unless asked.
- **Role addresses**: RFC 5321 §4.5.1 requires `postmaster` at every domain a mail server serves; RFC 2142 encourages
  `abuse` (and `hostmaster`/`webmaster` if you run DNS or web for the domain). Migadu's API page says admin,
  postmaster and abuse must exist and offers `create_default_addresses`, but what it creates varies: *seen*, domains
  added in 2025–26 had a mailbox `admin@` named "Postmaster" and an alias `postmaster@ → admin@`, and no `abuse@`.
  After adding a domain, run `audit` and add what is missing (e.g. `create-alias local_part=abuse
  destinations=admin@<domain>`).
- **Labels**: tag domains and give them a description (`update-domain fields={tags, description}`); give every
  mailbox a clear `name` and a `password_recovery_email`.
- **Onboarding a person**: `create-mailbox` (name, local part, their current address as `password_recovery_email`),
  then identities for role addresses they send as, then add them to shared aliases (`update-alias` destinations).
- **Offboarding a person**: `find-address` on their address → repoint every alias and rewrite that delivers to them →
  decide with the user: keep the mailbox disabled (`may_receive`/`may_send` false), redirect their address to a
  colleague with an alias (once the mailbox is gone; whether Migadu accepts an alias and a mailbox with the same
  address is *unconfirmed*), or set `expires_on` with `remove_upon_expiry`. Remove forwardings they set up.
- **Before big changes**: `snapshot` (complete configuration, never passwords) so the user can compare later.

## Adding a domain

1. `create-domain` (the plugin sends `create_default_addresses: true` and `hosted_dns: false`; Migadu "strongly"
   recommends against its own DNS hosting and plans to stop offering it, date unknown).
2. `domain-dns-records`, then set them at the DNS host: MX `aspmx1.migadu.com` (10) and `aspmx2.migadu.com` (20);
   SPF `v=spf1 include:spf.migadu.com -all` merged into the one SPF record (two SPF records are a permerror, RFC 7208);
   DKIM CNAMEs `key1`, `key2`, `key3._domainkey` → `keyN.<domain>._domainkey.migadu.com.`; DMARC on `_dmarc` (Migadu
   recommends `p=reject` once mail flows, relaxing if problems arise); the verification TXT `hosted-email-verify=…`.
   Optional: CNAME `autoconfig` → `autoconfig.migadu.com` for Thunderbird.
3. `domain-diagnostics` until it passes, then `activate-domain`. The answer is not documented; *seen*:
   `{"status":"ok","checks":{"verify":"ok","nameservers":"ok","spf":"ok","mx":"ok","dkim":"ok"}}` (no DMARC check;
   what a failing check says has not been seen yet, so read it). Migadu answers 422 `dns_check_failed` when DNS is
   not ready; DNS changes can take a while to be visible. A domain that is still inactive although its checks pass
   can simply be activated (`audit` says so).
4. `audit` the domain: postmaster@ and abuse@ (see Role addresses), and DNS.
- Common failures (Migadu support page): DKIM CNAMEs proxied by Cloudflare (must be DNS-only), the DNS editor
  appending the domain twice, missing MX records (also blocks sending), records lost in a nameserver switch,
  half-configured DNSSEC, an expired domain, the domain added with `www.`.

## Forwardings

- The target must click a confirmation link before copies arrive; targets on active domains of the same organization
  need none, and Migadu support can pre-approve domains you control. Up to 25 per mailbox.
- Migadu stores the message in the mailbox, then forwards it; only mail that reaches the Inbox is forwarded (Junk is
  not), and a copy always stays. Migadu advises against forwarding: it breaks authenticity checks, can hurt
  reputation, and Gmail may drop forwarded mail.
- Pending: `confirmation_sent_at` set and `confirmed_at` empty; blocked: `blocked_at`; paused: `is_active: false`.
  `expires_on` must be a future date.

## Plans and limits (migadu.com/pricing, Nov 2026)

| Plan | Price | Incoming/day | Outgoing/day | Storage (soft) |
|---|---|---|---|---|
| Micro | $19/year | 200 | 20 | 5 GB |
| Mini | $9/month or $90/year | 1,000 | 100 | 30 GB |
| Standard | $29/month or $290/year | 3,000 | 500 | 100 GB |
| Maxi | $99/month or $990/year | 10,000 | 2,000 | 500 GB |

- Limits are for the whole account (all domains and mailboxes together); mailboxes and addresses are unlimited.
- Over the daily limit: warnings, then 25% tolerance; after that incoming mail is deferred (senders retry) and outgoing
  mail is rejected. Storage never makes mail bounce. A 2026 customer report says mail stopped at about 10% over.
- Per-mailbox limits (`daily|weekly|monthly_incoming|outgoing_limit`) and domain defaults for new mailboxes
  (`mailbox_default_*`) prevent one mailbox from using up the account's quota; not available on Micro. *Seen*: all of
  them 0 on mailboxes that keep receiving mail, so 0 does not block mail; that it means "no limit" is not documented.
- Usage: `domain-usage` (storage in GB), `mailbox-usage` (storage in MB); a mailbox's `storage_usage` is in GB.
  *Seen* the same day on a one-mailbox domain: `storage_usage` 0.11 and `mailbox-usage` 128.46 MB roughly agree, but
  `domain-usage` said 0 GB: treat these numbers as approximate.
- Human correspondence only: no bulk mail, newsletters or transactional mail (occasional contact-form mail is fine).

## Spam settings

- Mailbox `spam_action` (*third-party list*): `none` (keep in Inbox), `subject` (prefix the subject), `folder` (Junk,
  the default), `drop`. `spam_aggressiveness` (*third-party*): `most_permissive`, `more_permissive`, `permissive`,
  `default`, `strict`, `stricter`, `strictest`.
- Domain: `spam_aggressiveness`, `greylisting_enabled`, `sender_allowlist`, `sender_denylist`, `recipient_denylist`
  (a third-party client describes deny-listed mail as silently dropped).
- POP3 cannot see Junk: for POP users and Gmail fetching, set `spam_action` to `subject` or `none`.
- Junk is purged after 30 days and Trash after 60 days.

## Mail clients (to tell users)

IMAP `imap.migadu.com:993` (TLS), POP3 `pop.migadu.com:995` (TLS), SMTP `smtp.migadu.com:465` (TLS) or `:587`
(STARTTLS); username = the full address, password = the mailbox (or identity) password. ManageSieve
`imap.migadu.com:4190`. Calendars and contacts: `https://cdav.migadu.com`. Webmail `https://webmail.migadu.com`,
admin `https://admin.migadu.com`, status `https://status.migadu.com`. Apple Mail needs the hosts entered by hand.

## API facts and quirks

- HTTP Basic: the Migadu login's email and an API key (My Account → API Keys). A key reaches what its user may:
  admins see all domains, domain admins only theirs.
- Domains change with PATCH; everything else with PUT. Domains have no DELETE.
- List answers wrap the array (*seen*): `domains`, `mailboxes`, `identities`, `forwardings`, `rewrites`, and
  `address_aliases` for aliases; no pagination is documented.
- International domain names come back in punycode; the plugin converts what you pass.
- Forwardings are addressed by the full target address; aliases and mailboxes by the local part; rewrites by name.
- Errors: 400 validation; 401 bad login or key ("the token is invalid or expired"); 403 either Migadu's request limit
  ("administrative rules": the plugin pauses) or a role restriction; 404 with texts like `no such domain`,
  `no such mailbox: bob`, `no such alias: info`, `no such mailbox identity: sales` (*seen*); 422 activation failed.
- A successful DELETE answers 200 with the deleted object, as documented (*seen* for an alias). One third-party
  client reports HTTP 500 for some deletes; the plugin checks with a GET after a server error and reports "deleted"
  only when the object is gone.
- Values (*seen*): unset fields are `null` (`password_recovery_email`; `is_internal` on an alias created without
  it). Domain `activated_at` is ISO 8601 in UTC; mailbox `activated_at`/`changed_at` are display strings, `HH:MM` for
  today and `DD/MM/YY` before (time zone not stated): do not compute with them.
- Mailbox answers have no `autorespond_*`, `footer_*` or `last_login_at` fields (*seen*), although third-party
  clients send them; a change to them cannot be read back.

## Unconfirmed: check before relying on it

Domain `state` values other than `inactive`/`active`; what `mx_proxy_enabled`, `subject_rewriting_enabled`,
`junk_subject_keyword_spam` and `delegations` do; whether PUT keeps omitted fields on objects other than aliases;
what a failing diagnostics check looks like; which addresses `create_default_addresses` creates; whether alias or
rewrite destinations that do not exist fall through to the catch-all; what happens at expiry without
`remove_upon_expiry`; whether `forwarding_to` at mailbox creation still needs confirmation; whether identities
receive into the parent mailbox; rewrite pattern syntax beyond `*`; whether Migadu acts on the `autorespond_*` and
`footer_*` fields; the request limit's scope and block length; admin two-factor sign-in and API key scopes.
