# oc-migadu

[Migadu](https://www.migadu.com) email hosting for OpenCode agents: domains (adding, DNS records, checks,
activation), mailboxes, identities, aliases, forwardings and rewrites, plus helpers that keep an organization
tidy — an overview, "where does mail to this address go?", an audit and a full snapshot. Agents never see your API
key or any mailbox password. By default, deleting, changing how mail flows, and copying mail to other domains ask
first. macOS and Linux; the current OpenCode (2.5.1) and Pixi.

## Accounts and keys

Each account here is one Migadu login (the email you sign in to admin.migadu.com with). Create an API key while
signed in with that login (**My Account → API Keys**, e.g. named "OpenCode"),
then enter it in **Settings › Accounts › Migadu**
(**Add account** asks for the login, then the key) or in a terminal:

```sh
pixi run key-set work you@example.com    # asks for the key with echo off
```

The key is stored encrypted in `~/.local/share/oc-migadu` and masked if it ever shows up in a tool result. It
reaches what its Migadu user may: an admin sees every domain of the organization, a domain admin only theirs.
Removing an account here does not delete the key in Migadu.

## Passwords

Agents never set or see passwords. New mailboxes get an invitation: Migadu emails the person's current address
(`password_recovery_email`), and they choose their own password. To set a password yourself, use **Set password** on
the account in **Settings › Accounts › Migadu**, or:

```sh
pixi run password-set work alice@example.com   # asks twice with echo off; sent straight to Migadu, not stored
```

Requests from agents that contain a password (any field named `password`) are refused before anything reaches
Migadu, through the actions and through `migadu_rest` alike.

## What agents get

| Tool | |
|---|---|
| `migadu_list` | Accounts, their domains with state and counts, the request budget, and what the agent may do; the tool description lists the accounts and domains (no counts, so it stays fixed and prompt caching keeps working) |
| `migadu_find_actions` / `migadu_run` | 38 actions: every API operation on domains, mailboxes, identities, forwardings, aliases and rewrites, plus `overview`, `find-address`, `audit` and `snapshot` |
| `migadu_rest` | Any path of the Migadu API, still checked against the permissions |
| `migadu_account_upsert` / `_remove`, `migadu_request_key`, `migadu_request_password`, `migadu_refresh` | Setup; the two `request` tools tell the user what to enter where |

The `migadu` skill covers which object fits which job (alias, identity, forwarding, rewrite, catch-all, mailbox),
onboarding and offboarding people, adding a domain and its DNS records, forwardings, plans and daily limits, spam
settings, mail-client settings and the API's quirks. Facts come from Migadu's own pages; what Migadu does not
document is marked as unconfirmed.

### Keeping things tidy

- `audit` checks every domain: an inactive domain (and whether its DNS already passes, so it can just be activated),
  failing DNS checks, a missing `postmaster@` (required by RFC 5321) or `abuse@` (expected by RFC 2142), aliases and
  rewrites that deliver to addresses that do not exist or to mailboxes that may not receive, the catch-all and where
  it ends, expired or expiring addresses, forwardings that were never confirmed or are blocked, disabled mailboxes,
  `wildcard_sender`. Problems first, then warnings, then notes.
- `find-address` shows what receives an address (mailbox, identity, alias, `+tag` sub-address, rewrite, catch-all, or
  nothing), the mailboxes the mail ends up in after following aliases and rewrites, copies to other providers, and
  which aliases or rewrites deliver to it, before anything is created or removed.
- `overview` lists everything on one page; `snapshot` returns the complete configuration (never passwords) to keep
  for later comparison.

## Permissions

Per account: domains (read, **tags & description**, **mail flow & new domains**), mailboxes, aliases-identities-rewrites
and forwardings (each read, change, delete), other API paths, and edit/remove account. Defaults: reads, tags and
descriptions, and changes to mailboxes, aliases, identities and rewrites run; deletes, mail-flow settings (adding or
activating a domain, spam, greylisting, catch-all, allow/deny lists, mailbox defaults), forwardings or anything else
that sends mail to another domain, and unknown writes ask. A mailbox delete prompt shows how much mail it holds and
its identities and forwardings. Every cell is editable in the Migadu tab of **Settings › Accounts**
in the Desktop app, or with `/migadu` in the terminal; **Allow always** on a prompt writes allow. Migadu's own
roles still apply.

## Migadu's request limit

Migadu's support has stated a limit of 60 API requests in 2 minutes; going over returns 403 "Request forbidden by
administrative rules" and can block your IP address for a while. The plugin allows at most **50 requests in any 2
minutes**, for all accounts and all OpenCode windows on this computer together, and pauses every Migadu request for
3 minutes if Migadu refuses anyway. Agents see the budget in `migadu_list`, and the skill tells them what each helper
costs. The background inventory check (domains plus counts for up to 5 domains) runs at most every half hour in
total. Change the limit with the plugin option `requestLimit` (requests per 2 minutes).

## In the terminal

The OpenCode TUI has the same view: type `/migadu` (or pick it in the command palette,
Ctrl-P). It shows your Migadu logins, their API keys, mailbox passwords, the default account, permissions, and export and import. Secrets are typed into a masked field and go straight to the plugin,
as in the desktop app; the agent only learns that they are set.

## Install

Requires the current [OpenCode](https://opencode.ai) (2.5.1; CLI or Desktop) and [Pixi](https://pixi.sh); macOS or Linux.

```sh
pixi exec git clone https://github.com/p-w-rs/oc-migadu.git && cd oc-migadu   # git from conda-forge
pixi run --locked install          # runs the tests, then installs a verified snapshot
```

OpenCode picks up the change by itself (or use `/reload`).
Then open **Settings › Accounts › Migadu** (or `/migadu` in a session)
and add an account, or from a terminal: `pixi run key-set <name> <migadu login>`. Agents can also set things up when
you ask ("connect my Migadu account"); the key itself is always entered by you.

```sh
pixi run --locked install-status   # what is installed, and whether its files are intact
pixi run --locked rollback         # back to the previous snapshot
pixi run --locked uninstall        # removes only this plugin's entry; your data stays
```

Updating: `pixi exec git pull && pixi run --locked install`. Accounts, keys and permissions live in
`~/.local/share/oc-migadu` and survive updates; move them between computers with **Export** / **Import** in the view.
oc-migadu needs no command-line tools from your computer: it talks to Migadu's API directly.

## What the API cannot do

Migadu's API (which Migadu calls an early beta) has no way to delete domains (on purpose), manage users, admin roles
or API keys, set up domain aliases or transfers, change billing, edit Migadu-hosted DNS, or touch filters, messages,
calendars or backups. Agents send you to the Migadu admin for those.

Migadu documents its API thinly. What the plugin relies on was checked against the real API in November 2026: the
shape of every list, the DNS check results, activating a domain, an update changing only the fields sent, and a
delete answering with the deleted object. Where a third-party client reports something different (HTTP 500 for some
deletes), the plugin checks with a second request instead of guessing. The skill marks what was seen, and lists
what is still unconfirmed.

## Development

```sh
pixi run --locked test            # fake Migadu API, real answers (logins, every resource, the 403 limit, a DELETE 500)
pixi run --locked smoke-host      # real OpenCode CLI (pinned in the script), scripted model, fake Migadu
pixi run --locked desktop-dev start   # isolated OpenCode Desktop with a fake Migadu; the key is in .local/desktop
```
