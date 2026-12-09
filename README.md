# backoffice-gate

> **Work in progress — not ready for production.** It works end to end on the test bench; it has not been reviewed
> or used on a real site yet.

A login gate that sits **in front of** a PHP back office (WordPress, phpMyAdmin, Matomo, a staging site…) on **shared
hosting** (cPanel, o2switch…), with no third party such as Cloudflare Access and no VPS.

- Humans sign in with a **passkey** (fingerprint, face or PIN); a password plus a TOTP code as a fallback.
- No account creation page: an administrator issues a **one-time enrollment link** from the command line.
- Requests without a valid session never reach the application: Apache checks the session before PHP runs (`.htaccess`),
  and PHP checks it again before the application where the host allows it.
- **Tokens for AI agents and scripts**, revocable one by one, limited to some paths and HTTP methods (REST API, MCP…),
  sent in an `X-Gate-Token` header; only their SHA-1 is stored.
- **« Connect a service »** (WordPress admin bar): a plugin that connects to Google Drive, Dropbox… gets its
  authorization back from the service's site, which the gate would refuse; a pass of 10 minutes, for the person who
  clicked only, lets it through (in Chrome as well as Firefox).
- WordPress can still check its own home page after a background update and roll back a plugin that breaks it: that
  one request, from the server itself, with the key WordPress just set, gets through.

The gate knows nothing about the applications it protects: an application is described by a **profile** (protected
paths, public paths, machine access).

## Use

```bash
composer install --no-dev
bin/gate install --docroot=<web root> --data=<directory outside the web root> --origin=https://<host> [--profile=wordpress] [--prepend]
bin/gate user:add alice --display="Alice Martin" --data=<data directory>   # prints a one-time enrollment link
bin/gate token:add claude --paths="/wp-json/mcp/*" --methods=GET,POST,DELETE --days=90 --data=<data directory>   # prints the token once
```

Connecting an AI agent (WordPress MCP Adapter, Claude Code): [`docs/agents.md`](docs/agents.md).
Text to send people with their enrollment link: [`docs/notice/`](docs/notice/) (English, French).
Lost device: `bin/gate passkey:list <name>`, then `passkey:remove <name> <number>`, or `user:reset <name>` (every passkey
and the backup method removed, new link). Backup method to set again: `fallback:remove <name>`; it is never replaced
from the web.

Then a cron job every 5 minutes: `bin/gate cron --data=<data directory>` (expired sessions, passes, loopback checks and tokens, `.htaccess`
block restored if needed); WordPress also needs `php <web root>/wp-cron.php`. Check a host: `bin/gate doctor`.
All commands: `bin/gate help`.

## Status

| Part | State |
|---|---|
| Lock 1 (Apache), lock 2 (prepend), sessions, passkeys, TOTP fallback, rate limits, tokens, installer, command line | written; unit tests and an end-to-end test (`bench/`) pass |
| Tested on o2switch | lock 1; enrollment and passkey sign-in with real passkeys (Chrome, Firefox, an Android phone; a passkey created by Firefox for Android, which the phone finds only through the sign-in by user name); password + code fallback, with Firefox's password manager; tokens; an MCP session through the gate to WordPress's MCP Adapter (`docs/hosts/o2switch.md`) |
| WordPress profile and must-use plugin | written; end-to-end test on a real WordPress (`bench/e2e_wordpress.py`) passes; tested on o2switch (« Connect a service »: WPvivid Pro connected to Google Drive with Firefox; Chrome on the bench only; WordPress's check of its own home page after an update) |
| Integrity cron (`bin/gate cron`), host check (`bin/gate doctor`) | written; tested on both benches and on o2switch |

Design: [`docs/architecture.md`](docs/architecture.md). Threat model: [`docs/threat-model.md`](docs/threat-model.md).
Leads that are not planned: [`docs/ideas.md`](docs/ideas.md).
Hosts: [`docs/hosts/`](docs/hosts/). Reporting a vulnerability: [`SECURITY.md`](SECURITY.md). Licence: MIT.
