# backoffice-gate (working name)

> **Work in progress — not ready for production.** It works end to end on the test bench; it has not been reviewed
> or used on a real site yet.

A login gate that sits **in front of** a PHP back office (WordPress, phpMyAdmin, Matomo, a staging site…) on **shared
hosting** (cPanel, o2switch…), with no third party such as Cloudflare Access and no VPS.

- Humans sign in with a **passkey** (fingerprint, face or PIN); a password plus a TOTP code as a fallback.
- No account creation page: an administrator issues a **one-time enrollment link** from the command line.
- Requests without a valid session never reach the application: Apache checks the session before PHP runs (`.htaccess`),
  and PHP checks it again before the application where the host allows it.
- Planned: revocable **tokens for AI agents and scripts**, limited to some paths and HTTP methods (REST API, MCP…).

The gate knows nothing about the applications it protects: an application is described by a **profile** (protected
paths, public paths, machine access).

## Use

```bash
composer install --no-dev
bin/gate install --docroot=<web root> --data=<directory outside the web root> --origin=https://<host> [--prepend]
bin/gate user:add alice --display="Alice Martin" --data=<data directory>   # prints a one-time enrollment link
```

Then a cron job every few minutes: `bin/gate session:cleanup --data=<data directory>`. All commands: `bin/gate help`.

## Status

| Part | State |
|---|---|
| Lock 1 (Apache), lock 2 (prepend), sessions, passkeys, TOTP fallback, rate limits, installer, command line | written; unit tests and an end-to-end test (`bench/`) pass |
| Tested on o2switch | lock 1, enrollment and passkey sign-in in Chrome with a real passkey (`docs/hosts/o2switch.md`) |
| Tokens for AI agents, WordPress profile and must-use plugin, integrity cron, `doctor` | not started |

Design: [`docs/architecture.md`](docs/architecture.md). Hosts: [`docs/hosts/`](docs/hosts/).
