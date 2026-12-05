# backoffice-gate (working name)

> **Work in progress — not usable yet.** Nothing here is ready to protect a real site.

A login gate that sits **in front of** a PHP back office (WordPress, phpMyAdmin, Matomo, a staging site…) on **shared hosting** (cPanel, o2switch…), with no third party such as Cloudflare Access and no VPS.

- Humans sign in with a **passkey** (TOTP as a fallback).
- AI agents and scripts get **revocable tokens**, limited to some paths and HTTP methods (REST API, MCP…).
- Requests without a valid session never reach the application: PHP files are checked by a script PHP runs before any other (`auto_prepend_file`), static files by Apache itself (`.htaccess`).

The gate knows nothing about the applications it protects: an application is described by a **profile** (protected paths, public paths, machine access).

## Status

| Part | State |
|---|---|
| Proof of concept (`poc/`): `auto_prepend_file` coverage, session check by Apache | written, tested locally |
| Core, profiles, installer, `doctor` | not started |

Design: [`docs/architecture.md`](docs/architecture.md).
