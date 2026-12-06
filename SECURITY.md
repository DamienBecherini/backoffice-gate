# Security policy

backoffice-gate is a security tool: a flaw in it can expose the sites it protects. Thank you for reporting one
privately.

## Status

Work in progress, no release yet. Only the `main` branch is maintained. It has not been reviewed by anyone other than
its author yet: do not rely on it alone for a site that matters.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the **Security** tab of this repository, then **Report a vulnerability**.
Please do not open a public issue, pull request or discussion for a vulnerability.

Useful in a report: what an attacker can do, the steps or a proof of concept, the host or the test bench used
(`bench/`), the version (commit).

This project is maintained by one person. You can expect a first answer within 14 days, and a fix or a clear plan once
the report is confirmed. Fixed vulnerabilities are described in the release notes, with credit if you wish.

## In scope

- Reaching a protected path without a session or a valid token (lock 1, 2 or 3), including path tricks and host
  configurations where the gate fails open.
- Forging, guessing, fixing or stealing a session or a token through the gate itself.
- Bypassing passkey verification, the fallback (password + TOTP), the rate limits or the replay protection.
- Taking over an account through enrollment links.
- Cross-site attacks on the gate's pages or API.
- The installer or the commands writing files that expose secrets or weaken the host.
- The WordPress must-use plugin, the `wp-config.php` line, `bin/gate cron` and `bin/gate doctor`.

## Out of scope

See [`docs/threat-model.md`](docs/threat-model.md), « Out of scope »: an attacker who already controls the hosting
account, a compromised application or plugin once code runs inside it, denial of service, a compromised device, the
public site served elsewhere.

## Deploying it safely

- Serve the site over HTTPS only, and run `bin/gate doctor` after installing and after any change of host settings.
- Keep the data directory outside the web root (the installer refuses otherwise).
- Add `bin/gate cron` to the host's cron, every 5 minutes (expired sessions and tokens, lock 1 restored).
- One hosting account per client site; protect the hosting account itself (two-factor authentication where the host
  offers it).
- Send enrollment links through a private channel; give each agent its own token, with the narrowest paths and methods,
  and revoke the ones you no longer use.
