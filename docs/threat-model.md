# Threat model

Work in progress: this describes the design as built and tested on the benches and on one host (o2switch). It has not
been reviewed by anyone else yet.

## What the gate is for

A back office on shared hosting (WordPress, phpMyAdmin, a staging site…) is reachable by anyone on the internet. Most
compromises of such sites start with a request from someone who has no account: a vulnerable plugin file called directly,
brute force on the login page, account enumeration, a backup or export left in the web root.

The gate makes **every** request prove a session (a person who signed in with a passkey, or with a password and a TOTP
code) or a token (an agent or a script, limited to some paths and methods) **before** the application or any of its files
is reached. It does not make the application itself safer: it reduces who can talk to it, from everyone to the people
and agents you enrolled.

## Assumptions

- The hosting account (shell, FTP, cPanel, the files) belongs to the site's owner. Anyone who controls the account
  controls the gate: it runs as the same user. See « Out of scope ».
- The host isolates accounts from each other (o2switch runs CloudLinux), runs Apache (or a server that reads
  `.htaccess` the same way) with `mod_rewrite`, and keeps the server's clock right.
- The site is served over HTTPS (passkeys require it, and the cookie is `Secure`).
- Browsers and authenticators (phones, computers, security keys) behave as WebAuthn specifies.

## What is protected, and how

| Threat | Protection | What remains |
|---|---|---|
| A vulnerability in a plugin or in the application, exploited without an account | Lock 1 (Apache) refuses the request before PHP runs, for PHP files called directly as for static files. Locks 2 (prepend or `wp-config.php` line) and 3 (WordPress must-use plugin) refuse it again inside PHP | The gate's own pages under `/__gate/` and the public paths (`/.well-known/`) stay reachable: a small surface, with no application code |
| Brute force, credential stuffing, account enumeration on the application's login page | The login page is behind the gate | — |
| Files left in the web root (backups, logs, exports) | Lock 1 covers every file, not only PHP | A file under a public path (`/.well-known/`) is public |
| Guessing a session or a token | 256-bit random values; Apache checks the format first, then that a file named after their SHA-1 exists | — |
| A copy of the data directory (a backup, a leaked archive) | Session and token files are named after a SHA-1: a copy holds no usable cookie or token. Passkeys are stored as public keys | `users.json` holds TOTP secrets in clear and password hashes: with a copy, an attacker still has to crack the password (bcrypt) to use the fallback. Encrypting TOTP secrets is an open question (`architecture.md`) |
| Phishing | Passkeys are bound to the site's domain: a look-alike site cannot use them | The fallback (password + TOTP) can be relayed in real time by a phishing proxy. It is optional; a site can keep passkeys only |
| Brute force on the gate's fallback | 5 failures per person and 10 per address per 15 minutes (then every method is refused from that address), 100 in all per hour; a TOTP code can be used once; the same answer and the same time for a missing account | A slow, distributed attempt stays possible against a weak password: 12 characters at least are required |
| Interception of an enrollment link | Single use, valid 72 h, stored as a SHA-256 hash, carried in the URL fragment (never sent to the server, so never in access logs) | Whoever opens a leaked link first enrolls: send links through a private channel; `user:list` shows pending enrollments, `user:remove` ends one |
| A stolen session cookie | `__Host-` prefix (no subdomain can set or overwrite it), `HttpOnly`, `Secure`, `SameSite=Lax`; sessions end after 12 h; `session:end` ends them at once | Malware on the person's device, or a cross-site scripting flaw in the application, can act with the session while it lasts |
| A leaked agent token | Limited to its paths and methods, revocable at once (`token:revoke`), optional expiry; it only opens the gate: the application still asks for its own credentials (WordPress application passwords) | Until revoked, it opens what its scope allows. The application may log the `X-Gate-Token` header (open question) |
| Cross-site requests to the gate's API | POST and JSON only, `Origin` must be the site's origin | — |
| Redirects to another site after sign-in (`next`) | Local paths only | — |
| Clickjacking, script injection in the gate's pages | `X-Frame-Options: DENY`, strict Content-Security-Policy (scripts and styles from the gate only) | — |
| Path tricks to reach a protected file through a public prefix (`/__gate/../`, encoded dots, `//host/`) | Paths are decoded and resolved before matching (a unit test found and fixed the `//host/` case) | — |
| Protected pages reopened from the browser cache after signing out | Responses to a session carry `Cache-Control: private, no-cache` (found on o2switch, fixed) | Applications that set their own `Cache-Control` keep it |
| A plugin or the application rewrites the `.htaccess` and drops lock 1 | Locks 2 and 3 keep refusing PHP; the WordPress must-use plugin puts the block back on its next load; `bin/gate cron` restores it within 5 minutes | Until then, static files are open (only lock 1 covers them) |
| `mod_rewrite` missing or turned off | The block then refuses everything | — |
| A page cache serving pages without going through lock 3 | WordPress profile: `WP_CACHE` off, `advanced-cache.php` set aside and reported | — |

## Out of scope

- **Someone who controls the hosting account** (stolen cPanel or FTP password, another site of the same account
  compromised): they can change the gate, its data and the application. Keep one hosting account per client site, and
  protect the account itself (two-factor authentication where the host offers it).
- **A compromised application or plugin, once code runs inside it** (supply chain, a malicious update, a signed-in
  person exploiting a flaw): it runs as the account's user. The gate only reduces who can trigger a flaw.
- **Denial of service.** The gate's pages are light, but flooding is the host's matter.
- **A compromised device** of a signed-in person.
- **The public site** served elsewhere (a static export): the gate protects the back office only.

## Known limits

- With lock 1 alone (hosts without a per-directory prepend, such as o2switch), a session can outlive its 12 hours by
  at most the cron interval: Apache cannot read a file's age; `bin/gate cron` deletes expired files.
- The gate's dependencies (`report-uri/passkeys-php`, `robthree/twofactorauth`, `bacon/bacon-qr-code`) run in the
  gate's pages only, never inside the protected application.
- A parse error in the WordPress must-use plugin, or in the line it adds to `wp-config.php`, stops WordPress with an
  error: the site fails closed, not open.

Reporting a vulnerability: [`SECURITY.md`](../SECURITY.md).
