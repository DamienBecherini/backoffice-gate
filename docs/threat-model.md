# Threat model

Work in progress: this describes the design as built and tested on the benches and on one host (o2switch). It has not
been reviewed by anyone but its author yet; an internal security pass (December 2026) found and fixed five ways around
it, listed at the end. Part of that pass was a review by a second AI model working from the code alone: not a
substitute for a review by a person.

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
| A vulnerability in a plugin or in the application, exploited without an account | Lock 1 (Apache) refuses the request before PHP runs, for PHP files called directly as for static files. Locks 2 (prepend or `wp-config.php` line) and 3 (WordPress must-use plugin) refuse it again inside PHP | The gate's own pages under `/__gate/` and existing files under the public paths (`/.well-known/`) stay reachable: a small surface, with no application code. A missing file there goes to the sign-in page, not to the application's front controller |
| Brute force, credential stuffing, account enumeration on the application's login page | The login page is behind the gate | — |
| Files left in the web root (backups, logs, exports) | Lock 1 covers every file, not only PHP | A file under a public path (`/.well-known/`) is public |
| Guessing a session or a token | 256-bit random values; Apache checks the format first, then that a file named after their SHA-1 exists | — |
| A copy of the data directory (a backup, a leaked archive) | Session and token files are named after a SHA-1: a copy holds no usable cookie or token. Passkeys are stored as public keys | `users.json` holds TOTP secrets in clear and password hashes: with a copy, an attacker still has to crack the password (bcrypt) to use the fallback. Encrypting TOTP secrets is an open question (`architecture.md`) |
| Phishing | Passkeys are bound to the site's domain: a look-alike site cannot use them, and the gate accepts its exact origin only, not its subdomains | The fallback (password + TOTP) can be relayed in real time by a phishing proxy. It is optional; a site can keep passkeys only |
| Brute force on the gate's fallback | 5 failures per name and 10 per address per 15 minutes (then every method is refused from that address), 100 in all per hour; a TOTP code can be used once; the same answers, counts and time for a name that does not exist | A slow, distributed attempt stays possible against a weak password: 12 characters at least are required. Someone who knows a name can keep its fallback blocked (5 failures per 15 minutes), and with a hundred failures an hour everyone's: passkeys keep working |
| Interception of an enrollment link | Single use, valid 72 h, stored as a SHA-256 hash, carried in the URL fragment (never sent to the server, so never in access logs) | Whoever opens a leaked link first enrolls: send links through a private channel; `user:list` shows pending enrollments, `user:link` replaces a link (the old one stops working) |
| A stolen session cookie | `__Host-` prefix (no subdomain can set or overwrite it), `HttpOnly`, `Secure`, `SameSite=Lax`; sessions end after 12 h; `session:end` ends them at once | Malware on the person's device, or a cross-site scripting flaw in the application, can act with the session while it lasts. It cannot give itself a backup method: that takes the passkey again, and an existing one is never replaced from the web |
| Requests forged from another site while a pass is open (« Connect a service », WordPress) | A pass is opened by an administrator with a session, behind a WordPress nonce; it is that person's only, lasts 10 minutes, never outlasts the session, closes with the sign-out; opening and closing are logged | For those minutes, the gate no longer stops requests that another site makes that person's browser send to the back office: WordPress's own checks (nonces) are what is left, as on a WordPress without the gate (in Chrome too: a form from another site is posted again from the site, so WordPress gets its cookies, as Firefox sends them). Open it just before connecting the service, close it after |
| A request passing for WordPress checking its own home page after an update (`wp_scrape_key`) | Let through only as a GET of `/` with exactly the key and the nonce WordPress kept less than a minute ago (written by the must-use plugin as WordPress sets it), from the server's own address | The key after an update is the MD5 of its start time, so guessable; the nonce is that time too. Someone on the same server (shared hosting: another account) who times an update can get the home page of the back office through, for 30 seconds: the page WordPress shows a visitor, with no session |
| A leaked agent token | Limited to its paths and methods, revocable at once (`token:revoke`), optional expiry; it only opens the gate: the application still asks for its own credentials (WordPress application passwords) | Until revoked, it opens what its scope allows. The application may log the `X-Gate-Token` header (open question) |
| A token used outside its scope through the application | A request that asks to be treated as another method is refused with a token (`X-HTTP-Method-Override` and its variants by Apache; the `_method` parameter by the locks in PHP). WordPress: the route named in `rest_route` must be in the token's paths (must-use plugin) | With lock 1 alone, Apache cannot see a `_method` parameter. Behind a front controller a path limits which address is asked, not what the application does with its other parameters: give tokens narrow paths and keep the application's own permissions tight |
| Finding out which user names exist, through the passkey sign-in by user name | A name without passkeys gets a passkey identifier too, always the same for that name; 30 requests per address in 5 minutes | A person with several passkeys gets several identifiers, a name that does not exist one: that difference shows. Identifiers are not secrets (they open nothing without the device). The name that worked is kept in the browser's storage for the site, which the application's scripts can read |
| Cross-site requests to the gate's API | POST and JSON only, `Origin` must be the site's origin | — |
| Redirects to another site after sign-in (`next`) | Local paths only | — |
| Clickjacking, script injection in the gate's pages | `X-Frame-Options: DENY`, strict Content-Security-Policy (scripts and styles from the gate only) | — |
| Path tricks to reach a protected file through a public prefix (`/__gate/../`, encoded dots, `//host/`) | Paths are decoded and resolved before matching (a unit test found and fixed the `//host/` case) | — |
| Protected pages reopened from the browser cache after signing out | Responses to a session carry `Cache-Control: private, no-cache` (found on o2switch, fixed) | Applications that set their own `Cache-Control` keep it |
| A directory with an `.htaccess` of its own (rewrite rules, or `RewriteEngine Off`): Apache then drops the root's rewrite rules below it | The decision is also an `<If>` section in the block, which such a file does not drop; `bin/gate doctor` checks it on the host | A file that itself carries a section switching rewriting off; whoever can write it controls the account anyway |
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
- A token whose paths include an address served by a front controller runs the application with the caller's other
  parameters: the scope limits the address and the method, the application's own permissions do the rest.
- With lock 1 alone (no lock in PHP), a `_method` parameter is not seen.
- Someone who knows a name can keep its fallback blocked, and with a hundred failures an hour everyone's. Passkeys keep
  working. Ten failures from one address stop every method from that address for 15 minutes: behind a shared address
  (office, proxy) that is everyone there.
- Not tested: LiteSpeed, and a server whose `AllowOverride` leaves out part of what the block uses. `bin/gate doctor`
  shows it.

## Found by the internal security pass (December 2026), fixed

- **A public path reached the application.** A missing file under `/.well-known/` was handed to the front controller as
  public: `/.well-known/x?rest_route=/wp/v2/users` answered with WordPress's REST API, without a session. Public paths
  are now files only, for Apache and for the locks in PHP.
- **A directory's own `.htaccess` dropped lock 1 below it** (rewrite rules of its own, or `RewriteEngine Off`). The
  decision is now also in an `<If>` section.
- **A token reached routes outside its paths in WordPress** (`/wp-json/mcp/x?rest_route=/wp/v2/users`), and methods it
  did not have (`_method=DELETE`, `X-HTTP-Method-Override`).
- **Anyone could keep everybody out**: a hundred failed attempts an hour stopped passkey sign-in for all addresses.
- **A session was enough to set or replace the backup method**: a stolen cookie, or a script injected into the
  application, could give itself a password and a code that outlasted the session, sign-out and `session:end`. The step
  now comes only with the answer to a passkey just created or checked, and never replaces a method.
- Smaller: names of accounts could be told apart (per-person limit, cost of the password check); two requests at the
  same moment could both use an enrollment link; passkeys were accepted from subdomains of the site; sign-in steps could
  be opened without limit (one file each); the device name chosen at enrollment reached the administrator's terminal
  with its control characters; addresses in the log were plain hashes, which can be tried one by one; `user:remove`
  ended sessions before removing the person.

Reporting a vulnerability: [`SECURITY.md`](../SECURITY.md).
