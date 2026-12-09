# Architecture

## Goal

Keep every unauthenticated request away from a back office hosted on shared hosting, without a third party and without
a VPS. The threat it removes: vulnerabilities an anonymous visitor can exploit (in plugins above all), brute force on the
application's login page, account enumeration, leaked files left in the web root (backups, logs, exports).

## Locks, one session

Decided on 05/12/2026, after the test on o2switch (`docs/hosts/o2switch.md`):

| Lock | Where | Covers | Status |
|---|---|---|---|
| **1. Apache** (primary) | `.htaccess`: the session cookie must name an existing session file | every request: PHP files (plugin files called directly included), static files | always; works on any host that allows `.htaccess` |
| **2. Before the application** | `auto_prepend_file` (`.user.ini`, or the host's PHP settings): PHP runs the gate script before the requested file. Where the host does not allow it: one line at the top of the file the application loads first (WordPress: `wp-config.php`) | prepend: every PHP file. Line in the application: every request that loads the application | prepend where the host allows it (per directory, or account-wide when the account holds only the protected site); otherwise the line, for profiles that have such a file |
| **3. Inside the application** | a profile's integration (WordPress: a must-use plugin) | every request that goes through the application, before its plugins and theme load | optional, per profile; also watches locks 1 and 2 |

The three locks check the same session with the same core code. Lock 1 alone keeps anonymous requests away; locks 2 and 3
are there for the day lock 1 fails (an application or a plugin rewrites the `.htaccess` and drops the block).

A session is a random 256-bit identifier (64 hex characters) sent as a cookie (`__Host-` prefix, `Secure`, `HttpOnly`,
`SameSite=Lax`) and a file named after the **SHA-1 of the identifier** in a sessions directory **outside the web root**,
mode `0711`: Apache can test that a file exists but nobody can list the directory. Apache matches the cookie format
first (64 hex characters), then computes the SHA-1 in an Apache expression (`RewriteCond expr`, tested on o2switch):
a cookie can never point elsewhere on the disk, and a copy of the directory (a backup) holds no usable cookie.

When the application sends a request on internally (front controller: WordPress permalinks send `/wp-json/…` to
`index.php`), Apache runs the rules again on the new path: a request already let through by a session or a token stays
let through (`REDIRECT_GATE_OK`; no client can set this environment variable). A public path does **not**: behind a
front controller the address says nothing about what runs (`/.well-known/x?rest_route=/wp/v2/users` is WordPress's REST
API), so a missing file under a public path goes to the sign-in page, never to the application.

The decision is written twice in the block. As rewrite rules, which also set the environment variables. And as one
expression in an `<If>` section: Apache does not merge rewrite rules, so a directory whose own `.htaccess` has rewrite
rules, or `RewriteEngine Off`, drops the root's rules for everything below it; sections are merged, and applied last.
`bin/gate doctor` checks this on the host with a temporary directory.

Apache cannot read a file's age: expiry is enforced by locks 2 and 3 when present, and always by `bin/gate cron`, which
deletes expired session files; with lock 1 alone, a session can outlive its duration by at most the cron interval.
The same cron checks that the `.htaccess` block is present, first and unchanged, restores it and reports when it is not.

The `.htaccess` block never stops rule processing for valid sessions (no `[L]`): it sets an environment variable and only
redirects when it is missing, so the application's own rules (WordPress front controller…) still run after it.

Responses to a valid session get `Cache-Control: private, no-cache` (`mod_headers`, only when the application did not set
its own): the browser must ask again every time (a 304 when nothing changed), so a file seen during a session, such as a
static file or a backup, cannot be reopened from the browser cache after signing out. Found on o2switch, which sends
static files without `Cache-Control`.

## Always public

- `/.well-known/` — certificate renewal (cPanel AutoSSL, Let's Encrypt). Blocking it takes the site down within 3 months.
- The gate's own pages and assets (`/__gate/`).

Public paths are for **files that exist**, served by Apache as they are. The locks in PHP know no public path: no PHP
runs without a session or a token, the gate's own pages aside, and those are recognised by the script file, not by the
address. A public endpoint in PHP (a tracking endpoint, a payment webhook) is not supported yet.

## Profiles

A profile is configuration plus documentation plus tests, and optionally an integration with its application (lock 3);
the core never contains code for a given application.

```php
return [
    'protect' => ['/*'],                 // narrower paths only for real directories: see below
    'public'  => ['/.well-known/*'],
    'tokens'  => [
        'client-ai' => ['paths' => ['/wp-json/*'], 'methods' => ['GET', 'POST']],
        'build'     => ['paths' => ['/*'], 'methods' => ['GET']],
    ],
    'session' => ['duration' => '12h'],
];
```

Protection by path matters: modern applications route everything through one `index.php`, where `/admin` is only a URL.

v1 profiles: `generic` (a whole directory or staging site) and `wordpress`. Each profile ships a list of URLs that must be
closed and URLs that must stay open, run by the test bench.

### WordPress profile

Order in which WordPress runs code, and the lock at each step:

| Step | Lock |
|---|---|
| Apache, before PHP | 1. `.htaccess` block |
| PHP, before the requested file | 2. prepend, where the host allows it |
| `wp-config.php` | 2. one `require` line at the top, written by the installer (earliest point inside WordPress: before the page cache, must-use plugins and the database) |
| `advanced-cache.php` (page cache drop-in) | none: **no page cache on a back office** (below) |
| must-use plugins | 3. the gate's must-use plugin |
| regular plugins, theme | (behind the three locks) |

**The `wp-config.php` line.** Plugins add constants to `wp-config.php` but do not remove lines; the must-use plugin
checks that the line is still there and reports when it is not.

**No page cache on a back office.** WordPress loads `advanced-cache.php` when `WP_CACHE` is true, before any plugin, so
a cache plugin's code would run ahead of lock 3, and a page cache can also serve stale pages to a static export. The
gate does not overwrite that file (cache plugins write it back, and the gate should not write executable PHP):

- the installer sets `WP_CACHE` to `false` (`wp config set WP_CACHE false --raw`): WordPress then never loads the file,
  even if it exists;
- the must-use plugin checks, on admin loads and from the cron, that `WP_CACHE` is false and that there is no
  `advanced-cache.php`; otherwise it renames the file `advanced-cache.php.disabled-by-gate` (reversible, no code written)
  and reports a critical issue in Site Health and in the gate's log;
- object caches (Redis…) and OPcache stay allowed.

**WordPress's own cron.** WordPress runs its scheduled tasks (scheduled posts, updates) by calling `wp-cron.php` over
HTTP, without a session: the gate refuses it. The installer sets `DISABLE_WP_CRON` to `true`; the host's cron runs
`php <docroot>/wp-cron.php` every few minutes (the command line goes through the gate).

**The must-use plugin** (`profiles/wordpress/mu-plugin/`). WordPress loads must-use plugins before regular plugins and the
theme, and they cannot be deactivated from the admin. It:

- refuses the request without a valid session or a token in scope (lock 3), before any regular plugin's code runs;
- on every load that gets through (WP-CLI included), puts the `.htaccess` block back first when it is missing or no
  longer first (a plugin or WordPress rewrote the file), and sets `advanced-cache.php` aside; both are logged;
- reports in Site Health and with `wp gate status`: block first, `wp-config.php` line first, `WP_CACHE` false, no
  `advanced-cache.php`, `DISABLE_WP_CRON`. It does not rewrite `wp-config.php` itself: `bin/gate install` does;
- signs out of the gate when signing out of WordPress;
- offers « Connect a service » in the admin bar (passes, below).

**Passes: a service that posts back from another site.** A plugin that connects to an outside service (WPvivid's Google
Drive, Dropbox, a Google account to send mail…) sends the person to the service; the service's page then posts the
authorization back to the WordPress admin (WPvivid Pro: a form from `auth.wpvivid.com` to
`/wp-admin/admin.php?page=wpvivid-remote&action=wpvivid_pro_google_drive_finish_auth&auth_id=…`, the tokens in the body).
The session cookie is `SameSite=Lax`: the browser leaves it out of a POST from another site, the gate sends the request
to its sign-in page and the tokens are lost (found on o2switch, 09/12/2026, connecting WPvivid to Google Drive).

« Connect a service » (admin bar; administrators with a gate session, behind a WordPress nonce) opens a **pass** for
`pass_duration` seconds (600): a second cookie, `<session cookie>-x`, `SameSite=None; Secure; HttpOnly`, tied to the
session. It is stored like a session: a file named after its SHA-1 in `<data>/passes/` (0711), which lock 1 tests with
the same expression as for sessions; locks 2 and 3 also check its end and that its session still exists. One pass per
session; it never outlasts its session; it closes from the admin bar, with the WordPress sign-out, or by itself (the
cookie expires, `bin/gate cron` deletes the file). Opening and closing are logged (`pass-opened`, `pass-closed`). The
gate stays closed to everybody else: during those minutes, requests from other sites get through **for that person
only**, as they would without the gate; WordPress's own checks (nonces, its sign-in) still apply.

The pass is not enough in Chrome: WordPress's own cookies have no `SameSite` attribute, which Chrome treats as `Lax`
once they are 2 minutes old, so the post from the other site also arrives without them; WordPress asks to sign in and
the tokens are lost all the same (Firefox sends them). So a pass that lets through a form from another site
(`Sec-Fetch-Site: cross-site`, a form body, no file) answers with the same form, posted again at once by a short page of
the site itself: that second post is same-site, the browser sends every cookie, the session lets it through, and it
says `Sec-Fetch-Site: same-origin`, so it cannot loop. A browser that does not send `Sec-Fetch-Site` gets the first post
as it is.

Tested on the bench (`bench/e2e_wordpress.py`): a form posted from another site in Chromium is refused without a pass and
reaches WordPress with one, signed in, its fields intact, also with WordPress's cookies made `Lax` as Chrome treats
them; closing and signing out end it; locks 1 to 3 with the pass cookie alone, made-up or orphaned passes refused.

**WordPress checking its own home page after an update.** After a background update of a plugin or a theme, WordPress
(6.6 and later) loads its own home page from the server, `/?wp_scrape_key=<key>&wp_scrape_nonce=<nonce>`, and rolls the
update back if the page reports a fatal error. That request has no browser and no session: the gate sent it to the
sign-in page, WordPress saw no error, and a plugin that broke the site stayed. WordPress first keeps the pair as a
transient for 30 seconds (`scrape_key_<key>`); the must-use plugin writes it at that moment for the gate (hook
`setted_transient`): a file named after the SHA-1 of the key in `<data>/loopbacks/` (0711), holding the SHA-256 of the
nonce and the end (60 seconds at most), deleted with the transient (`deleted_transient`) or by `bin/gate cron`. Lock 1
then lets through a GET of `/` with exactly these two parameters, from the server's own address (`REMOTE_ADDR` equal to
`SERVER_ADDR`, compared by mod_rewrite: Apache expressions have no `SERVER_ADDR`), when that file exists; locks 2 and 3
check the same and the nonce. WordPress checks the pair itself. After an update the key is the MD5 of the time the update
started, so it is not secret: what holds is the address (on shared hosting, the same server, not the same account), the
nonce, the 30 seconds and the one address with nothing else in it. The file editor uses the same check with a random key,
and sends the person's cookies: its requests already had a session. Tested on the bench (WordPress answers with its
scraping result; another address, nonce, page, parameter or method refused; lock 2 alone; transient deleted) and on
o2switch.

**Installation**: `bin/gate install --profile=wordpress …` also writes the `wp-config.php` line (first, checked with
`php -l` before writing; the original is copied to the data directory, never next to it), the two constants, and the
must-use plugin's loader in `wp-content/mu-plugins/`. Running it again puts everything back.

Implemented and tested on 06/12/2026 on a real WordPress (bench, `bench/e2e_wordpress.py`): every entry point closed
(`wp-admin`, `wp-login.php`, REST API in both forms, `xmlrpc.php`, `wp-cron.php`, plugin files, uploads, `readme.html`,
pages), lock 2 alone and lock 3 alone, WordPress sign-in and Site Health behind the gate, sign-out, page cache, block
restored, REST token.

What the WordPress locks 2 (line) and 3 do not cover: plugin files called directly, which do not load WordPress. Lock 1
handles them, and the prepend where the host allows it.

## Machine access

Implemented on 06/12/2026. Tokens are sent in a dedicated header (`X-Gate-Token`), never in `Authorization`, which
applications use for their own credentials (WordPress application passwords): the token opens the gate, the application
still asks for its own credentials.

- `bin/gate token:add <name> --paths=/wp-json/* --methods=GET,POST [--days=90]` prints the token once
  (`bgt_` + 43 characters, 256 bits). One per agent; HEAD comes with GET.
- Stored as a file named after its SHA-1 in `<data>/tokens/` (name, paths, methods, expiry): the token itself is stored
  nowhere.
- Lock 1: one rule per token in the `.htaccess` block (its SHA-1, the file, the methods, the paths), rewritten by the
  `token:*` commands. Locks 2 and 3: the same file, scope and expiry.
- `token:revoke <name>`: file deleted and rule removed, refused at once. Expiry: refused by PHP at once, and by Apache when
  the cron (`bin/gate cleanup`) deletes the file.
- A token never opens `/__gate/` (sign-in API): it is not a person.

## Web servers

v1: Apache and LiteSpeed (`.htaccess`). Later: nginx and Caddy, as documented configuration snippets (they need server
configuration, so a VPS).

## Tooling

- `install --profile <name>`: writes the configuration, the `.htaccess` block between markers, `.user.ini` with
  `--prepend`. People: `user:add`, `user:link`, `user:list`, `user:remove`, `user:reset`, `passkey:list`,
  `passkey:remove`, `fallback:remove`. Sessions: `session:list`, `session:end`.
  Tokens: `token:add`, `token:list`, `token:revoke`. Cron: `cleanup` (expired sessions and tokens).
- `cron`, every 5 minutes from the host's cron: deletes expired sessions and tokens; checks that the `.htaccess` block is
  present, first and identical to what the settings and tokens give, and restores it otherwise; reports a `.user.ini`
  that no longer loads the gate (installed with `--prepend`: another tool's prepend replaces it); WordPress profile:
  reports a missing `wp-config.php` line, a missing must-use plugin or `WP_CACHE` turned on, sets `advanced-cache.php`
  aside. Prints only what it fixed or
  found (cPanel mails a cron job's output), exit code 1 when something is still wrong.
- `doctor [--via=<url>]`: checks the site on its host with real HTTP requests from the host: PHP version and extensions,
  HTTPS, the same checks as `cron` (without repairing), then temporary probes (a static file, a PHP file, a file under
  `/.well-known/`, a session, a token) for: closed without a session, `/.well-known/` open, open with a session,
  `Cache-Control`, prepend active or not, token in and out of scope. Everything temporary is removed at the end. Later:
  feeds a public list of tested hosts.
- Test bench: Docker (Apache + PHP-FPM, like cPanel hosts), one application per profile.

## Cryptography

Only from maintained libraries: passkeys with `report-uri/passkeys-php` (maintained fork of `lbuchs/WebAuthn`, MIT,
PHP 8.0+), TOTP with `robthree/twofactorauth`, QR codes drawn locally with `bacon/bacon-qr-code` (SVG, no third-party
QR service). Requires PHP 8.2+ with openssl and mbstring; sodium is optional (Ed25519 passkeys, rare, when OpenSSL
lacks them: o2switch has no sodium and passkeys work).

## Sign-in (implemented, 05/12/2026)

- **No sign-up page.** `bin/gate user:add <name>` prints a one-time enrollment link, valid 72 h, stored as a SHA-256
  hash. The token travels in the URL fragment (`#token=…`), which browsers never send to the server: it stays out of
  access logs; the page removes it from the address bar. `user:link` issues a new one (new device, lost passkey).
- **Passkey first**: discoverable credential (no user name to type), user verification required (fingerprint, face or
  PIN), so a passkey is two factors on its own. Attestation `none`.
- **Passkey by user name**: some devices keep a passkey they find only when the site names it, whatever the site asked
  for (Firefox on Android, on some phones: the device answers « no passkey available »). The sign-in page then takes a
  user name (« My passkey is not offered », opened after a failed attempt) and the request names that person's
  passkeys. A name that worked is kept in that browser (`localStorage`), and the main button uses it. A name without
  passkeys gets an identifier too, always the same for that name. A reopened enrollment link and the backup step of a
  signed-in person name the passkeys of the person they already know.
- **Fallback, optional, offered right after enrollment**: password (12 characters at least, `password_hash`) plus a TOTP
  code. A code's time slice can be used once (replay refused).
- **One-time ceremonies**: every WebAuthn challenge and every TOTP secret being set up is a file in
  `<data>/ceremonies/`, typed, used once, valid 5 minutes (30 for the backup method, which takes an app and a
  password to set up). An address may open 30 steps in 5 minutes, and 5,000 may be pending in all: beyond that the
  answer is « later », so nobody can fill the account's disk with them.
- **API** (`/__gate/api.php`): POST only, JSON only, `Origin` must be the configured origin (a cross-site form cannot
  send JSON without a CORS preflight, never granted). Generic error messages; a missing account costs the same
  `password_verify` time as a wrong password (a hash at today's cost, kept in `<data>/dummy.hash`).
- **Rate limits** (`<data>/ratelimit.json`; addresses as a hash keyed with a secret of the settings, an IPv6 address
  counted as its /64): 5 failures per name per 15 minutes (counted the same
  whether the account exists or not), 10 per address per 15 minutes (every method then refused from that address,
  passkeys included), 100 overall per hour for password and code only: passkeys cannot be guessed, and a limit over all
  addresses on them would let anyone keep everybody out.
- **Passkeys**: the origin in the browser's answer must be the gate's exact origin (the library alone would accept its
  subdomains, as WebAuthn allows).
- **Backup method**: the step that sets it up is handed over only in the answer to a passkey just created or just
  checked, and only to a person who has none; it is never replaced from the web (`fallback:remove`, then the person sets
  a new one with their passkey). A stolen session, or a script injected into the application, cannot give itself a
  password and a code that would outlast the session.
- **Password managers**: the application behind the gate signs people in on the same address, often under the same
  user name, and a browser files a password under the address and the name: saved under the bare name, the backup
  password would replace the application's (it happened with WordPress and Firefox). So password managers get the name with a
  suffix, « alice (gate) ». Where the backup method is set up, a field for them only holds it (`autocomplete="username"`,
  out of sight, not sent). At sign-in the name field itself takes the suffix when the person leaves it, before the
  browser reads it: Firefox then lists both logins in that field and fills the gate's password for the name typed
  (with the suffixed name in a second field out of sight, it offered nothing in the name field and filled no name).
  Checked with a real Firefox and two saved logins: `bench/firefox/`. The server never sees the suffix. What a browser
  offers to save, and Chrome and other managers: to be checked by hand.
- **Pages**: strict Content-Security-Policy (scripts and styles from the gate only), no framing, no referrer, no cache.
- **Log**: `<data>/gate.log`, one line per event (sign-in, failure, enrollment, sign-out), addresses as a keyed hash;
  past 1 MiB it becomes `gate.log.1` and a new one starts.
- **Locks 2 and 3 load no library**: `src/autoload-core.php` registers the gate's own classes only, so the gate never
  imposes its versions of the libraries above on the application (a WordPress plugin may ship other versions).
  They let command-line PHP through (WP-CLI, cron): whoever runs it already has the account.

## Data directory

Outside the web root, mode `0711`:

| Path | Content | Mode |
|---|---|---|
| `config.php` | settings (origin, site name, protected and public paths, durations) | 0600 |
| `users.json` | people, passkeys (public keys), password hashes, TOTP secrets, pending enrollments (hashed) | 0600 |
| `sessions/` | one file per session, named after the SHA-1 of the cookie | 0711 dir, 0600 files |
| `passes/` | one file per open pass (a few minutes, for a service that posts back from another site), named after the SHA-1 of its cookie | 0711 dir, 0600 files |
| `loopbacks/` | WordPress: one file per key WordPress keeps to check its own home page after an update (30 seconds), named after the SHA-1 of the key | 0711 dir, 0600 files |
| `tokens/` | one file per token, named after the SHA-1 of the token | 0711 dir, 0600 files |
| `install.json` | the document root, so the `token:*` commands can rewrite the `.htaccess` block | 0600 |
| `ceremonies/` | pending challenges | 0700 |
| `ratelimit.json`, `gate.log` | | 0600 |
| `prepend.php` | entry point of locks 2 and 3 | 0644 |

## Open questions

- The `X-Gate-Token` header still reaches the application, which could log it. Remove it once checked
  (`RequestHeader unset`), if the host's Apache runs it after the rewrite rules?
- WordPress also answers the REST API at `/index.php?rest_route=/…`: a token limited to `/wp-json/*` does not open it
  (safe, but agents must use `/wp-json/`).
- TOTP secrets are stored in clear in `users.json` (needed to check codes): a copy of the data directory gives them away,
  though the password hash is still needed. Encrypt them with a key kept elsewhere (`config.php`)?
- Behaviour behind LiteSpeed (`.user.ini`, `RewriteCond -f` and `<If>` sections in `.htaccess`): not tested.
  `bin/gate doctor` tells, with its directory that switches rewriting off.
- Protecting some paths only (`'protect' => ['/admin*']`) is safe for real directories. Behind a front controller the
  same code answers at other addresses (`/index.php/admin`, `?r=admin`, `?rest_route=`): protect `/*` there.
- A public endpoint in PHP (payment webhook, tracking) needs the script's file name checked, not the address.
- Out of scope for this repository: static export of WordPress, publish trigger, MCP. Those belong to the project that
  uses the gate.
