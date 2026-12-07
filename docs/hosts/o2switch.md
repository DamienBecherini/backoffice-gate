# o2switch

French shared host (cPanel, CloudLinux). Tested on 05/12/2026 with the proof of concept (a first version, no longer in the repository), on a test subdomain of
a regular account.

## What the host runs

| | Observed |
|---|---|
| Web server | Apache (`Server: o2switch-PowerBoost-v3`), `.htaccess` allowed, `mod_rewrite` |
| PHP | **mod_lsapi** (CloudLinux): `php_sapi_name()` returns `litespeed`; PHP 8.3 (alt-php), many versions available |
| PHP version | one per account (CloudLinux PHP selector), shared by every site of the account |
| Home directory | mode `0711`: Apache can reach files by name in a directory outside the web root, nobody can list it |
| SSH | key authentication; port open only to the IP addresses allowed in the cPanel tool « Autorisation SSH » |
| DNS | at o2switch when the domain uses `ns1/ns2.o2switch.net`: a new subdomain answers at once over HTTP; AutoSSL adds the certificate later |

## What works, what does not

| Mechanism | Result |
|---|---|
| Session check by Apache (`.htaccess`: cookie format, then `RewriteCond … -f` on the session file) | **works**: home page, static files and PHP files called directly all redirected to the sign-in page without a session; unknown session id and a path in the cookie refused; `.user.ini` refused; `/.well-known/` open |
| `auto_prepend_file` in `.user.ini` | **ignored** (still after 8 minutes, so not the 5-minute `user_ini.cache_ttl`) |
| `php_value` in `.htaccess` | **ignored**, for any setting (also tested with `memory_limit`, `max_input_vars`) |
| `auto_prepend_file` in the PHP selector (cPanel « Sélectionner une version de PHP » → Options, or `selectorctl`) | offered, but **for the whole account**: every site of the account would run the gate script |

mod_lsapi only reads per-directory settings when the host enables them (`lsapi_enable_user_ini`,
`lsapi_mod_php_behaviour`); o2switch does not.

## Choices for this host

1. **The Apache lock is the primary protection.** It alone keeps every anonymous request away from PHP and from static
   files.
2. **Expiry by cron**: Apache cannot read a file's age, so a cron job (cPanel « Tâches cron ») deletes expired session
   files. A session can outlive its duration by at most the cron interval. Signing out is immediate (the file is deleted
   at once).
3. **Machine tokens checked by Apache** too, with the same existing-file mechanism and rules generated per token (paths,
   methods).
4. **The prepend lock is optional.** On an account that holds only the protected site (the usual case for a client:
   back office plus static site), it can be set account-wide in the PHP selector. Not done on accounts that also run other sites: the script would
   apply this site's settings to every one of them.
5. **WordPress** (`docs/architecture.md`, « WordPress profile »): the prepend is replaced by one line at the top of
   `wp-config.php` (lock 2), plus the must-use plugin (lock 3), which refuses requests without a session before any
   regular plugin loads, puts the `.htaccess` block back first whenever WordPress rewrites the file, and keeps the page
   cache off.

## What is lost without the prepend lock

- **A second, independent lock.** Everything depends on the `.htaccess` block. If an application or a plugin rewrites
  the file and drops the block, or puts above it a rule that ends processing (`[END]`), requests get through. Mitigations:
  - the block stays the first thing in the file;
  - a cron job checks that it is there and first, restores it and reports when it is not;
  - the application must not write the file (WordPress: `.htaccess` read-only once permalinks are set);
  - per profile, a lock inside the application (WordPress: the must-use plugin; it does not cover plugin files called
    directly, which the Apache lock does).
- **Exact expiry** (see 2 above).

## Setting up an account

1. cPanel « Accès SSH » → « Gérer les clés SSH » → « Importer une clé », then **« Gérer » → « Autoriser »** (an imported
   key does nothing until it is authorized).
2. Allow the IP address in « Autorisation SSH ».
3. Subdomain over SSH: `uapi SubDomain addsubdomain domain=<name> rootdomain=<domain> dir=<name>.<domain>`. On
   05/12/2026 the command printed a PHP fatal error from an o2switch hook (`uapi_addsubdomain_rate_limiter.php`) but
   succeeded (`status: 1`).
4. HTTPS certificate: a new subdomain gets a self-signed certificate, and AutoSSL cannot be started over SSH (« You do
   not have the feature autossl »). Issue one in cPanel « Let's Encrypt™ SSL » (o2switch's own tool) before enrolling:
   browsers refuse passkeys on a page whose certificate they do not trust. The gate keeps `/.well-known/` open, so the
   validation goes through.

## Tested on 06/12/2026 (gate, PHP 8.3, HTTPS)

Release built with `composer install --no-dev` and copied to the account (`bin`, `src`, `public`, `profiles`, `vendor`);
`bin/gate install` without `--prepend` (lock 1 only, see above). In Chrome on Windows, with a real passkey:

- without a session: home page, PHP file called directly, static file and database backup → sign-in page;
  `/.well-known/` and the gate's pages open; API calls from another origin refused;
- enrollment from the one-time link, passkey stored by Chrome in Google Password Manager: the first time on a computer,
  Google asks for the screen lock code of a phone already signed in (or a « Yes » on that phone) to unlock its encrypted
  passkey store. That screen is Google's, not the gate's: warn people in the enrollment instructions;
- signed in: everything open, session cookie not readable by the page's JavaScript; signed out: everything refused;
- passkey sign-in from a protected page, back to that page;
- found here: static files viewed during a session stayed in the browser cache after signing out (the host sends them
  with `Last-Modified` and no `Cache-Control`, so browsers keep them). Fixed in the `.htaccess` block, checked again on
  the host: responses to a session carry `Cache-Control: private, no-cache`, and after signing out the browser asks the
  server again and is refused.

Also on 06/12/2026: Apache expressions work in `.htaccess` (`RewriteCond expr`, `req()`, `sha1()`, `=~` with `$1`,
`-f`), so session and token files are named after a SHA-1. Checked from outside: session found by its hash, front
controller (`/api/` → `index.php`) open to a session and to a token in scope; token refused on other paths, other
methods, when wrong, revoked; the token is stored nowhere on the account.

## WordPress profile tested on 06/12/2026

A test WordPress (WP-CLI 2.12 is installed on the host: `wp core download --locale=fr_FR`, database through
`uapi Mysql create_database`, `create_user`, `set_privileges_on_database`), pretty permalinks, then
`bin/gate install --profile=wordpress`:

- `wp gate status` and `bin/gate doctor`: every check passes (prepend not active, as expected on this host: lock 1 covers
  PHP files, the `wp-config.php` line covers WordPress);
- from outside without a session: `/`, `wp-admin`, `wp-login.php`, the REST API in both forms, `xmlrpc.php` (GET and POST),
  `wp-cron.php`, plugin files, `wp-includes` files, `readme.html`, `license.txt`, pages → sign-in page; `wp-config.php`
  → 403 (the host's own rule); files under `/.well-known/` open, a missing file there → sign-in page (it must not reach WordPress: with
  `?rest_route=…` it would be the REST API);
- with a session: `wp-login.php`, the REST API through the front controller; `wp-admin` goes on to WordPress's own
  sign-in;
- a token limited to `GET /wp-json/*`: pages listed; POST and `wp-admin` refused; refused once revoked;
- an AI agent through the gate to the MCP Adapter plugin (0.7.2), from outside, with a token limited to
  `/wp-json/mcp/*` and a WordPress application password: MCP session opened, abilities listed and run
  (`core/get-site-info`), session closed; no token, a token outside its paths or methods, or an altered one → sign-in
  page; token without application password → WordPress's 401. Tiger Protect let these calls through
  ([`docs/agents.md`](../agents.md)).

**Cron jobs**: `cpapi2` is not available in the SSH shell, and `uapi` has no cron module there. The account's crontab
(`crontab -l` / `crontab -`) is the one cPanel « Tâches cron » shows; it starts with the account's `MAILTO`, so
`bin/gate cron`, which prints only problems, mails only then. Two lines, every 5 minutes, with the PHP of the SSH shell
(`/usr/local/bin/php`):

```
*/5 * * * * /usr/local/bin/php <home>/backoffice-gate/bin/gate cron --data=<home>/backoffice-gate-data
*/5 * * * * /usr/local/bin/php <home>/<docroot>/wp-cron.php >/dev/null 2>&1
```

## Security pass of 06/12/2026

Checked from outside after the fixes: `/.well-known/x?rest_route=/wp/v2/users` → sign-in page (it answered 200 with
the users before); a directory with rewrite rules of its own, and one with `RewriteEngine Off` → sign-in page without
a session (the `<If>` section works in `.htaccess` here), open with one; a token limited to `/wp-json/wp/v2/pages*`:
its route 200, another route 302, another route named in `rest_route` 403, `_method=DELETE` and
`X-HTTP-Method-Override` 302. `bin/gate doctor` passes.

## To test

- Tiger Protect (o2switch's firewall) against an AI agent's calls in volume: one MCP session went through; it answered
  429 to automated browsers on another site.
