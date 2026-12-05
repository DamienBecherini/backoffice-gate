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
| **2. Prepend** | `auto_prepend_file` (`.user.ini`, or the host's PHP settings): PHP runs the gate script before the requested file | every PHP file | where the host allows it: per directory, or account-wide when the account holds only the protected site |
| **3. Inside the application** | a profile's integration (WordPress: a must-use plugin) | every request that goes through the application, before its plugins and theme load | optional, per profile |

The three locks check the same session with the same core code. Lock 1 alone keeps anonymous requests away; locks 2 and 3
are there for the day lock 1 fails (an application or a plugin rewrites the `.htaccess` and drops the block).

A session is a random 256-bit identifier (64 hex characters) sent as a cookie (`__Host-` prefix, `Secure`, `HttpOnly`,
`SameSite=Lax`) and an empty file of the same name in a sessions directory **outside the web root**, mode `0711`: Apache
can test that a file exists but nobody can list the directory. Apache checks the cookie format first (64 hex
characters), so a cookie can never point elsewhere on the disk.

Apache cannot read a file's age: expiry is enforced by locks 2 and 3 when present, and always by a cleanup (cron) which
deletes expired session files; with lock 1 alone, a session can outlive its duration by at most the cron interval.
The same cron checks that the `.htaccess` block is present and first, restores it and reports when it is not.

The `.htaccess` block never stops rule processing for valid sessions (no `[L]`): it sets an environment variable and only
redirects when it is missing, so the application's own rules (WordPress front controller…) still run after it.

## Always public

- `/.well-known/` — certificate renewal (cPanel AutoSSL, Let's Encrypt). Blocking it takes the site down within 3 months.
- The gate's own pages and assets (`/__gate/`).
- Whatever the profile declares (tracking endpoint of Matomo, payment webhooks…).

## Profiles

A profile is configuration plus documentation plus tests, and optionally an integration with its application (lock 3);
the core never contains code for a given application.

```php
return [
    'protect' => ['/*'],                 // or ['/admin*', '/panel*']: protection by path, not by directory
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

### WordPress integration: a must-use plugin

`profiles/wordpress/mu-plugin/`. WordPress loads must-use plugins before regular plugins and the theme, and they cannot
be deactivated from the admin. It:

- refuses the request without a valid session (lock 3), before any regular plugin's code runs;
- keeps the `.htaccess` block first whenever WordPress rewrites the file (permalinks), instead of waiting for the cron;
- reports the gate's state in Site Health (locks active, block in place) and offers `wp gate status` (WP-CLI);
- signs out of the gate when signing out of WordPress.

What it does not cover: plugin files called directly (WordPress is not loaded: lock 1 handles them) and the page-cache
drop-in `advanced-cache.php`, which WordPress runs before must-use plugins (a back office should have no page cache).

## Machine access

Tokens are sent in a dedicated header (`X-Gate-Token`), never in `Authorization`, which applications use for their own
credentials (WordPress application passwords). Stored hashed, one per agent, revocable one by one, limited to paths and
methods.

## Web servers

v1: Apache and LiteSpeed (`.htaccess`). Later: nginx and Caddy, as documented configuration snippets (they need server
configuration, so a VPS).

## Tooling

- `install --profile <name>`: writes `.user.ini`, the `.htaccess` block between markers, the configuration.
- `doctor`: checks a host (prepend applied, Apache session check working, `/.well-known/` open) and feeds a public list
  of tested hosts.
- Test bench: Docker (Apache + PHP-FPM, like cPanel hosts), one application per profile.

## Cryptography

Only from maintained libraries: passkeys with `report-uri/passkeys-php` (maintained fork of `lbuchs/WebAuthn`, MIT,
PHP 8.0+), TOTP with `robthree/twofactorauth`.

## Open questions

- Session file names: store a hash of the cookie rather than the cookie itself (Apache expressions offer `sha1()`), so a
  leaked directory listing gives nothing away?
- Behaviour behind LiteSpeed (`.user.ini` and `RewriteCond -f` support).
- Out of scope for this repository: static export of WordPress, publish trigger, MCP. Those belong to the project that
  uses the gate.
