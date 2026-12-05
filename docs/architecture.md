# Architecture

## Goal

Keep every unauthenticated request away from a back office hosted on shared hosting, without a third party and without
a VPS. The threat it removes: vulnerabilities an anonymous visitor can exploit (in plugins above all), brute force on the
application's login page, account enumeration, leaked files left in the web root (backups, logs, exports).

## Two locks, one session

| Request | Checked by | How |
|---|---|---|
| PHP file (any, including files of plugins called directly) | the gate script | `auto_prepend_file` in `.user.ini`: PHP runs it before the requested file |
| Static file (images, CSS, JS, backups, logs…) | Apache | `.htaccess`: the session cookie must name an existing session file |

A session is a random 256-bit identifier (64 hex characters) sent as a cookie (`__Host-` prefix, `Secure`, `HttpOnly`,
`SameSite=Lax`) and an empty file of the same name in a sessions directory **outside the web root**, mode `0711`: Apache
can test that a file exists but nobody can list the directory. Apache checks the cookie format first (64 hex
characters), so a cookie can never point elsewhere on the disk.

Apache cannot read a file's age: expiry is enforced by the gate script on every PHP request and by a cleanup (cron), which
deletes expired session files.

The `.htaccess` block never stops rule processing for valid sessions (no `[L]`): it sets an environment variable and only
redirects when it is missing, so the application's own rules (WordPress front controller…) still run after it.

## Always public

- `/.well-known/` — certificate renewal (cPanel AutoSSL, Let's Encrypt). Blocking it takes the site down within 3 months.
- The gate's own pages and assets (`/__gate/`).
- Whatever the profile declares (tracking endpoint of Matomo, payment webhooks…).

## Profiles

A profile is configuration plus documentation plus tests; never code inside the core.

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

- o2switch (05/12/2026, `poc/README.md`): the `.htaccess` session check works; per-directory PHP settings
  (`.user.ini`, `php_value`) are ignored, `auto_prepend_file` only exists account-wide (CloudLinux PHP selector). Either
  an account-wide prepend that returns at once outside the protected document roots, or the Apache lock alone with the
  prepend as optional hardening where the host allows it.
- Session file names: store a hash of the cookie rather than the cookie itself (Apache expressions offer `sha1()`), so a
  leaked directory listing gives nothing away?
- Behaviour behind LiteSpeed (`.user.ini` and `RewriteCond -f` support).
- Out of scope for this repository: static export of WordPress, publish trigger, MCP. Those belong to the project that
  uses the gate.
