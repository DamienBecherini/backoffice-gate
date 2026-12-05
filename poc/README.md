# Proof of concept

Answers two questions before any real code is written:

1. Does `auto_prepend_file`, set in `.user.ini`, run before **every** PHP file, including files called directly?
2. Can Apache check a session on its own (cookie → existing session file, `RewriteCond … -f`) in a `.htaccess`, so that
   static files are protected without running PHP?

A fixed key stands in for passkeys and there is no rate limiting: never install this on a site that matters.

## Files

| Path | Role |
|---|---|
| `install.php` | writes the data directory (outside the document root), `.user.ini` and `.htaccess` |
| `gate/prepend.php` | the script PHP runs first: session check, `X-Gate-Prepend: 1` header |
| `site/` | a fake back office: home page, a "plugin" file, a static file, `/.well-known/`, `/prepend-test/` (left open by Apache on purpose: PHP must refuse it alone), the sign-in page `/__gate/login.php` |
| `check.sh` | 21 checks with curl, from outside |
| `docker-compose.yml`, `docker/httpd.conf` | local bench: Apache 2.4 + PHP-FPM, like a cPanel host |

## Local bench (Docker, from WSL)

```bash
cd /mnt/d/Webdev/backoffice-gate/poc
docker compose up -d
docker compose exec -T php php /var/www/poc/install.php /var/www/site /var/www/gate-data --owner=www-data
bash check.sh http://localhost:8080 <key printed by install.php>
docker compose down
```

Result on 05/12/2026 (Apache 2.4.71, PHP 8.3): all 21 checks pass. Without the `.htaccess`, static files are open but
PHP files are still refused by the prepend script alone: the two locks are independent.

## On o2switch

1. Create a test subdomain in cPanel (e.g. `gate-poc.<domain>`), document root `~/gate-poc.<domain>`.
2. Copy `site/` into that document root, and `install.php` and `gate/` into `~/backoffice-gate-poc/` (outside it).
3. Over SSH: `php ~/backoffice-gate-poc/install.php ~/gate-poc.<domain> ~/backoffice-gate-poc-data`
4. From the PC: `bash check.sh https://gate-poc.<domain> <key>`
5. Delete the subdomain and both directories afterwards.

Things to watch there: `.user.ini` is cached by PHP (`user_ini.cache_ttl`, 5 minutes by default) — wait before
concluding it is ignored; the web server may be LiteSpeed rather than Apache; Tiger Protect may answer 429 to
repeated automated requests.
