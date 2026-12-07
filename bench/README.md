# Test bench

Apache 2.4 + PHP-FPM 8.3 in Docker (like a cPanel host: `.htaccess` allowed, `.user.ini` honoured), a fake back office
(`site/`: home page, a "plugin" file, a static file, a database backup left in the web root, `/.well-known/`, and a
front controller rule sending `/api/…` to `index.php` like WordPress permalinks), and an
end-to-end test with a real browser and a virtual passkey (Playwright, Chromium's WebAuthn virtual authenticator).

## Run

From WSL, Docker running:

```bash
cd /mnt/d/Webdev/backoffice-gate
python3 -m venv ~/.venvs/backoffice-gate && ~/.venvs/backoffice-gate/bin/pip install playwright   # once
~/.venvs/backoffice-gate/bin/playwright install chromium                                          # once
~/.venvs/backoffice-gate/bin/python bench/e2e.py
docker compose -f bench/docker-compose.yml down -v
```

The bench answers on http://localhost:8081 (WebAuthn accepts plain HTTP on `localhost` only).

WordPress (MariaDB, WordPress on PHP-FPM, Apache, WP-CLI; answers on http://localhost:8082):

```bash
~/.venvs/backoffice-gate/bin/python bench/e2e_wordpress.py
docker compose -f bench/wordpress/docker-compose.yml --profile tools down -v
```

It installs WordPress with pretty permalinks, then the gate with `--profile=wordpress`, and checks the `wp-config.php`
line and constants, every WordPress entry point without a session, lock 2 alone and lock 3 alone, a session through the
front controller, WordPress sign-in and Site Health in a browser, sign-out, the page cache set aside, the `.htaccess`
block restored, `bin/gate doctor` and `bin/gate cron` (wp-config.php line and `WP_CACHE` reported, `advanced-cache.php`
set aside), a token on the REST API, `wp-cron.php` from the command line.

Firefox's password manager on the sign-in page, with two logins saved for the site (the back office's and the gate's
backup password): a real Firefox in a container (Selenium's image, more than 1 GB), driven with privileged scripts to
save the logins in its own store and to read its list of suggestions. After `bench/e2e.py`, which leaves the bench up:

```bash
python3 -m venv ~/.venvs/gate-ff && ~/.venvs/gate-ff/bin/pip install selenium   # once
bash bench/firefox/start.sh
~/.venvs/gate-ff/bin/python bench/firefox/logins.py
docker rm -f gate-ff
```

It checks that Firefox lists both logins in the name field and fills the gate's password, not the back office's, for
the name typed. Not checked there: what Firefox offers to save, and Chrome (its password manager is not in Chromium's
automation): by hand.

Unit tests:

```bash
docker run --rm -u 1000:1000 -v /mnt/d/Webdev/backoffice-gate:/app -w /app php:8.3-fpm vendor/bin/phpunit
```

## What e2e.py checks

1. Without a session, from outside: home page, PHP file called directly, static file, database backup → sign-in page;
   `/.well-known/` and the gate's pages open; `bootstrap.php` and `.user.ini` refused; `/__gate/../` resolved; unknown
   session id and a path in the cookie refused; API calls from another origin or as a form refused.
2. Enrollment from the one-time link: token removed from the address bar, passkey created, session opened, fallback
   (password + TOTP) set up, link refused the second time.
3. Signed in: everything open, front controller included; responses carry `Cache-Control: private, no-cache`. Sign out: the old session id is refused by Apache.
4. Passkey sign-in from a protected page, back to that page.
5. Fallback sign-in: a code already used is refused (replay), the next one works.
6. Lock 2 alone (lock 1 block removed): PHP still refused, static files open (expected), then the block is restored.
7. Command line: sessions listed and ended (Apache refuses at once), people listed.
8. Tokens: stored nowhere in clear; allowed in scope through the front controller; other methods, other paths, a wrong
   token and a token sent as a cookie refused; same with lock 2 alone; revoked and expired tokens refused (the cron
   deletes the file).
9. `bin/gate doctor` (through `--via=http://web`): all checks pass, probes removed. `bin/gate cron`: silent when all is
   well; block moved down, changed or removed → restored first, other rules kept.
10. Rate limits: 5 failures for a person, then 429; 10 failures from an address, then 429 for every method.
