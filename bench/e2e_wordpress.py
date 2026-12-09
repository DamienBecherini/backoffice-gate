"""End-to-end test of the WordPress profile on a real WordPress (Docker: MariaDB, PHP-FPM, Apache, WP-CLI).

    python bench/e2e_wordpress.py      (from WSL, in the virtualenv with playwright; Docker running)

Installs WordPress with pretty permalinks, then the gate with --profile=wordpress, and checks: wp-config.php line and
constants, must-use plugin, every WordPress entry point closed without a session, lock 2 alone and lock 3 alone, a
session through WordPress's front controller, WordPress sign-in and Site Health in a browser, signing out of WordPress
signs out of the gate, the page cache set aside, the .htaccess block restored, a token on the REST API, wp-cron.php from
the command line.
"""

import hashlib
import http.client
import pathlib
import re
import secrets
import subprocess
import sys
import time

from playwright.sync_api import sync_playwright

BENCH = pathlib.Path(__file__).resolve().parent / "wordpress"
HOST, PORT = "localhost", 8082
ORIGIN = f"http://{HOST}:{PORT}"
GATE = "/opt/backoffice-gate/bin/gate"
DATA = "/var/gate-data"
ROOT = "/var/www/html"
ADMIN_PASSWORD = secrets.token_urlsafe(18)   # bench-only WordPress account, created and thrown away with the bench
failures = []

WP_HTACCESS = """# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
"""


def check(label, expected, actual):
    if expected == actual:
        print(f"  ok  {label}")
    else:
        print(f"  FAIL  {label}: expected {expected!r}, got {actual!r}")
        failures.append(label)


def compose(*args, check_rc=True):
    cmd = ["docker", "compose", "-f", str(BENCH / "docker-compose.yml"), *args]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if check_rc and result.returncode != 0:
        sys.exit(f"command failed: {' '.join(cmd)}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def php(*args, user="www-data", check_rc=True):
    return compose("exec", "-T", "-u", user, "php", *args, check_rc=check_rc)


def sh(script, user="www-data"):
    return php("sh", "-c", script, user=user)


def wp(*args, check_rc=True):
    return compose("run", "--rm", "-T", "cli", "wp", f"--path={ROOT}", *args, check_rc=check_rc)


def request(method, path, headers=None, body=None):
    """One HTTP request, no redirect followed. Returns (status, location, body, headers)."""
    connection = http.client.HTTPConnection(HOST, PORT, timeout=20)
    connection.request(method, path, body=body, headers=headers or {})
    response = connection.getresponse()
    data = response.read().decode("utf-8", "replace")
    return response.status, response.getheader("Location") or "", data, dict(response.getheaders())


def status(method, path, headers=None):
    return request(method, path, headers)[0]


def from_server(path, method="GET"):
    """A request from the web server's own address, as WordPress loading its own site: (status, body)."""
    raw = compose("exec", "-T", "web", "bash", "-c",
                  f"exec 3<>/dev/tcp/127.0.0.1/80 && printf '{method} {path} HTTP/1.0\\r\\nHost: {HOST}:{PORT}\\r\\n"
                  "Content-Length: 0\\r\\n\\r\\n' >&3 && cat <&3")
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")   # text mode may already have turned \r\n into \n
    return int(head.split()[1]), body


def new_session():
    return sh(f"php -r 'require \"/opt/backoffice-gate/src/autoload-core.php\"; "
              f"echo (new BackofficeGate\\Sessions(BackofficeGate\\Config::load(\"{DATA}\")))->create(\"alice\");'").strip()


def gate_log():
    return sh(f"cat {DATA}/gate.log")


def htaccess():
    return sh(f"cat {ROOT}/.htaccess")


def setup():
    print("=== bench: WordPress")
    compose("--profile", "tools", "down", "-v", check_rc=False)
    compose("up", "-d")
    for _ in range(60):
        if wp("db", "query", "SELECT 1", check_rc=False).strip():
            break
        time.sleep(2)
    else:
        sys.exit("the database did not come up")
    wp("core", "install", f"--url={ORIGIN}", "--title=Bench back office", "--admin_user=admin",
       f"--admin_password={ADMIN_PASSWORD}", "--admin_email=admin@example.com", "--skip-email")
    wp("rewrite", "structure", "/%postname%/")
    sh(f"cat > {ROOT}/.htaccess <<'EOF'\n{WP_HTACCESS}EOF")
    php("chown", "www-data", DATA, user="root")
    sh(f"mkdir -p {ROOT}/.well-known/acme-challenge && echo ok > {ROOT}/.well-known/acme-challenge/test.txt")
    out = php("php", GATE, "install", "--profile=wordpress", f"--docroot={ROOT}", f"--data={DATA}",
              f"--origin={ORIGIN}", "--site-name=Bench WordPress")
    print("  " + out.strip().replace("\n", "\n  "))
    check("WordPress answers before the gate is checked from outside", True, "Bench back office" in wp("option", "get", "blogname"))


def installed_files():
    print("=== what the installer changed")
    config = sh(f"cat {ROOT}/wp-config.php").split("\n")
    check("wp-config.php: gate line right after <?php", (True, True),
          (config[0].strip() == "<?php", "backoffice-gate: lock 2" in config[1]))
    joined = "\n".join(config)
    check("WP_CACHE false", True, "define( 'WP_CACHE', false );" in joined)
    check("DISABLE_WP_CRON true", True, "define( 'DISABLE_WP_CRON', true );" in joined)
    check("original wp-config.php kept outside the web root", True,
          "DB_NAME" in sh(f"cat {DATA}/wp-config.php.before-gate"))
    check("must-use plugin loader", True, "backoffice-gate" in sh(f"cat {ROOT}/wp-content/mu-plugins/backoffice-gate.php"))
    check(".htaccess: gate block first, WordPress rules kept", (True, True),
          (htaccess().startswith("# BEGIN backoffice-gate"), "# BEGIN WordPress" in htaccess()))
    out = wp("gate", "status", check_rc=False)
    check("wp gate status: all ok", True, "Success: the gate is in place" in out)
    check("wp-cron.php from the host's cron (command line) runs", 0,
          subprocess.run(["docker", "compose", "-f", str(BENCH / "docker-compose.yml"), "exec", "-T", "-u", "www-data",
                          "php", "php", f"{ROOT}/wp-cron.php"], capture_output=True).returncode)


def closed_without_session():
    print("=== without a session: every WordPress entry point")
    for path in ["/", "/wp-admin/", "/wp-login.php", "/wp-json/", "/wp-json/wp/v2/users", "/?rest_route=/wp/v2/users",
                 "/xmlrpc.php", "/wp-cron.php", "/wp-content/plugins/hello.php", "/wp-content/uploads/x.jpg",
                 "/wp-includes/js/jquery/jquery.min.js", "/readme.html", "/sample-page/"]:
        check(f"GET {path} → sign-in page", 302, status("GET", path))
    check("POST /xmlrpc.php → sign-in page", 302, status("POST", "/xmlrpc.php"))
    check("/.well-known/ file open", 200, status("GET", "/.well-known/acme-challenge/test.txt"))
    check("/.well-known/ missing file → sign-in page (never WordPress without a session)", 302,
          status("GET", "/.well-known/acme-challenge/none"))
    for path in ["/.well-known/x?rest_route=/wp/v2/users", "/.well-known/x?author=1", "/__gate/x?rest_route=/wp/v2/users",
                 "/__gate/login.php/x?rest_route=/wp/v2/users"]:
        s, _, body, _ = request("GET", path)
        check(f"GET {path}: not WordPress", False, s == 200 and ('"slug"' in body or "wp-" in body))
    check("POST /.well-known/x?rest_route= → sign-in page", 302, status("POST", "/.well-known/x?rest_route=/wp/v2/users"))
    check("control character in the address: refused like the rest", 302, status("GET", "/wp-login.php/%0ax"))

    print("=== directories with an .htaccess of their own")
    sh(f"mkdir -p {ROOT}/wp-content/uploads/own {ROOT}/wp-content/uploads/off && "
       f"echo secret > {ROOT}/wp-content/uploads/own/file.txt && echo '<?php echo 1;' > {ROOT}/wp-content/uploads/own/x.php && "
       f"echo secret > {ROOT}/wp-content/uploads/off/file.txt && "
       f"printf 'RewriteEngine On\\nRewriteRule ^nothing$ - [L]\\n' > {ROOT}/wp-content/uploads/own/.htaccess")
    check("rewrite rules of its own: static file still behind the gate", 302, status("GET", "/wp-content/uploads/own/file.txt"))
    check("rewrite rules of its own: PHP file still behind the gate", 302, status("GET", "/wp-content/uploads/own/x.php"))
    sh(f"printf 'RewriteEngine Off\\n' > {ROOT}/wp-content/uploads/off/.htaccess")
    check("rewriting switched off there: static file still behind the gate (<If> section)", 302, status("GET", "/wp-content/uploads/off/file.txt"))
    cookie = {"Cookie": "gate=" + new_session()}
    check("…and open with a session", (200, 200), (status("GET", "/wp-content/uploads/off/file.txt", cookie), status("GET", "/wp-content/uploads/own/file.txt", cookie)))
    sh(f"rm -r {ROOT}/wp-content/uploads/off {ROOT}/wp-content/uploads/own")
    check("sign-in page open", 200, status("GET", "/__gate/login.php"))


def lock2_and_lock3_alone():
    print("=== lock 2 alone (block removed): the wp-config.php line")
    remove_block = f"sed -i '/# BEGIN backoffice-gate/,/# END backoffice-gate/d' {ROOT}/.htaccess"
    sh(remove_block)
    s, location, _, _ = request("GET", "/wp-login.php")
    check("wp-login.php refused by the wp-config.php line", (302, "/__gate/login.php?next=/wp-login.php"), (s, location))
    check("POST xmlrpc.php refused (401)", 401, status("POST", "/xmlrpc.php"))
    check("REST API refused", 302, status("GET", "/wp-json/wp/v2/users"))
    print("=== lock 3 alone (block and wp-config.php line removed): the must-use plugin")
    sh(f"sed -i '/backoffice-gate: lock 2/d' {ROOT}/wp-config.php")
    s, location, _, _ = request("GET", "/wp-login.php")
    check("wp-login.php refused by the must-use plugin", (302, "/__gate/login.php?next=/wp-login.php"), (s, location))
    check("POST xmlrpc.php refused (401)", 401, status("POST", "/xmlrpc.php"))
    out = wp("gate", "status", check_rc=False)
    check("wp gate status: wp-config.php line reported missing", True, "FAIL wp-config.php loads the gate" in out)
    check("wp gate status: .htaccess block put back by the must-use plugin as it loaded", (True, True),
          ("ok   .htaccess block first" in out, htaccess().startswith("# BEGIN backoffice-gate")))
    php("php", GATE, "install", "--profile=wordpress", f"--docroot={ROOT}", f"--data={DATA}", f"--origin={ORIGIN}")
    check("reinstall puts both back", True, "Success" in wp("gate", "status", check_rc=False))


def signed_in():
    print("=== signed in to the gate")
    cookie = {"Cookie": "gate=" + new_session()}
    check("wp-login.php", 200, status("GET", "/wp-login.php", cookie))
    s, _, body, _ = request("GET", "/wp-json/", cookie)
    check("REST API through the front controller", (200, True), (s, '"namespaces"' in body))
    check("pretty permalink page", 200, status("GET", "/sample-page/", cookie))
    s, location, _, _ = request("GET", "/wp-admin/", cookie)
    check("wp-admin → WordPress's own sign-in next", (302, True), (s, "/wp-login.php" in location))
    return cookie


def browser(cookie):
    print("=== browser: WordPress sign-in, Site Health, sign out of WordPress signs out of the gate")
    with sync_playwright() as p:
        b = p.chromium.launch()
        context = b.new_context()
        # As the gate sets it: SameSite=Lax (left out, Chromium would send it on a cross-site POST for 2 minutes).
        context.add_cookies([{"name": "gate", "value": cookie["Cookie"].split("=", 1)[1], "url": ORIGIN, "sameSite": "Lax", "httpOnly": True}])
        page = context.new_page()
        page.goto(ORIGIN + "/wp-login.php")
        page.fill("#user_login", "admin")
        page.fill("#user_pass", ADMIN_PASSWORD)
        page.click("#wp-submit")
        page.wait_for_url("**/wp-admin/**", timeout=20000)
        check("WordPress dashboard behind the gate", True, "/wp-admin/" in page.url)
        page.goto(ORIGIN + "/wp-admin/site-health.php?tab=")
        page.wait_for_load_state("networkidle", timeout=60000)
        check("Site Health: gate test passed", True, "The back office is behind backoffice-gate" in page.content())
        cross_site_pass(context, page)
        logout = page.get_attribute("#wp-admin-bar-logout a", "href")
        page.goto(logout)
        check("pass closed with the WordPress sign-out", [], [c for c in context.cookies() if c["name"] == "gate-x" and c["value"]])
        b.close()
    check("gate session ended with the WordPress session", 302, status("GET", "/wp-login.php", cookie))
    check("logged", True, "logout user=alice" in gate_log())


def cross_site_pass(context, page):
    """A service posting its authorization back from its own site (WPvivid's Google Drive, Dropbox…): refused without a
    pass (the session cookie is SameSite=Lax), let through while one is open."""
    print("=== browser: « Connect a service » (a pass for a form another site posts to the admin)")
    other = "http://other-site.test"
    # What the service's callback sees: who WordPress thinks is signed in, and the token posted.
    sh(f"cat > {ROOT}/wp-content/mu-plugins/bench-callback.php <<'EOF'\n<?php\n"
       "$f = static function (): void { header('Content-Type: text/plain'); echo 'callback user=' . (wp_get_current_user()->user_login ?: '-')"
       " . ' token=' . wp_unslash($_POST['refresh_token'] ?? '-') . ' method=' . $_SERVER['REQUEST_METHOD']; exit; };\n"
       "add_action('admin_post_bench_callback', $f);\nadd_action('admin_post_nopriv_bench_callback', $f);\nEOF")
    form = (f'<form method="post" action="{ORIGIN}/wp-admin/admin-post.php?action=bench_callback&auth_id=x">'
            '<input name="refresh_token" value="t&quot;&lt;é"></form><script>document.forms[0].submit()</script>')
    context.route(other + "/**", lambda route: route.fulfill(status=200, content_type="text/html", body=form))

    def post_from_other_site():
        page.goto(other + "/callback")
        page.wait_for_url(lambda url: not url.startswith(other), timeout=20000)
        page.wait_for_load_state("load")
        if "callback user=" not in page.content():
            return page.url
        page.wait_for_function("document.body.innerText.includes('callback user=')", timeout=20000)
        return page.url + " " + page.inner_text("body")

    check("without a pass: the gate takes the post from another site to its sign-in page", True,
          "/__gate/login.php" in post_from_other_site())
    page.goto(ORIGIN + "/wp-admin/")
    page.click("#wp-admin-bar-backoffice-gate-pass > a")
    page.wait_for_load_state("load")
    passes = [c for c in context.cookies() if c["name"] == "gate-x"]
    check("pass cookie: SameSite=None, Secure, HttpOnly", [("None", True, True)],
          [(c["sameSite"], c["secure"], c["httpOnly"]) for c in passes])
    check("admin bar says it is open", True, "Service connection open" in page.inner_text("#wp-admin-bar-backoffice-gate-pass"))
    check("notice says until when", True, "Service connection open until" in page.content())
    check("logged", True, "pass-opened user=alice" in gate_log())
    expected = 'callback user=admin token=t"<é method=POST'
    got = post_from_other_site()
    check("with a pass: the post from another site reaches WordPress, signed in, with its token", expected, expected if expected in got else got)
    # Chrome treats WordPress's cookies (no SameSite attribute) as Lax once they are 2 minutes old: like this.
    context.add_cookies([{**c, "sameSite": "Lax"} for c in context.cookies() if c["name"].startswith("wordpress_")])
    got = post_from_other_site()
    check("…and as in Chrome, WordPress's cookies being Lax: still signed in, token kept", expected, expected if expected in got else got)
    page.goto(ORIGIN + "/wp-admin/")
    page.goto(page.get_attribute("#wp-admin-bar-backoffice-gate-pass-close > a", "href"))   # in a menu shown on hover
    page.wait_for_load_state("load")
    check("closed: cookie gone, notice says so", (False, True),
          (any(c["name"] == "gate-x" and c["value"] for c in context.cookies()), "Service connection closed." in page.content()))
    check("closed: the gate refuses again", True, "/__gate/login.php" in post_from_other_site())
    page.goto(ORIGIN + "/wp-admin/")
    page.click("#wp-admin-bar-backoffice-gate-pass > a")   # left open: the WordPress sign-out must close it
    page.wait_for_load_state("load")


def passes_without_browser():
    print("=== pass: locks 1, 2 and 3 with the pass cookie alone")
    session = new_session()
    made = sh(f"php -r 'require \"/opt/backoffice-gate/src/autoload-core.php\"; $c = BackofficeGate\\Config::load(\"{DATA}\"); "
              f"$s = new BackofficeGate\\Sessions($c); echo (new BackofficeGate\\Passes($c, $s))->open(\"{session}\")[\"id\"];'").strip()
    only_pass = {"Cookie": "gate-x=" + made}
    check("GET wp-login.php with the pass alone", 200, status("GET", "/wp-login.php", only_pass))
    s, location, _, _ = request("POST", "/wp-admin/admin.php?page=x&action=y",
                                {**only_pass, "Content-Type": "application/x-www-form-urlencoded"}, "a=b")
    check("POST to the admin with the pass alone: WordPress answers (its own sign-in), not the gate", (302, False),
          (s, location.startswith("/__gate/")))
    form = {**only_pass, "Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "cross-site"}
    s, _, body, headers = request("POST", "/wp-admin/admin.php?page=x&action=y", form, "a%5Bb%5D=1&t=%22%3E%3Cscript%3E")
    check("a form from another site: posted again from here, fields kept and escaped, not kept by a cache", (200, True, True, True, True),
          (s, '<form method="post" action="/wp-admin/admin.php?page=x&amp;action=y">' in body,
           '<input type="hidden" name="a[b]" value="1">' in body,
           '<input type="hidden" name="t" value="&quot;&gt;&lt;script&gt;">' in body, "no-" in headers.get("Cache-Control", "")))
    check("…not a JSON body (nothing to post again)", 302,
          status("POST", "/wp-admin/admin.php?page=x", {**form, "Content-Type": "application/json"}))
    check("…not from this site (the second post: no loop)", 302,
          status("POST", "/wp-admin/admin.php?page=x", {**form, "Sec-Fetch-Site": "same-origin"}))
    check("a pass cookie under the session's name is not a session", 302, status("GET", "/wp-login.php", {"Cookie": "gate=" + made}))
    check("a session cookie under the pass's name is not a pass", 302, status("GET", "/wp-login.php", {"Cookie": "gate-x=" + new_session()}))
    check("a made-up pass", 302, status("GET", "/wp-login.php", {"Cookie": "gate-x=" + secrets.token_hex(32)}))
    sh(f"php -r 'require \"/opt/backoffice-gate/src/autoload-core.php\"; "
       f"(new BackofficeGate\\Sessions(BackofficeGate\\Config::load(\"{DATA}\")))->destroy(\"{session}\");'")
    check("its session ended: lock 1 still finds the file, lock 2 refuses and deletes it", (True, 302, ""),
          (sh(f"ls {DATA}/passes").strip() != "", status("GET", "/wp-login.php", only_pass), sh(f"ls {DATA}/passes").strip()))
    check("…then lock 1 refuses too", 302, status("POST", "/xmlrpc.php", only_pass))
    session = new_session()
    sh(f"php -r 'require \"/opt/backoffice-gate/src/autoload-core.php\"; $c = BackofficeGate\\Config::load(\"{DATA}\"); "
       f"$s = new BackofficeGate\\Sessions($c); (new BackofficeGate\\Passes($c, $s))->open(\"{session}\"); $s->destroy(\"{session}\");'")
    php("php", GATE, "cron", f"--data={DATA}", check_rc=False)
    check("cron deletes an orphaned pass nobody used", "", sh(f"ls {DATA}/passes").strip())


def loopback_after_update():
    """After a background update WordPress loads its own home page with wp_scrape_key and wp_scrape_nonce, and rolls
    the update back if the page reports a fatal error (WP_Automatic_Updater::has_fatal_error)."""
    print("=== WordPress checking its own home page after an update (wp_scrape_key)")
    nonce = str(int(time.time()))
    key = hashlib.md5(nonce.encode()).hexdigest()   # what WordPress uses: the MD5 of the time the update started
    wp("eval", f"set_transient('scrape_key_{key}', '{nonce}', 30);")
    check("the must-use plugin wrote the key for the gate", hashlib.sha1(key.encode()).hexdigest(), sh(f"ls {DATA}/loopbacks").strip())
    query = f"/?wp_scrape_key={key}&wp_scrape_nonce={nonce}"
    s, body = from_server(query)
    check("from the server: WordPress answers and checks the pair itself", (200, True, False),
          (s, f"wp_scraping_result_start:{key}" in body, "scrape_nonce_failure" in body))
    check("from another address: refused", 302, status("GET", query))
    check("another nonce: refused", 302, from_server(f"/?wp_scrape_key={key}&wp_scrape_nonce=1")[0])
    check("one more parameter: refused", 302, from_server(query + "&rest_route=/wp/v2/users")[0])
    check("another page: refused", 302, from_server(f"/wp-login.php?wp_scrape_key={key}&wp_scrape_nonce={nonce}")[0])
    check("a POST: refused", 302, from_server(query, "POST")[0])
    sh(f"sed -i '/# BEGIN backoffice-gate/,/# END backoffice-gate/d' {ROOT}/.htaccess")
    check("lock 2 alone: same decision", (200, 302), (from_server(query)[0], from_server(f"/?wp_scrape_key={key}&wp_scrape_nonce=1")[0]))
    php("php", GATE, "install", "--profile=wordpress", f"--docroot={ROOT}", f"--data={DATA}", f"--origin={ORIGIN}")
    wp("transient", "delete", f"scrape_key_{key}")
    check("transient deleted: file gone, refused", ("", 302), (sh(f"ls {DATA}/loopbacks").strip(), from_server(query)[0]))


def page_cache_and_htaccess_guards():
    print("=== page cache set aside, .htaccess block restored")
    sh(f"printf '<?php\\nheader(\"X-Page-Cache: hit\");\\n' > {ROOT}/wp-content/advanced-cache.php")
    wp("config", "set", "WP_CACHE", "true", "--raw")
    cookie = {"Cookie": "gate=" + new_session()}
    status("GET", "/wp-login.php", cookie)
    check("advanced-cache.php renamed", "advanced-cache.php.disabled-by-gate",
          sh(f"ls {ROOT}/wp-content | grep advanced-cache").strip())
    check("next request: no page cache code ran", None, request("GET", "/wp-login.php", cookie)[3].get("X-Page-Cache"))
    check("logged", True, "page-cache-disabled" in gate_log())
    check("wp gate status reports WP_CACHE", True, "FAIL no page cache: WP_CACHE false" in wp("gate", "status", check_rc=False))
    php("php", GATE, "install", "--profile=wordpress", f"--docroot={ROOT}", f"--data={DATA}", f"--origin={ORIGIN}")
    check("reinstall sets WP_CACHE false again", True, "Success" in wp("gate", "status", check_rc=False))

    sh(f"sed -i '/# BEGIN backoffice-gate/,/# END backoffice-gate/d' {ROOT}/.htaccess && "
       f"printf '# BEGIN Some plugin\\nOptions -Indexes\\n# END Some plugin\\n' | cat - {ROOT}/.htaccess > /tmp/h && cat /tmp/h > {ROOT}/.htaccess")
    check("block gone (a plugin rewrote the file)", False, htaccess().startswith("# BEGIN backoffice-gate"))
    status("GET", "/wp-login.php", cookie)
    content = htaccess()
    check("block restored first by the must-use plugin, other rules kept", (True, True, True),
          (content.startswith("# BEGIN backoffice-gate"), "# BEGIN Some plugin" in content, "# BEGIN WordPress" in content))
    check("logged", True, "htaccess-block-restored" in gate_log())
    check("anonymous refused again by Apache", 302, status("GET", "/wp-includes/js/jquery/jquery.min.js"))


def cron_and_doctor():
    print("=== bin/gate doctor and bin/gate cron on WordPress")
    out = php("php", GATE, "doctor", "--via=http://web", f"--data={DATA}", check_rc=False)
    check("doctor: all checks passed", True, "All checks passed." in out)
    check("doctor: prepend not active, wp-config.php line named", True,
          "not active: lock 1 covers PHP files, the wp-config.php line covers WordPress" in out)
    check("cron: nothing to say when all is well", "", php("php", GATE, "cron", f"--data={DATA}").strip())
    wp("config", "set", "WP_CACHE", "true", "--raw")   # WP-CLI loads the must-use plugin: drop-in created after it
    sh(f"sed -i '/backoffice-gate: lock 2/d' {ROOT}/wp-config.php")
    sh(f"printf '<?php\\n' > {ROOT}/wp-content/advanced-cache.php")
    out = php("php", GATE, "cron", f"--data={DATA}", check_rc=False)
    check("cron: wp-config.php line reported", True, "FAIL   wp-config.php line first (lock 2)" in out)
    check("cron: WP_CACHE reported", True, "FAIL   WP_CACHE not true" in out)
    check("cron: advanced-cache.php set aside", True, "fixed  no advanced-cache.php (page cache)" in out)
    php("php", GATE, "install", "--profile=wordpress", f"--docroot={ROOT}", f"--data={DATA}", f"--origin={ORIGIN}")
    check("cron: quiet again after reinstall", "", php("php", GATE, "cron", f"--data={DATA}").strip())


def rest_token():
    print("=== token for an AI agent on the REST API")
    out = php("php", GATE, "token:add", "agent", "--paths=/wp-json/*", "--methods=GET", f"--data={DATA}")
    header = {"X-Gate-Token": re.search(r"bgt_[A-Za-z0-9_-]{43}", out).group(0)}
    s, _, body, _ = request("GET", "/wp-json/wp/v2/pages", header)
    check("GET /wp-json/wp/v2/pages", (200, True), (s, '"sample-page"' in body))
    check("POST to the REST API refused (not granted)", 302, status("POST", "/wp-json/wp/v2/posts", header))
    check("wp-admin refused", 302, status("GET", "/wp-admin/", header))
    check("?rest_route= form refused (path not granted)", 302, status("GET", "/?rest_route=/wp/v2/pages", header))
    check("_method parameter refused with a token (GET only)", 302, status("GET", "/wp-json/wp/v2/posts/1?_method=DELETE", header))
    check("method override header refused with a token", 302,
          status("GET", "/wp-json/wp/v2/posts/1", {**header, "X-HTTP-Method-Override": "DELETE"}))
    php("php", GATE, "token:revoke", "agent", f"--data={DATA}")
    check("revoked", 302, status("GET", "/wp-json/wp/v2/pages", header))

    print("=== token limited to part of the REST API")
    out = php("php", GATE, "token:add", "narrow", "--paths=/wp-json/wp/v2/pages*", "--methods=GET", f"--data={DATA}")
    header = {"X-Gate-Token": re.search(r"bgt_[A-Za-z0-9_-]{43}", out).group(0)}
    check("in scope", 200, status("GET", "/wp-json/wp/v2/pages", header))
    check("another route by its address refused", 302, status("GET", "/wp-json/wp/v2/users", header))
    s, _, body, _ = request("GET", "/wp-json/wp/v2/pages?rest_route=/wp/v2/users", header)
    check("another route named in rest_route refused", (403, False), (s, '"slug"' in body))
    check("the same route named in rest_route accepted", 200, status("GET", "/wp-json/wp/v2/pages?rest_route=/wp/v2/pages", header))
    check("rest_route with dot segments refused", 403, status("GET", "/wp-json/wp/v2/pages?rest_route=/wp/v2/pages/../users", header))
    check("refusal logged", True, "token-out-of-scope user=narrow" in gate_log())
    php("php", GATE, "token:revoke", "narrow", f"--data={DATA}")


def main():
    setup()
    installed_files()
    closed_without_session()
    lock2_and_lock3_alone()
    cookie = signed_in()
    passes_without_browser()
    loopback_after_update()
    browser(cookie)
    page_cache_and_htaccess_guards()
    cron_and_doctor()
    rest_token()
    print()
    if failures:
        print(f"{len(failures)} check(s) FAILED: " + ", ".join(failures))
        sys.exit(1)
    print("All checks passed.")


if __name__ == "__main__":
    main()
