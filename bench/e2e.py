"""End-to-end test of the gate on the Docker bench (Apache + PHP-FPM), with a real browser and a virtual passkey.

    python bench/e2e.py            (from WSL, in a virtualenv with playwright; Docker running)

Starts the bench from scratch, installs the gate (generic profile, lock 2 through .user.ini), then checks:
locks from outside (HTTP), enrollment with a passkey and the fallback setup, passkey sign-in, fallback sign-in with
password + TOTP (and replay refused), sign-out, lock 2 alone, session end from the command line, rate limiting.
"""

import base64
import hashlib
import hmac
import http.client
import json
import pathlib
import re
import struct
import subprocess
import sys
import time

from playwright.sync_api import sync_playwright

BENCH = pathlib.Path(__file__).resolve().parent
HOST, PORT = "localhost", 8081
ORIGIN = f"http://{HOST}:{PORT}"
GATE = "/opt/backoffice-gate/bin/gate"
DATA = "/var/gate-data"
PASSWORD = "correct horse battery staple"
failures = []


def check(label, expected, actual):
    if expected == actual:
        print(f"  ok  {label}")
    else:
        print(f"  FAIL  {label}: expected {expected!r}, got {actual!r}")
        failures.append(label)


def compose(*args, user=None, check_rc=True):
    cmd = ["docker", "compose", "-f", str(BENCH / "docker-compose.yml")]
    if user is not None:
        cmd += ["exec", "-T", "-u", user, *args]
    else:
        cmd += list(args)
    result = subprocess.run(cmd, capture_output=True, text=True)
    if check_rc and result.returncode != 0:
        sys.exit(f"command failed: {' '.join(cmd)}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def php(*args, user="www-data"):
    return compose("php", *args, user=user)


def request(method, path, headers=None, body=None):
    """One HTTP request, no redirect followed. Returns (status, location, body)."""
    connection = http.client.HTTPConnection(HOST, PORT, timeout=10)
    connection.request(method, path, body=body, headers=headers or {})
    response = connection.getresponse()
    data = response.read().decode("utf-8", "replace")
    return response.status, response.getheader("Location") or "", data


def cache_control(path, headers):
    """Cache-Control header of a response, to check that protected files are not kept by the browser."""
    connection = http.client.HTTPConnection(HOST, PORT, timeout=10)
    connection.request("GET", path, headers=headers)
    response = connection.getresponse()
    response.read()
    return response.getheader("Cache-Control") or ""


def totp(secret, at=None):
    """RFC 6238 code (6 digits, 30 s, SHA-1), to play the authenticator app."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((at or time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def setup():
    print("=== bench")
    compose("down", "-v", check_rc=False)
    compose("up", "-d")
    php("sh", "-c", "chown www-data /var/www/site /var/gate-data", user="root")
    php("sh", "-c", "cp -r /opt/backoffice-gate/bench/site/. /var/www/site/")
    out = php("php", GATE, "install", "--docroot=/var/www/site", f"--data={DATA}", f"--origin={ORIGIN}",
              "--site-name=Bench back office", "--prepend")
    print("  " + out.strip().replace("\n", "\n  "))
    link = php("php", GATE, "user:add", "alice", "--display=Alice Martin", f"--data={DATA}")
    match = re.search(r"(http://\S+#token=\S+)", link)
    if not match:
        sys.exit("no enrollment link in: " + link)
    return match.group(1).replace(ORIGIN, "")


def check_locks_from_outside():
    print("=== without a session (HTTP)")
    login = "/__gate/login.php?next="
    status, location, _ = request("GET", "/")
    check("home → sign-in page", (302, f"{ORIGIN}{login}/"), (status, location))
    check("PHP file called directly → sign-in page", 302, request("GET", "/plugin/direct.php")[0])
    check("static file → sign-in page", 302, request("GET", "/assets/style.css")[0])
    check("backup left in the web root → sign-in page", 302, request("GET", "/backup.sql")[0])
    check("/.well-known/ open", 200, request("GET", "/.well-known/acme-challenge/test.txt")[0])
    check("sign-in page open", 200, request("GET", "/__gate/login.php")[0])
    check("gate script open", 200, request("GET", "/__gate/gate.js")[0])
    check("bootstrap.php refused", 403, request("GET", "/__gate/bootstrap.php")[0])
    check(".user.ini refused", 403, request("GET", "/.user.ini")[0])
    check("../ out of /__gate/ → sign-in page", 302, request("GET", "/__gate/../index.php")[0])
    check("control character in the address: refused like the rest", 302, request("GET", "/plugin/direct.php/%0ax")[0])
    check("missing file under a public path: not the application", 404, request("GET", "/.well-known/none")[0])
    php("sh", "-c", "mkdir -p /var/www/site/assets/own && echo x > /var/www/site/assets/own/file.txt && "
        "printf 'RewriteEngine On\\nRewriteRule ^nothing$ - [L]\\n' > /var/www/site/assets/own/.htaccess")
    check("directory with rewrite rules of its own: still behind the gate", 302, request("GET", "/assets/own/file.txt")[0])
    php("sh", "-c", "printf 'RewriteEngine Off\\n' > /var/www/site/assets/own/.htaccess")
    check("directory that switches rewriting off: still behind the gate", 302, request("GET", "/assets/own/file.txt")[0])
    php("sh", "-c", "rm -r /var/www/site/assets/own")
    fake = "gate=" + "a" * 64
    check("unknown session id → sign-in page", 302, request("GET", "/", {"Cookie": fake})[0])
    check("path in the cookie → sign-in page", 302, request("GET", "/", {"Cookie": "gate=../../config.php"})[0])
    json_headers = {"Content-Type": "application/json", "Origin": ORIGIN}
    check("API: other origin refused", 400, request("POST", "/__gate/api.php?action=login-options",
                                                     {**json_headers, "Origin": "https://evil.example"}, "{}")[0])
    check("API: form post refused", 400, request("POST", "/__gate/api.php?action=login-options",
                                                  {"Content-Type": "application/x-www-form-urlencoded", "Origin": ORIGIN}, "")[0])
    check("API: bad enrollment token", 403, request("POST", "/__gate/api.php?action=enroll-options", json_headers,
                                                     json.dumps({"token": "nope"}))[0])


def add_virtual_passkey_device(context, page):
    cdp = context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True,
    }})


def session_cookie(context):
    return next((c["value"] for c in context.cookies() if c["name"] == "gate"), None)


def browser_flows(enroll_path):
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context()
        page = context.new_page()
        add_virtual_passkey_device(context, page)

        print("=== enrollment")
        page.goto(ORIGIN + enroll_path)
        check("token removed from the address bar", f"{ORIGIN}/__gate/enroll.php", page.url)
        page.fill("#label", "bench laptop")
        page.click("#passkey-create")
        page.wait_for_selector("#step-fallback", state="visible", timeout=15000)
        check("passkey created, session cookie set", 64, len(session_cookie(context) or ""))
        secret = page.text_content("#secret").strip()
        cookie = {"Cookie": "gate=" + session_cookie(context)}
        check("no backup method yet: the sign-in page offers it", True,
              "/__gate/enroll.php#backup" in request("GET", "/__gate/login.php", cookie)[2])
        check("backup method: the name for password managers is not the bare user name", "alice (gate)",
              page.input_value("#fallback-setup .for-password-manager"))
        page.fill("#fallback-setup input[name=password]", PASSWORD)
        page.fill("#fallback-setup input[name=code]", "000000" if totp(secret) != "000000" else "111111")
        page.click("#fallback-setup button")
        page.wait_for_selector(".message.error")
        check("wrong code: said so, the step goes on", "Wrong code. Check the time of your phone.", page.text_content(".message").strip())
        page.fill("#fallback-setup input[name=code]", totp(secret))
        setup_code = totp(secret)
        page.click("#fallback-setup button")
        page.wait_for_selector("#step-done", state="visible", timeout=10000)
        check("fallback method saved", True, page.is_visible("#step-done"))
        check("backup method set: no more offer", False,
              "/__gate/enroll.php#backup" in request("GET", "/__gate/login.php", cookie)[2])
        check("enrollment link single use", 403, request("POST", "/__gate/api.php?action=enroll-options",
              {"Content-Type": "application/json", "Origin": ORIGIN},
              json.dumps({"token": enroll_path.split("token=")[1]}))[0])

        print("=== signed in")
        cookie = {"Cookie": "gate=" + session_cookie(context)}
        check("home", (200, "app-index\n"), (lambda r: (r[0], r[2]))(request("GET", "/", cookie)))
        check("PHP file called directly", 200, request("GET", "/plugin/direct.php", cookie)[0])
        check("through the front controller", 200, request("GET", "/api/posts", cookie)[0])
        check("static file", 200, request("GET", "/assets/style.css", cookie)[0])
        check("static file not kept by the browser", "private, no-cache", cache_control("/assets/style.css", cookie))
        check("PHP file not kept by the browser", "private, no-cache", cache_control("/plugin/direct.php", cookie))
        check("sign-in page names the person", True, "<strong>alice</strong>" in request("GET", "/__gate/login.php", cookie)[2])

        print("=== sign out, sign in with the passkey")
        page.goto(ORIGIN + "/__gate/login.php")
        page.click("#logout")
        page.wait_for_selector("#passkey-login")
        check("signed out: cookie gone", None, session_cookie(context))
        check("old session id refused by Apache", 302, request("GET", "/", cookie)[0])
        page.goto(ORIGIN + "/plugin/direct.php")
        check("redirected to sign-in with next", f"{ORIGIN}/__gate/login.php?next=/plugin/direct.php", page.url)
        page.click("#passkey-login")
        page.wait_for_url(ORIGIN + "/plugin/direct.php", timeout=15000)
        check("back on the page asked for", "plugin-direct", page.text_content("body").strip())

        print("=== passkey sign-in by user name (a device that finds its passkey only when the site names the person)")
        page.goto(ORIGIN + "/__gate/login.php")
        page.click("#logout")
        page.wait_for_selector("#passkey-login")
        page.click("#passkey-named summary")
        page.fill("#passkey-named input[name=user]", "alice")
        page.click("#passkey-named button")
        page.wait_for_url(ORIGIN + "/", timeout=15000)
        check("signed in with the passkey, by name", "app-index", page.text_content("body").strip())
        page.goto(ORIGIN + "/__gate/login.php")
        page.click("#logout")
        page.wait_for_selector("#passkey-login")
        check("the name is kept on this device", "alice", page.input_value("#passkey-named input[name=user]"))
        with page.expect_request(lambda r: "action=login-options" in r.url) as asked:
            page.click("#passkey-login")
        page.wait_for_url(ORIGIN + "/", timeout=15000)
        check("…and the main button asks with it", "alice", json.loads(asked.value.post_data)["user"])
        page.evaluate("window.localStorage.clear()")

        print("=== fallback sign-in (password + code)")
        context.clear_cookies()
        page.goto(ORIGIN + "/__gate/login.php")
        page.click("details:has(#fallback-login) > summary")
        # One name field, the one password managers read: it takes the gate's suffix when the person leaves it.
        check("sign-in: one name field, for the person and for password managers", ("username", 0),
              (page.get_attribute("#fallback-login input[name=user]", "autocomplete"), page.locator("#fallback-login .for-password-manager").count()))
        page.click("#fallback-login input[name=user]")
        page.keyboard.type("alice")
        page.keyboard.press("Tab")
        check("name typed, field left: the name password managers file the gate's password under", "alice (gate)",
              page.input_value("#fallback-login input[name=user]"))
        page.fill("#fallback-login input[name=user]", "alice (gate)")
        page.keyboard.press("Tab")
        check("name already with its suffix (filled by a password manager): left as it is", "alice (gate)",
              page.input_value("#fallback-login input[name=user]"))
        page.fill("#fallback-login input[name=password]", PASSWORD)
        page.fill("#fallback-login input[name=code]", setup_code)
        page.click("#fallback-login button")
        page.wait_for_selector(".message.error")
        check("code already used: refused", "Sign-in failed.", page.text_content(".message").strip())
        page.fill("#fallback-login input[name=code]", totp(secret, time.time() + 30))
        page.click("#fallback-login button")
        page.wait_for_url(ORIGIN + "/", timeout=10000)
        check("signed in with the fallback", "app-index", page.text_content("body").strip())
        cookie = {"Cookie": "gate=" + session_cookie(context)}

        print("=== new link opened on a device that already has a passkey for this person")
        link = re.search(r"(http://\S+#token=\S+)", php("php", GATE, "user:link", "alice", f"--data={DATA}")).group(1)
        context.clear_cookies()
        page.goto(link)
        page.click("#passkey-create")
        page.wait_for_selector("#step-done", state="visible", timeout=15000)
        check("signed in with the existing passkey; a backup method exists: not offered again", (True, False),
              (len(session_cookie(context) or "") == 64, page.is_visible("#step-fallback")))
        check("that link is used up", 403, request("POST", "/__gate/api.php?action=enroll-options",
              {"Content-Type": "application/json", "Origin": ORIGIN}, json.dumps({"token": link.split("token=")[1]}))[0])
        check("no second passkey stored", "passkeys: 1", re.search(r"passkeys: \d+",
              php("php", GATE, "user:list", f"--data={DATA}")).group(0))

        print("=== backup method: only after the passkey, never replaced")
        api = {"Cookie": "gate=" + session_cookie(context), "Content-Type": "application/json", "Origin": ORIGIN}
        check("a session alone cannot ask for the backup step", 404, request("POST", "/__gate/api.php?action=fallback-options", api, "{}")[0])
        page.goto("about:blank")   # from enroll.php, only the fragment would change: no new page
        page.goto(ORIGIN + "/__gate/enroll.php#backup")
        page.wait_for_selector("#step-confirm", state="visible", timeout=10000)
        page.click("#passkey-confirm")
        page.wait_for_selector("#step-done", state="visible", timeout=15000)
        check("#backup with a backup method already: nothing to replace it with", False, page.is_visible("#step-fallback"))
        check("removed from the command line", True, "removed" in php("php", GATE, "fallback:remove", "alice", f"--data={DATA}"))
        check("…which ends the sessions", 302, request("GET", "/", api)[0])
        page.goto(ORIGIN + "/__gate/login.php?next=/plugin/direct.php")
        page.click("#passkey-login")
        page.wait_for_selector("#logout", timeout=15000)
        check("passkey sign-in without a backup method: the sign-in page again, with the offer and the way on",
              (f"{ORIGIN}/__gate/login.php?next=/plugin/direct.php", True, "/plugin/direct.php"),
              (page.url, page.is_visible('a[href="/__gate/enroll.php#backup"]'), page.get_attribute("a.button", "href")))
        page.click("#logout")
        page.wait_for_selector("#passkey-login")
        page.goto("about:blank")
        page.goto(ORIGIN + "/__gate/enroll.php#backup")
        page.wait_for_selector("#step-confirm", state="visible", timeout=10000)
        check("#backup: the passkey first", (True, False), (page.is_visible("#step-confirm"), page.is_visible("#step-fallback")))
        page.click("#passkey-confirm")
        page.wait_for_selector("#step-fallback", state="visible", timeout=15000)
        check("passkey confirmed: the backup step, signed in", (True, False, 64),
              (page.is_visible("#step-fallback"), page.is_visible("#passkey-done"), len(session_cookie(context) or "")))
        secret = page.text_content("#secret").strip()
        page.fill("#fallback-setup input[name=password]", PASSWORD)
        page.fill("#fallback-setup input[name=code]", totp(secret))
        page.click("#fallback-setup button")
        page.wait_for_selector("#step-done", state="visible", timeout=10000)
        check("backup method set again", True, "fallback: yes" in php("php", GATE, "user:list", f"--data={DATA}"))
        cookie = {"Cookie": "gate=" + session_cookie(context)}

        browser.close()
    return cookie


def lock2_alone(cookie):
    print("=== lock 2 alone (block removed from .htaccess)")
    php("sh", "-c", "cp /var/www/site/.htaccess /tmp/htaccess && sed -i '/# BEGIN backoffice-gate/,/# END backoffice-gate/d' /var/www/site/.htaccess")
    status, location, _ = request("GET", "/plugin/direct.php")
    check("PHP refused by the prepend", (302, "/__gate/login.php?next=/plugin/direct.php"), (status, location))
    check("POST refused by the prepend", 401, request("POST", "/plugin/direct.php")[0])
    check("front controller behind a gate-looking address refused by the prepend", 302, request("GET", "/api/../__gate/../api/x")[0])
    check("sign-in page still open (judged on the script, not on the address)", 200, request("GET", "/__gate/login.php")[0])
    check("static file open without lock 1 (expected)", 200, request("GET", "/assets/style.css")[0])
    check("signed in: PHP allowed", 200, request("GET", "/plugin/direct.php", cookie)[0])
    php("sh", "-c", "cp /tmp/htaccess /var/www/site/.htaccess")
    check("block restored", 302, request("GET", "/assets/style.css")[0])


def command_line(cookie):
    print("=== command line")
    check("session listed", True, "alice" in php("php", GATE, "session:list", f"--data={DATA}"))
    php("php", GATE, "session:end", "alice", f"--data={DATA}")
    check("session ended → Apache refuses", 302, request("GET", "/", cookie)[0])
    check("user listed with passkey and fallback", True,
          bool(re.search(r"alice\s+Alice Martin\s+passkeys: 1\s+fallback: yes", php("php", GATE, "user:list", f"--data={DATA}"))))
    check("passkey listed with its name", True, "1  bench laptop" in php("php", GATE, "passkey:list", "alice", f"--data={DATA}"))


def tokens():
    print("=== tokens for AI agents (front controller: /api/* is served by index.php, like WordPress permalinks)")
    out = php("php", GATE, "token:add", "agent", "--paths=/api/*", "--methods=GET,POST", f"--data={DATA}")
    token = re.search(r"bgt_[A-Za-z0-9_-]{43}", out).group(0)
    header = {"X-Gate-Token": token}
    check("token not stored in the data directory", "",
          php("sh", "-c", f"grep -rl -- '{token}' {DATA} || true").strip())
    check("token rule written in the .htaccess", True, "Token \"agent\"" in php("cat", "/var/www/site/.htaccess"))
    check("GET in scope, through the front controller", (200, "app-index\n"),
          (lambda r: (r[0], r[2]))(request("GET", "/api/posts", header)))
    check("POST in scope", 200, request("POST", "/api/posts", header, "{}")[0])
    check("method not granted (DELETE) refused", 302, request("DELETE", "/api/posts/1", header)[0])
    check("path not granted (PHP file) refused", 302, request("GET", "/plugin/direct.php", header)[0])
    check("path not granted (backup) refused", 302, request("GET", "/backup.sql", header)[0])
    check("wrong token refused", 302, request("GET", "/api/posts", {"X-Gate-Token": token[:-1] + ("A" if token[-1] != "A" else "B")})[0])
    check("token as a cookie refused", 302, request("GET", "/api/posts", {"Cookie": "gate=" + token})[0])
    check("token listed", True, "agent" in php("php", GATE, "token:list", f"--data={DATA}"))

    print("  lock 2 alone with a token")
    php("sh", "-c", "cp /var/www/site/.htaccess /tmp/htaccess && sed -i '/# BEGIN backoffice-gate/,/# END backoffice-gate/d' /var/www/site/.htaccess")
    check("lock 2: in scope allowed", 200, request("GET", "/api/posts", header)[0])
    check("lock 2: method not granted refused", 401, request("DELETE", "/api/posts/1", header)[0])
    check("lock 2: path not granted refused", 302, request("GET", "/plugin/direct.php", header)[0])
    php("sh", "-c", "cp /tmp/htaccess /var/www/site/.htaccess")

    php("php", GATE, "token:revoke", "agent", f"--data={DATA}")
    check("revoked token refused", 302, request("GET", "/api/posts", header)[0])
    check("token rule removed from the .htaccess", False, "Token \"agent\"" in php("cat", "/var/www/site/.htaccess"))

    out = php("php", GATE, "token:add", "short", "--paths=/api/*", "--methods=GET", "--days=1", f"--data={DATA}")
    short = {"X-Gate-Token": re.search(r"bgt_[A-Za-z0-9_-]{43}", out).group(0)}
    check("token with an expiry works", 200, request("GET", "/api/posts", short)[0])
    php("sh", "-c", f"for f in {DATA}/tokens/*; do php -r '$d = json_decode(file_get_contents($argv[1]), true); "
                    "$d[\"expires\"] = time() - 1; file_put_contents($argv[1], json_encode($d));' \"$f\"; done")
    php("php", GATE, "cleanup", f"--data={DATA}")
    check("expired token: file deleted by the cron", "", php("ls", "-A", f"{DATA}/tokens").strip())
    check("expired token refused", 302, request("GET", "/api/posts", short)[0])


def cron_and_doctor():
    print("=== bin/gate doctor and bin/gate cron")
    out = compose("php", "php", GATE, "doctor", "--via=http://web", f"--data={DATA}", user="www-data", check_rc=False)
    check("doctor: all checks passed", True, "All checks passed." in out)
    check("doctor: prepend seen on PHP files", True, "lock 2 by prepend on every PHP file (optional)  (active)" in out)
    check("doctor: probes removed", "", php("sh", "-c", "ls -a /var/www/site /var/www/site/.well-known | grep gate-doctor || true").strip())
    check("doctor: temporary token removed", (False, ""),
          ("gate-doctor" in php("cat", "/var/www/site/.htaccess"), php("ls", "-A", f"{DATA}/tokens").strip()))
    check("cron: nothing to say when all is well", "", php("php", GATE, "cron", f"--data={DATA}").strip())
    tampering = {
        "not first": "sed -i '1i Options -Indexes' /var/www/site/.htaccess",
        "changed": "sed -i '0,/RewriteRule ^ - \\[E=GATE_OK:1\\]/{/RewriteRule ^ - \\[E=GATE_OK:1\\]/d}' /var/www/site/.htaccess",
        "missing": "sed -i '/# BEGIN backoffice-gate/,/# END backoffice-gate/d' /var/www/site/.htaccess",
    }
    for state, script in tampering.items():
        php("sh", "-c", script)
        out = php("php", GATE, "cron", f"--data={DATA}")
        check(f"cron: block {state} → restored", (True, True),
              (f"fixed  .htaccess block (lock 1) (was {state}: restored)" in out,
               php("cat", "/var/www/site/.htaccess").startswith("# BEGIN backoffice-gate")))
    check("cron: other rules kept", True, "Options -Indexes" in php("cat", "/var/www/site/.htaccess"))
    check("anonymous refused after the repairs", 302, request("GET", "/assets/style.css")[0])


def rate_limits():
    print("=== rate limits")
    headers = {"Content-Type": "application/json", "Origin": ORIGIN}
    wrong = json.dumps({"user": "alice", "password": "wrong", "code": "000000"})
    statuses = [request("POST", "/__gate/api.php?action=fallback-login", headers, wrong)[0] for _ in range(6)]
    check("5 failures for a person, then 429", [403, 403, 403, 403, 429, 429][:len(statuses)], statuses)
    reset = lambda: php("sh", "-c", f"rm -f {DATA}/ratelimit.json")
    patterns = {}
    for name in ["alice", "nobody"]:
        reset()
        patterns[name] = [request("POST", "/__gate/api.php?action=fallback-login", headers,
                                  json.dumps({"user": name, "password": "wrong", "code": "000000"}))[0] for _ in range(7)]
    check("a name that does not exist gets the same answers as one that does", patterns["alice"], patterns["nobody"])
    check("…five refusals, then 429", [403] * 5 + [429] * 2, patterns["nobody"])
    reset()

    def named(body):
        data = json.loads(request("POST", "/__gate/api.php?action=login-options", headers, json.dumps(body))[2])
        return [c["id"] for c in data["options"]["publicKey"].get("allowCredentials") or []]
    known, unknown, again, other = named({"user": "alice"}), named({"user": "nobody"}), named({"user": "nobody"}), named({"user": "nobody2"})
    check("passkey by name: the person's passkey is named; a name that does not exist gets one too, always the same, its own",
          (1, 1, True, True, True), (len(known), len(unknown), unknown == again, unknown != other, known != unknown))
    check("no name, or not a name: no passkey named", ([], []), (named({}), named({"user": "../x"})))
    statuses = [request("POST", "/__gate/api.php?action=fallback-login", headers,
                        json.dumps({"user": f"nobody{i}", "password": "x", "code": "000000"}))[0] for i in range(11)]
    check("IP blocked after 10 failures", 429, statuses[-1])
    check("blocked IP: passkey sign-in refused too", 429,
          request("POST", "/__gate/api.php?action=login-options", headers, "{}")[0])
    php("php", "-r", f'file_put_contents("{DATA}/ratelimit.json", json_encode(["all" => array_fill(0, 100, time())]));')
    check("limit over all addresses reached: password and code refused", 429,
          request("POST", "/__gate/api.php?action=fallback-login", headers, wrong)[0])
    check("…passkeys still open (they cannot be guessed; nobody can lock everyone out)", 200,
          request("POST", "/__gate/api.php?action=login-options", headers, "{}")[0])
    reset()


def french():
    print("=== French (install --lang=fr on an existing site)")
    php("php", GATE, "install", "--docroot=/var/www/site", f"--data={DATA}", f"--origin={ORIGIN}", "--lang=fr", "--prepend")
    time.sleep(3)   # config.php is PHP: OPcache revalidates it every 2 s
    body = request("GET", "/__gate/login.php")[2]
    check("sign-in page in French", (True, True), ('<html lang="fr">' in body, "Se connecter avec une clé d’accès" in body))
    check("gate.js texts handed over in French", True, "En attente de votre clé d’accès" in body.replace("&quot;", '"'))
    status, _, data = request("POST", "/__gate/api.php?action=enroll-options", {"Content-Type": "application/json", "Origin": ORIGIN},
                              json.dumps({"token": "nope"}))
    check("API message in French", (403, "Ce lien a déjà servi ou a expiré. Demandez-en un nouveau."), (status, json.loads(data)["error"]))


def lost_device():
    print("=== lost device: one passkey removed, then everything reset")
    out = php("php", GATE, "passkey:remove", "alice", "1", f"--data={DATA}")
    check("passkey removed by number", True, out.startswith("Passkey 1 (bench laptop) of alice removed"))
    check("no passkey left", True, "passkeys: 0  fallback: yes" in php("php", GATE, "user:list", f"--data={DATA}"))
    out = php("php", GATE, "user:reset", "alice", f"--data={DATA}")
    check("reset prints a new enrollment link", True, "#token=" in out)
    check("backup method gone, enrollment pending", True,
          "passkeys: 0  fallback: no  (enrollment pending)" in php("php", GATE, "user:list", f"--data={DATA}"))


def main():
    enroll_path = setup()
    check_locks_from_outside()
    cookie = browser_flows(enroll_path)
    lock2_alone(cookie)
    command_line(cookie)
    tokens()
    cron_and_doctor()
    french()
    rate_limits()
    lost_device()
    print()
    if failures:
        print(f"{len(failures)} check(s) FAILED: " + ", ".join(failures))
        sys.exit(1)
    print("All checks passed.")


if __name__ == "__main__":
    main()
