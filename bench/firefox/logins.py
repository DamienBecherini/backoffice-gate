"""What Firefox's password manager does on the gate's sign-in page when two logins are saved for the site: the back
office's (« alice ») and the gate's backup password (« alice (gate) »). See bench/README.md.

Usage, bench up and bench/firefox/start.sh done:  python bench/firefox/logins.py [url of the sign-in page]
"""
import sys
import time
from urllib.parse import urlsplit

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys

URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8081/__gate/login.php"
ORIGIN = "{0.scheme}://{0.netloc}".format(urlsplit(URL))

options = webdriver.FirefoxOptions()
# geckodriver turns the password manager off for automation: back to what a person's Firefox has.
for pref, value in {"signon.rememberSignons": True, "signon.autofillForms": True}.items():
    options.set_preference(pref, value)
driver = webdriver.Remote("http://127.0.0.1:4446", options=options)
driver.command_executor._commands["MOZ_CONTEXT"] = ("POST", "/session/$sessionId/moz/context")

SAVE = """
const [origin, user, pass, done] = arguments;
try {
  const login = Cc["@mozilla.org/login-manager/loginInfo;1"].createInstance(Ci.nsILoginInfo);
  login.init(origin, origin, null, user, pass, "", "");
  Services.logins.addLoginAsync(login).then(() => done("saved"), (e) => done("refused: " + e));
} catch (e) { done("error: " + e); }
"""
OFFERED = """
const popup = window.document.getElementById("PopupAutoComplete");
if (!popup || popup.state !== "open") return 0;
return [...popup.richlistbox.children].filter((i) => !i.collapsed && i.getAttribute("originaltype") === "loginWithOrigin").length;
"""
FIELDS = """
const form = document.getElementById('fallback-login');
return [form.elements.user.value, form.elements.password.value];
"""
failures = 0


def privileged(script, *args, wait=False):
    """Run a script in Firefox's own context (its login store, its suggestion list), then come back to the page."""
    driver.execute("MOZ_CONTEXT", {"context": "chrome"})
    try:
        return driver.execute_async_script(script, *args) if wait else driver.execute_script(script, *args)
    finally:
        driver.execute("MOZ_CONTEXT", {"context": "content"})


def check(label, expected, actual):
    global failures
    ok = expected == actual
    failures += not ok
    print(("  ok  " if ok else "  FAIL") + f" {label}" + ("" if ok else f": expected {expected!r}, got {actual!r}"))


def form():
    driver.get(URL)
    time.sleep(1)
    driver.find_element(By.CSS_SELECTOR, "details:has(#fallback-login) > summary").click()
    return driver.find_element(By.CSS_SELECTOR, "#fallback-login input[name=user]")


try:
    print("Firefox", driver.capabilities.get("browserVersion"), "on", URL)
    driver.get(URL)
    before, after = driver.execute_script("return document.body.dataset.manager").split(":name")
    gate_name = f"{before}alice{after}"
    for user, password in (("alice", "BACK-OFFICE"), (gate_name, "GATE")):
        check(f"login saved in Firefox: {user}", "saved", privileged(SAVE, ORIGIN, user, password, wait=True))

    name = form()
    name.click()
    time.sleep(1)
    check("a click in the name field: Firefox lists both logins", 2, privileged(OFFERED))
    name.send_keys(Keys.ESCAPE, "alice", Keys.TAB)
    time.sleep(1)
    check("name typed, field left: the name takes its suffix and Firefox fills the gate's password",
          [gate_name, "GATE"], driver.execute_script(FIELDS))

    name = form()
    name.click()
    time.sleep(1)
    name.send_keys(Keys.ARROW_DOWN, Keys.ARROW_DOWN, Keys.ENTER)
    time.sleep(1)
    check("the gate's login taken from the list: name and password filled", [gate_name, "GATE"], driver.execute_script(FIELDS))
finally:
    driver.quit()
print("\nAll checks passed." if not failures else f"\n{failures} check(s) failed.")
sys.exit(1 if failures else 0)
