#!/usr/bin/env bash
# Checks the proof of concept from outside, with curl only:
#   bash poc/check.sh <base URL> <sign-in key>      e.g. bash poc/check.sh http://localhost:8080 0123…
# Without a session: everything closed except /.well-known/ and /__gate/; /prepend-test/ refused by PHP alone.
# With a session: everything open, and the prepend script ran on every PHP file (X-Gate-Prepend header).
set -uo pipefail
BASE="${1:?usage: check.sh <base URL> <sign-in key>}"
KEY="${2:?usage: check.sh <base URL> <sign-in key>}"
JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT
fail=0

check() {  # label, expected, actual
  if [ "$2" = "$3" ]; then echo "  ok  $1"; else echo "  FAIL  $1: expected '$2', got '$3'"; fail=1; fi
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
where() { curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$@"; }
prepended() { curl -s -D - -o /dev/null "$@" | tr -d '\r' | grep -ci '^x-gate-prepend: 1'; }

LOGIN="$BASE/__gate/login.php"
echo "=== without a session"
check "/.well-known/ open" 200 "$(code "$BASE/.well-known/acme-challenge/test.txt")"
check "login page open" 200 "$(code "$LOGIN")"
check "home → login" "302 $LOGIN" "$(where "$BASE/")"
check "static file → login" "302 $LOGIN" "$(where "$BASE/assets/style.css")"
check "PHP file called directly → login" "302 $LOGIN" "$(where "$BASE/plugin/direct.php")"
check ".user.ini refused" 403 "$(code "$BASE/.user.ini")"
check "prepend alone refuses /prepend-test/" "403 blocked-by-prepend" \
  "$(code "$BASE/prepend-test/") $(curl -s "$BASE/prepend-test/")"
FAKE="$(printf 'a%.0s' {1..64})"
check "unknown session id → login" "302 $LOGIN" "$(where -b "gate_poc=$FAKE" "$BASE/assets/style.css")"
check "path in cookie → login" "302 $LOGIN" "$(where -b "gate_poc=../../config.php" "$BASE/assets/style.css")"
check "wrong key refused" 403 "$(code -X POST -d "key=wrong" "$LOGIN")"

echo "=== with a session"
check "sign in" 303 "$(code -c "$JAR" -X POST -d "key=$KEY" "$LOGIN")"
SESSION="$(awk '$6 == "gate_poc" {print $7}' "$JAR")"
check "session cookie received" 64 "${#SESSION}"
check "home" 200 "$(code -b "$JAR" "$BASE/")"
check "static file" 200 "$(code -b "$JAR" "$BASE/assets/style.css")"
check "PHP file called directly" 200 "$(code -b "$JAR" "$BASE/plugin/direct.php")"
check "/prepend-test/" 200 "$(code -b "$JAR" "$BASE/prepend-test/")"
check "prepend ran on the home page" 1 "$(prepended -b "$JAR" "$BASE/")"
check "prepend ran on a PHP file called directly" 1 "$(prepended -b "$JAR" "$BASE/plugin/direct.php")"
check ".user.ini still refused" 403 "$(code -b "$JAR" "$BASE/.user.ini")"

echo "=== after signing out"
check "sign out" 303 "$(code -b "$JAR" -c "$JAR" -X POST -d "logout=1" "$LOGIN")"
check "static file → login (old id)" "302 $LOGIN" "$(where -b "gate_poc=$SESSION" "$BASE/assets/style.css")"

echo
[ $fail -eq 0 ] && echo "All checks passed." || { echo "Some checks FAILED."; exit 1; }
