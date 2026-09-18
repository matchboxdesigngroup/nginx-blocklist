#!/usr/bin/env bash
# Integration tests: drive a private, unprivileged nginx through the real
# code paths -- setup, add, remove, prune, defer/apply, rollback -- and assert
# on what the running server actually does, not just on what was written.
#
# Needs nginx on PATH. No root, no changes to the system's nginx.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOL="$ROOT/nginx-blocklist"
PORT="${PORT:-18081}"
D="$(mktemp -d "${TMPDIR:-/tmp}/nginx-blocklist-it.XXXXXX")"

pass=0; fail=0
ok()   { pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3', got '$2'"; fi; }

cleanup() {
    nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log" -s quit 2>/dev/null
    sleep 0.3
    [ -f "$D/nginx.pid" ] && kill "$(cat "$D/nginx.pid")" 2>/dev/null
    rm -rf "$D"
}
trap cleanup EXIT

command -v nginx >/dev/null 2>&1 || { echo "nginx not found; skipping"; exit 0; }

mkdir -p "$D/conf.d" "$D/snippets" "$D/state" "$D/sites-available" "$D/sites-enabled"

# nginx.conf deliberately has no conf.d include and no enforcement snippet:
# `setup` has to add both, which is the thing worth testing.
cat > "$D/nginx.conf" <<EOF
pid $D/nginx.pid;
error_log $D/error.log info;
events { worker_connections 64; }
http {
    access_log $D/access.log;
    client_body_temp_path $D/cbt; proxy_temp_path $D/pt; fastcgi_temp_path $D/ft;
    uwsgi_temp_path $D/ut; scgi_temp_path $D/st;
    server {
        listen 127.0.0.1:$PORT;
        location / { return 200 "hello\n"; }
    }
    include $D/sites-enabled/*;
}
EOF

export NGINX_BLOCKLIST_CONF="$D/conf.d/blocklist.conf"
export NGINX_BLOCKLIST_ENTRIES="$D/blocked_ips.conf"
export NGINX_BLOCKLIST_SNIPPET="$D/snippets/blocklist.conf"
export NGINX_BLOCKLIST_STATE_DIR="$D/state"
export NGINX_BLOCKLIST_ACCESS_LOG="$D/access.log"
export NGINX_BLOCKLIST_NGINX_ARGS="-c $D/nginx.conf -p $D -e $D/error.log"
export NGINX_BLOCKLIST_SKIP_ROOT_CHECK=1
export NGINX_BLOCKLIST_NEVER_BLOCK="$D/never-block"
export NGINX_BLOCKLIST_RELOAD_INTERVAL=0

run() { "$TOOL" "$@"; }
body() { curl -sS -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/" 2>/dev/null; }

nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log" || { echo "could not start nginx"; exit 1; }
sleep 0.5

printf '\n-- setup --\n'
run --quiet setup --enforce >/dev/null 2>&1
check "setup exits 0" "$?" "0"
[ -f "$D/blocked_ips.conf" ] && ok "entries file created" || bad "entries file created"
grep -q 'geo \$bad_client' "$D/conf.d/blocklist.conf" && ok "geo wrapper written" || bad "geo wrapper written"
grep -q 'return 444' "$D/snippets/blocklist.conf" && ok "snippet written" || bad "snippet written"
grep -q "include $D/conf.d/\*.conf;" "$D/nginx.conf" && ok "conf.d include added" || bad "conf.d include added"
grep -q "include $D/snippets/blocklist.conf;" "$D/nginx.conf" && ok "enforcement include added" || bad "enforcement include added"
run --quiet setup --enforce >/dev/null 2>&1 && ok "setup is idempotent" || bad "setup is idempotent"

nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log" -s reload; sleep 0.5
check "not blocked before add" "$(body)" "200"

printf '\n-- add / remove --\n'
# --force: the guard refuses loopback, and loopback is this test's own client.
# That refusal is asserted below under "safety guards".
run --quiet --force add 127.0.0.1 --reason "integration test" --source tests >/dev/null 2>&1
check "add exits 0" "$?" "0"
sleep 0.5
check "blocked after add" "$(body)" "000"
grep -q '^127.0.0.1/32 *1;' "$D/blocked_ips.conf" && ok "entry rendered as CIDR" || bad "entry rendered as CIDR"
grep -q 'reason=integration test' "$D/blocked_ips.conf" && ok "reason kept as comment" || bad "reason kept as comment"
grep -q ' 444 ' "$D/access.log" && ok "logged as 444" || bad "logged as 444"

run --json test 127.0.0.1 2>/dev/null | grep -q '"blocked": true' && ok "test reports blocked" || bad "test reports blocked"
run --json test 8.8.8.8 2>/dev/null | grep -q '"blocked": false' && ok "test reports not blocked" || bad "test reports not blocked"

run --quiet --force add 127.0.0.1 >/dev/null 2>&1
check "re-add is a no-op" "$?" "0"

run --quiet remove 127.0.0.1 >/dev/null 2>&1; sleep 0.5
check "unblocked after remove" "$(body)" "200"
run --quiet remove 9.9.9.9 >/dev/null 2>&1
check "remove of absent entry exits 0" "$?" "0"

printf '\n-- safety guards --\n'
run add 127.0.0.1 >/dev/null 2>&1
check "refuses loopback" "$?" "1"
run add 198.51.0.0/16 >/dev/null 2>&1
check "refuses a broad prefix" "$?" "1"
echo "203.0.113.7" > "$D/never-block"
run add 203.0.113.7 >/dev/null 2>&1
check "refuses a never-block entry" "$?" "1"
run --quiet --force add 203.0.113.7 >/dev/null 2>&1
check "--force overrides the guard" "$?" "0"
run --quiet remove 203.0.113.7 >/dev/null 2>&1
: > "$D/never-block"

run add not-an-ip >/dev/null 2>&1
check "rejects a malformed address" "$?" "1"

printf '\n-- ttl, prune, flush --\n'
run --quiet add 198.51.100.5 --ttl 1s >/dev/null 2>&1
run --json list 2>/dev/null | grep -q '198.51.100.5/32' && ok "ttl entry listed" || bad "ttl entry listed"
sleep 1.2
run --json list --expired 2>/dev/null | grep -q '"expired": true' && ok "expiry detected" || bad "expiry detected"
run --quiet prune >/dev/null 2>&1
run --json list 2>/dev/null | grep -q '198.51.100.5' && bad "prune removes expired" || ok "prune removes expired"

run --quiet add 198.51.100.1 198.51.100.2 >/dev/null 2>&1
check "bulk add exits 0" "$?" "0"
run flush >/dev/null 2>&1
check "flush needs --yes" "$?" "1"
run --quiet flush --yes >/dev/null 2>&1
check "flush --yes exits 0" "$?" "0"
[ -f "$D/blocked_ips.conf" ] && ok "flush leaves the file in place" || bad "flush leaves the file in place"
nginx -t -c "$D/nginx.conf" -p "$D" -e "$D/error.log" >/dev/null 2>&1
check "nginx -t passes on an empty list" "$?" "0"

printf '\n-- defer / apply --\n'
run --quiet --defer add 198.51.100.9 >/dev/null 2>&1
check "deferred add exits 0" "$?" "0"
grep -q '198.51.100.9' "$D/blocked_ips.conf" && ok "defer writes the file" || bad "defer writes the file"
run --json status 2>/dev/null | grep -q '"pending_reload": true' && ok "defer marks pending" || bad "defer marks pending"
run --quiet apply >/dev/null 2>&1
check "apply exits 0" "$?" "0"
run --json status 2>/dev/null | grep -q '"pending_reload": false' && ok "apply clears pending" || bad "apply clears pending"
run --quiet apply >/dev/null 2>&1 && run --json apply 2>/dev/null | grep -q '"reason": "nothing pending"' \
    && ok "apply is a no-op when nothing is pending" || bad "apply is a no-op when nothing is pending"

printf '\n-- rollback --\n'
cp "$D/blocked_ips.conf" "$D/entries.before"
cat > "$D/conf.d/zz-broken.conf" <<'EOF'
this is not valid nginx config
EOF
run --quiet add 198.51.100.77 >/dev/null 2>&1
check "add fails when the tree is broken" "$?" "2"
diff -q "$D/entries.before" "$D/blocked_ips.conf" >/dev/null \
    && ok "entries file rolled back" || bad "entries file rolled back"
rm -f "$D/conf.d/zz-broken.conf"

printf '\n-- state recovery --\n'
rm -f "$D/state/state.json"
run --json status 2>/dev/null | grep -q '"state_recovered": true' \
    && ok "missing state is recovered" || bad "missing state is recovered"
run --json list 2>/dev/null | grep -q '198.51.100.9' \
    && ok "entries recovered from the config file" || bad "entries recovered from the config file"

printf '\n-- dry run --\n'
cp "$D/blocked_ips.conf" "$D/entries.dry"
run --dry-run add 198.51.100.44 >/dev/null 2>&1
check "dry-run exits 0" "$?" "0"
diff -q "$D/entries.dry" "$D/blocked_ips.conf" >/dev/null \
    && ok "dry-run changes nothing" || bad "dry-run changes nothing"

printf '\n-- check --\n'
run check >/dev/null 2>&1
rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] && ok "check runs and reports" || bad "check runs and reports"
out=$(run --json check 2>/dev/null || true)
grep -q '"enforcement"' <<< "$out" && ok "check reports enforcement" || bad "check reports enforcement"

printf '\n-- a vhost added after setup ran --\n'
# Debian/Ubuntu layout: the enabled site is a symlink into sites-available.
cat > "$D/sites-available/late.example" <<EOF
server {
    listen 127.0.0.1:$((PORT+1));
    location / { return 200 "late\n"; }
}
EOF
ln -s "$D/sites-available/late.example" "$D/sites-enabled/late.example"
nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log" -s reload; sleep 0.5

# `check` exits 2 when it finds a problem and `set -o pipefail` would carry
# that into the pipeline's status, so capture the output before grepping it.
out=$(run --json check 2>/dev/null || true)
grep -q '"status": "fail"' <<< "$out" \
    && ok "check fails on an unenforced vhost" || bad "check fails on an unenforced vhost"
grep -q 'late.example' <<< "$out" \
    && ok "check names the unenforced vhost" || bad "check names the unenforced vhost"

run --quiet setup --enforce >/dev/null 2>&1
check "re-running setup --enforce exits 0" "$?" "0"
[ -L "$D/sites-enabled/late.example" ] \
    && ok "the sites-enabled symlink survives" || bad "the sites-enabled symlink survives"
grep -q "include $D/snippets/blocklist.conf;" "$D/sites-available/late.example" \
    && ok "the real file in sites-available is edited" || bad "the real file in sites-available is edited"
nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log" -s reload; sleep 0.5
out=$(run --json check 2>/dev/null || true)
grep -q '"server_blocks_uncovered": \[\]' <<< "$out" \
    && ok "no server block is left uncovered" || bad "no server block is left uncovered"

# the late vhost must now actually block
run --quiet --force add 127.0.0.1 >/dev/null 2>&1; sleep 0.5
late=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$((PORT+1))/" 2>/dev/null)
check "the late vhost serves 444 too" "$late" "000"
run --quiet remove 127.0.0.1 >/dev/null 2>&1

printf '\n-- --only scoping --\n'
cat > "$D/sites-available/other.example" <<EOF
server {
    listen 127.0.0.1:$((PORT+2));
    location / { return 200 "other\n"; }
}
EOF
ln -s "$D/sites-available/other.example" "$D/sites-enabled/other.example"
nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log" -s reload; sleep 0.5
run --quiet setup --enforce --only "$D/sites-enabled/nope*" >/dev/null 2>&1
grep -q 'blocklist.conf' "$D/sites-available/other.example" \
    && bad "--only excludes non-matching files" || ok "--only excludes non-matching files"
run --quiet setup --enforce --only "$D/sites-enabled/other*" >/dev/null 2>&1
grep -q 'blocklist.conf' "$D/sites-available/other.example" \
    && ok "--only includes matching files" || bad "--only includes matching files"

printf '\n-- a relative conf.d include is not duplicated --\n'
# Regression: nginx resolves `include conf.d/*.conf;` against its prefix, so it
# is the same directive as the absolute spelling. Adding a second include makes
# every file in conf.d parse twice, which surfaces as a "directive is
# duplicate" [emerg] from whatever unrelated file declares a once-only
# directive -- real_ip_header, in the case this was found on.
(
    R="$D/rel"
    mkdir -p "$R/conf.d" "$R/snippets" "$R/state"
    cat > "$R/conf.d/cloudflare-real-ip.conf" <<'CFEOF'
set_real_ip_from 173.245.48.0/20;
real_ip_header CF-Connecting-IP;
CFEOF
    cat > "$R/nginx.conf" <<EOF
pid $R/nginx.pid;
error_log $R/error.log info;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path $R/cbt; proxy_temp_path $R/pt; fastcgi_temp_path $R/ft;
    uwsgi_temp_path $R/ut; scgi_temp_path $R/st;
    include conf.d/*.conf;
    server { server_name rel.invalid; location / { return 200 "hi\n"; } }
}
EOF
    export NGINX_BLOCKLIST_CONF="$R/conf.d/blocklist.conf"
    export NGINX_BLOCKLIST_ENTRIES="$R/blocked_ips.conf"
    export NGINX_BLOCKLIST_SNIPPET="$R/snippets/blocklist.conf"
    export NGINX_BLOCKLIST_STATE_DIR="$R/state"
    export NGINX_BLOCKLIST_NGINX_ARGS="-c $R/nginx.conf -p $R -e $R/error.log"

    "$TOOL" --quiet setup --enforce >/dev/null 2>&1
    rc=$?
    # setup does not reload, so no running nginx is needed here.
    includes=$(grep -c "include conf.d/\*.conf;" "$R/nginx.conf")
    nginx -t -c "$R/nginx.conf" -p "$R" -e "$R/error.log" >/dev/null 2>&1
    tested=$?
    printf '%s %s %s\n' "$rc" "$includes" "$tested" > "$D/rel.result"
)
read -r rel_rc rel_includes rel_test < "$D/rel.result"
check "setup succeeds with a relative conf.d include" "$rel_rc" "0"
check "the relative include is not duplicated" "$rel_includes" "1"
check "nginx -t still passes afterwards" "$rel_test" "0"

printf '\n-- result --\n'
printf 'passed: %d  failed: %d\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
