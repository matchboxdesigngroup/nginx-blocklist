#!/usr/bin/env bash
# Tests for contrib/wazuh/nginx-blocklist-ar.sh: the JSON and argv entry
# points, the srcip guard, TTL override via extra_args, the check_keys
# handshake, and the exit-code/logging contract.
#
# Drives a private, unprivileged nginx. No root, no Wazuh, no changes to the
# system's nginx.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AR="$ROOT/contrib/wazuh/nginx-blocklist-ar.sh"
PORT="${PORT:-18083}"
D="$(mktemp -d "${TMPDIR:-/tmp}/nginx-blocklist-ar.XXXXXX")"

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

mkdir -p "$D/conf.d" "$D/snippets" "$D/state"
cat > "$D/nginx.conf" <<EOF
pid $D/nginx.pid;
error_log $D/error.log info;
events { worker_connections 64; }
http {
    access_log $D/access.log;
    client_body_temp_path $D/cbt; proxy_temp_path $D/pt; fastcgi_temp_path $D/ft;
    uwsgi_temp_path $D/ut; scgi_temp_path $D/st;
    server { listen 127.0.0.1:$PORT; location / { return 200 "hello\n"; } }
}
EOF

export NGINX_BLOCKLIST_CONF="$D/conf.d/blocklist.conf"
export NGINX_BLOCKLIST_ENTRIES="$D/blocked_ips.conf"
export NGINX_BLOCKLIST_SNIPPET="$D/snippets/blocklist.conf"
export NGINX_BLOCKLIST_STATE_DIR="$D/state"
export NGINX_BLOCKLIST_ACCESS_LOG="$D/access.log"
export NGINX_BLOCKLIST_NGINX_ARGS="-c $D/nginx.conf -p $D -e $D/error.log"
export NGINX_BLOCKLIST_SKIP_ROOT_CHECK=1
export NGINX_BLOCKLIST_RELOAD_INTERVAL=0
export NGINX_BLOCKLIST_BIN="$ROOT/nginx-blocklist"
export AR_LOG="$D/active-responses.log"
export AR_LOCK="$D/ar.lock"

nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log" || { echo "could not start nginx"; exit 1; }
sleep 0.5
"$NGINX_BLOCKLIST_BIN" --quiet setup --enforce >/dev/null 2>&1 || { echo "setup failed"; exit 1; }
nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log" -s reload; sleep 0.5

alert() {
    # $1 = command, $2 = srcip, $3 = optional extra_args JSON array body
    printf '{"version":1,"origin":{"name":"node01","module":"wazuh-execd"},"command":"%s","parameters":{"extra_args":[%s],"alert":{"rule":{"id":"31151","description":"Multiple 400 errors"},"data":{"srcip":"%s"}}}}\n' \
        "$1" "${3:-}" "$2"
}
blocked() { "$NGINX_BLOCKLIST_BIN" --json test "$1" 2>/dev/null | grep -q '"blocked": true'; }
logged()  { grep -q "$1" "$AR_LOG"; }

printf '\n-- JSON on stdin --\n'
# AR_HANDSHAKE=0: execd is not on the other end of this pipe to answer.
AR_HANDSHAKE=0 alert add 198.51.100.23 | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
check "add via JSON exits 0" "$?" "0"
blocked 198.51.100.23 && ok "address is blocked" || bad "address is blocked"
logged "OK command=add srcip=198.51.100.23" && ok "add is logged" || bad "add is logged"
grep -q 'source=wazuh' "$D/blocked_ips.conf" && ok "source recorded" || bad "source recorded"
grep -q 'reason=rule 31151' "$D/blocked_ips.conf" && ok "rule recorded as reason" || bad "rule recorded as reason"
grep -q 'expires=' "$D/blocked_ips.conf" && ok "default ttl applied" || bad "default ttl applied"

alert delete 198.51.100.23 | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
check "delete via JSON exits 0" "$?" "0"
blocked 198.51.100.23 && bad "address is unblocked" || ok "address is unblocked"
logged "OK command=delete srcip=198.51.100.23" && ok "delete is logged" || bad "delete is logged"

printf '\n-- argv fallback --\n'
AR_HANDSHAKE=0 "$AR" add - 198.51.100.24 </dev/null >/dev/null 2>&1
check "add via argv exits 0" "$?" "0"
blocked 198.51.100.24 && ok "argv add blocks" || bad "argv add blocks"
AR_HANDSHAKE=0 "$AR" delete - 198.51.100.24 </dev/null >/dev/null 2>&1
blocked 198.51.100.24 && bad "argv delete unblocks" || ok "argv delete unblocks"

printf '\n-- extra_args ttl override --\n'
alert add 198.51.100.25 '"2h"' | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
logged "ttl=2h" && ok "extra_args overrides the ttl" || bad "extra_args overrides the ttl"
"$NGINX_BLOCKLIST_BIN" --quiet remove 198.51.100.25 >/dev/null 2>&1

printf '\n-- bad input --\n'
alert add "" | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
check "empty srcip exits 1" "$?" "1"
logged "carried no srcip" && ok "empty srcip is logged" || bad "empty srcip is logged"

alert add "not-an-ip" | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
check "malformed srcip exits 1" "$?" "1"

printf 'not json\n' | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
check "unparseable stdin exits 1" "$?" "1"

printf '\n-- safety guard is not bypassed --\n'
alert add 127.0.0.1 | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
check "loopback is refused" "$?" "1"
blocked 127.0.0.1 && bad "loopback stays unblocked" || ok "loopback stays unblocked"
logged "REFUSED" && ok "refusal is logged distinctly" || bad "refusal is logged distinctly"

printf '\n-- check_keys handshake --\n'
# execd replies "abort": the address is genuinely blocked, so we skip.
"$NGINX_BLOCKLIST_BIN" --quiet add 198.51.100.26 >/dev/null 2>&1
out=$( { alert add 198.51.100.26; printf '{"version":1,"command":"abort"}\n'; } | "$AR" 2>&1 )
check "abort on an already-blocked address exits 0" "$?" "0"
logged "SKIP command=add srcip=198.51.100.26" && ok "skip is logged" || bad "skip is logged"
printf '%s' "$out" | grep -q 'check_keys' && ok "handshake is sent" || bad "handshake is sent"
printf '%s' "$out" | grep -q 'nginx-blocklist-198.51.100.26' && ok "key carries the srcip" || bad "key carries the srcip"

# execd replies "abort" but the address is NOT blocked: execd is stale, so we
# apply anyway rather than leaving the address unprotected.
"$NGINX_BLOCKLIST_BIN" --quiet remove 198.51.100.26 >/dev/null 2>&1
{ alert add 198.51.100.26; printf '{"version":1,"command":"abort"}\n'; } | "$AR" >/dev/null 2>&1
check "stale abort still applies" "$?" "0"
blocked 198.51.100.26 && ok "override blocks the address" || bad "override blocks the address"
logged "OVERRIDE" && ok "override is logged" || bad "override is logged"

printf '\n-- IPv6 widening --\n'
"$NGINX_BLOCKLIST_BIN" --quiet flush --yes >/dev/null 2>&1
alert add 2001:db8:1e4:621::2d4:c6 | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
check "v6 add exits 0" "$?" "0"
grep -q '^2001:db8:1e4:621::/64 ' "$D/blocked_ips.conf" && ok "v6 srcip is blocked as its /64" || bad "v6 srcip is blocked as its /64"
blocked 2001:db8:1e4:621::22d:e7 && ok "a neighbour in the /64 is blocked" || bad "a neighbour in the /64 is blocked"
blocked 2001:db8:1e4:622::1 && bad "the next /64 is not blocked" || ok "the next /64 is not blocked"
logged "target=2001:db8:1e4:621::/64" && ok "target is logged" || bad "target is logged"
grep -q 'srcip 2001:db8:1e4:621::2d4:c6' "$D/blocked_ips.conf" && ok "original srcip kept in the reason" || bad "original srcip kept in the reason"

out=$( { alert add 2001:db8:1e4:621::22d:e7; printf '{"version":1,"command":"abort"}\n'; } | "$AR" 2>&1 )
printf '%s' "$out" | grep -q 'nginx-blocklist-2001:db8:1e4:621::/64' && ok "handshake key is the /64" || bad "handshake key is the /64"
logged "SKIP command=add srcip=2001:db8:1e4:621::22d:e7" && ok "neighbour add is skipped as already blocked" || bad "neighbour add is skipped as already blocked"

alert delete 2001:db8:1e4:621::2d4:c6 | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
check "v6 delete exits 0" "$?" "0"
blocked 2001:db8:1e4:621::22d:e7 && bad "v6 delete lifts the /64" || ok "v6 delete lifts the /64"

# A /128 written by the previous version must still be lifted by its delete.
"$NGINX_BLOCKLIST_BIN" --quiet add 2001:db8:1e4:621::2d4:c6 >/dev/null 2>&1
alert delete 2001:db8:1e4:621::2d4:c6 | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
blocked 2001:db8:1e4:621::2d4:c6 && bad "delete lifts a legacy /128" || ok "delete lifts a legacy /128"

alert add 2001:db8:1e4:621::2d4:c6 | AR_V6_PREFIX=128 AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
blocked 2001:db8:1e4:621::22d:e7 && bad "AR_V6_PREFIX=128 blocks only the address" || ok "AR_V6_PREFIX=128 blocks only the address"
blocked 2001:db8:1e4:621::2d4:c6 && ok "AR_V6_PREFIX=128 still blocks the srcip" || bad "AR_V6_PREFIX=128 still blocks the srcip"
"$NGINX_BLOCKLIST_BIN" --quiet flush --yes >/dev/null 2>&1

alert add 2001:db8:1e4:621::1 | AR_V6_PREFIX=32 AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
check "a prefix broader than /48 is refused" "$?" "1"
blocked 2001:db8:1e4:621::1 && bad "nothing blocked on a bad prefix" || ok "nothing blocked on a bad prefix"

alert add 198.51.100.40 | AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
grep -q '^198.51.100.40/32 ' "$D/blocked_ips.conf" && ok "v4 stays a single address by default" || bad "v4 stays a single address by default"
"$NGINX_BLOCKLIST_BIN" --quiet flush --yes >/dev/null 2>&1

printf '\n-- defer --\n'
"$NGINX_BLOCKLIST_BIN" --quiet flush --yes >/dev/null 2>&1
alert add 198.51.100.30 | AR_DEFER=1 AR_HANDSHAKE=0 "$AR" >/dev/null 2>&1
check "deferred add exits 0" "$?" "0"
"$NGINX_BLOCKLIST_BIN" --json status 2>/dev/null | grep -q '"pending_reload": true' \
    && ok "defer leaves the change pending" || bad "defer leaves the change pending"
logged "staged; waiting for apply" && ok "defer is logged as staged" || bad "defer is logged as staged"
"$NGINX_BLOCKLIST_BIN" --quiet apply >/dev/null 2>&1
"$NGINX_BLOCKLIST_BIN" --json status 2>/dev/null | grep -q '"pending_reload": false' \
    && ok "apply makes it live" || bad "apply makes it live"

printf '\n-- result --\n'
printf 'passed: %d  failed: %d\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
