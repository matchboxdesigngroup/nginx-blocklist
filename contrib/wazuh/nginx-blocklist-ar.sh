#!/usr/bin/env bash
# Wazuh active response: block and unblock a source address in nginx.
#
# `add` blocks the alert's srcip (served 444), `delete` unblocks it. With
# <timeout_allowed>yes</timeout_allowed> Wazuh calls `delete` itself once
# <timeout> expires.
#
# Install on the agent that runs nginx:
#   sudo install -o root -g wazuh -m 750 nginx-blocklist-ar.sh \
#       /var/ossec/active-response/bin/nginx-blocklist-ar.sh
#
# ossec.conf (manager):
#   <command>
#     <name>nginx-blocklist</name>
#     <executable>nginx-blocklist-ar.sh</executable>
#     <timeout_allowed>yes</timeout_allowed>
#   </command>
#
#   <active-response>
#     <command>nginx-blocklist</command>
#     <location>local</location>
#     <rules_id>31151,31153,31516</rules_id>
#     <timeout>1800</timeout>
#   </active-response>
#
# Configuration, via /etc/default/nginx-blocklist-ar or the environment:
#   AR_TTL        expiry written into the block   (default: 24h)
#   AR_DEFER      1 to stage the change without reloading nginx (default: 0)
#   AR_LOCK_WAIT  seconds to wait on a concurrent run (default: 30)
#   AR_KEY_PREFIX check_keys handshake key prefix (default: nginx-blocklist)
#   AR_HANDSHAKE  1 to perform the stateful handshake, 0 to skip (default: 1)
#   NGINX_BLOCKLIST_BIN, AR_LOG, AR_LOCK
#
# AR_TTL is a backstop, not the primary expiry: Wazuh's <timeout> is. It exists
# because a missed `delete` -- agent restart, manager failover, a dropped queue
# -- would otherwise leave the address blocked forever. Set it comfortably
# longer than <timeout> and run the prune timer from contrib/systemd.
#
# AR_DEFER=1 is the right setting for a noisy estate: each `add` then writes the
# list and returns without reloading, and the apply timer from contrib/systemd
# turns a storm of alerts into one reload. The cost is that a block is not live
# until the next apply, so leave it at 0 if you need blocks to bite instantly.
#
# bash, not POSIX sh -- the sibling nginx-ratelimit-ar.sh is sh for agents
# without bash. If yours is one of those, `read -r -t` and `[[` are the only
# things to replace here.

set -uo pipefail

# shellcheck source=/dev/null
[ -r /etc/default/nginx-blocklist-ar ] && . /etc/default/nginx-blocklist-ar

AR_TTL="${AR_TTL:-24h}"
AR_DEFER="${AR_DEFER:-0}"
AR_LOG="${AR_LOG:-/var/ossec/logs/active-responses.log}"
AR_LOCK="${AR_LOCK:-/var/run/nginx-blocklist-ar.lock}"
# How long to wait for a concurrent invocation to finish before giving up.
# Keep it well under the manager's active-response timeout.
AR_LOCK_WAIT="${AR_LOCK_WAIT:-30}"
# The stateful check_keys handshake. Unlike the rate-limit responder, whose
# action is global, this one is per-source -- so the key carries the address,
# the way firewall-drop does.
AR_KEY_PREFIX="${AR_KEY_PREFIX:-nginx-blocklist}"
AR_HANDSHAKE="${AR_HANDSHAKE:-1}"
NGINX_BLOCKLIST_BIN="${NGINX_BLOCKLIST_BIN:-/usr/local/sbin/nginx-blocklist}"

PROG="nginx-blocklist-ar"

log() {
    # Wazuh tails this file; one line per event, timestamped like its own scripts.
    printf '%s %s: %s\n' "$(date '+%Y/%m/%d %H:%M:%S')" "$PROG" "$*" >> "$AR_LOG" 2>/dev/null
}

die() {
    log "ERROR $*"
    exit 1
}

json_get() {
    # $1 = json text, $2.. = key path. Prints the value or nothing.
    printf '%s' "$1" | python3 -c '
import json, sys
try:
    node = json.load(sys.stdin)
except Exception:
    sys.exit(0)
for key in sys.argv[1:]:
    if not isinstance(node, dict):
        sys.exit(0)
    node = node.get(key)
    if node is None:
        sys.exit(0)
print(node if not isinstance(node, (list, dict)) else " ".join(map(str, node)))
' "${@:2}" 2>/dev/null
}

check_keys() {
    # Stateful handshake: announce our key, then honour execd's verdict.
    # Returns 0 to proceed, 1 if execd says this response is already active.
    printf '{"version":1,"origin":{"name":"%s","module":"active-response"},"command":"check_keys","parameters":{"keys":["%s"]}}\n' \
        "$PROG" "$1"

    local reply=""
    read -r -t 10 reply
    if [ -z "$reply" ]; then
        # Older execd, or a manual invocation. Proceeding is the safe default:
        # the worst case is a redundant add, which nginx-blocklist no-ops.
        log "handshake: no reply from execd, proceeding"
        return 0
    fi
    [ "$(json_get "$reply" command)" = "abort" ] && return 1
    return 0
}

# --------------------------------------------------------------------------
# Work out what we were asked to do.
#
# Wazuh 4.x sends a JSON object on stdin. Older agents (and a manual test) pass
# positional arguments, $1 being add|delete and $3 the source address.
# --------------------------------------------------------------------------
COMMAND=""
SRCIP=""
RULE=""
DESC=""
EXTRA=""
STDIN_MODE=0

if [ $# -gt 0 ] && { [ "$1" = "add" ] || [ "$1" = "delete" ]; }; then
    COMMAND="$1"
    SRCIP="${3:-}"
else
    # Read exactly one line. `cat` would block until EOF, and for a stateful
    # response execd holds the pipe open waiting for our handshake -- slurping
    # stdin stalls every invocation for the full timeout.
    INPUT=""
    if [ ! -t 0 ]; then
        read -r -t 5 INPUT
    fi

    if [ -n "$INPUT" ]; then
        # python3 is already a hard dependency of nginx-blocklist, so parsing
        # the JSON properly costs nothing and beats grepping for quotes.
        PARSED=$(printf '%s' "$INPUT" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
p = d.get("parameters") or {}
a = p.get("alert") or {}
extra = p.get("extra_args") or []
if not isinstance(extra, list):
    extra = []
print(d.get("command", ""))
print((a.get("data") or {}).get("srcip", ""))
print((a.get("rule") or {}).get("id", ""))
print(" ".join(str(x) for x in extra))
print(((a.get("rule") or {}).get("description", "") or "").replace("\n", " "))
' 2>/dev/null) || die "could not parse the active-response JSON on stdin"

        STDIN_MODE=1
        COMMAND=$(sed -n 1p <<< "$PARSED")
        SRCIP=$(sed -n 2p <<< "$PARSED")
        RULE=$(sed -n 3p <<< "$PARSED")
        EXTRA=$(sed -n 4p <<< "$PARSED")
        DESC=$(sed -n 5p <<< "$PARSED")
    fi
fi

[ -n "$COMMAND" ] || die "no command given (expected add or delete, on argv or as JSON on stdin)"

case "$COMMAND" in
    add|delete) ;;
    *) die "unsupported command '$COMMAND' (expected add or delete)" ;;
esac

# extra_args may override the TTL, e.g. <rules_id>...</rules_id> with "2h".
for arg in $EXTRA; do
    if [[ "$arg" =~ ^[0-9]+[smhdw]?$ ]]; then
        AR_TTL="$arg"
        break
    fi
done

# --------------------------------------------------------------------------
# Validate the target before anything else. An empty or malformed srcip is the
# common case for a rule that does not actually carry one, and blocking
# nothing quietly is worse than saying so.
# --------------------------------------------------------------------------
[ -n "$SRCIP" ] || die "alert carried no srcip; nothing to $COMMAND (rule=${RULE:-unknown})"

if ! python3 -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' \
        "$SRCIP" 2>/dev/null; then
    die "'$SRCIP' is not a valid address (rule=${RULE:-unknown})"
fi

# --------------------------------------------------------------------------
# Preconditions
# --------------------------------------------------------------------------
if [ ! -x "$NGINX_BLOCKLIST_BIN" ]; then
    # Fall back to PATH before giving up.
    if command -v nginx-blocklist >/dev/null 2>&1; then
        NGINX_BLOCKLIST_BIN=$(command -v nginx-blocklist)
    else
        die "nginx-blocklist not found at $NGINX_BLOCKLIST_BIN and not on PATH"
    fi
fi

# NGINX_BLOCKLIST_SKIP_ROOT_CHECK is nginx-blocklist's own test-only override;
# honouring it here lets this script be exercised without root too.
if [ "$(id -u)" -ne 0 ] && [ "${NGINX_BLOCKLIST_SKIP_ROOT_CHECK:-}" != "1" ]; then
    die "must run as root (Wazuh active response normally does)"
fi

CONTEXT="command=$COMMAND srcip=$SRCIP"
[ -n "$RULE" ] && CONTEXT="$CONTEXT rule=$RULE"

# --------------------------------------------------------------------------
# Build the command line.
#
# No --force: the safety guards exist precisely for the case where an alert
# names your load balancer, your monitoring host or your own address. A
# refusal here is the tool working, and it is logged as such -- if an address
# genuinely needs blocking despite a guard, do it by hand, deliberately.
# --------------------------------------------------------------------------
declare -a ARGS
if [ "$COMMAND" = "add" ]; then
    ARGS=(--quiet)
    [ "$AR_DEFER" = "1" ] && ARGS+=(--defer)
    ARGS+=(add "$SRCIP" --source wazuh --ttl "$AR_TTL")
    [ -n "$RULE$DESC" ] && ARGS+=(--reason "rule ${RULE:-?}: ${DESC:-active response}")
else
    ARGS=(--quiet)
    [ "$AR_DEFER" = "1" ] && ARGS+=(--defer)
    ARGS+=(remove "$SRCIP")
fi

run_tool() {
    "$NGINX_BLOCKLIST_BIN" "${ARGS[@]}" 2>&1
}

# --------------------------------------------------------------------------
# Handshake, then serialise.
#
# An alert storm fires this repeatedly; without a lock several invocations
# would queue inside nginx-blocklist's own reload interval and pile up
# shutting-down nginx workers. Unlike the rate-limit responder, a concurrent
# caller here usually has a *different* address to block, so it waits for the
# lock rather than giving up immediately -- dropping it would silently lose a
# block. AR_LOCK_WAIT bounds that wait.
# --------------------------------------------------------------------------
if [ "$COMMAND" = "add" ] && [ "$STDIN_MODE" -eq 1 ] && [ "$AR_HANDSHAKE" = "1" ]; then
    if ! check_keys "${AR_KEY_PREFIX}-${SRCIP}"; then
        # execd believes this address is already blocked. Trust the real system
        # state over its bookkeeping: if it really is blocked we are genuinely
        # redundant; if it is not, execd is stale (a missed delete, a manual
        # remove) and refusing would leave us unprotected.
        if "$NGINX_BLOCKLIST_BIN" --json test "$SRCIP" 2>/dev/null \
                | grep -q '"blocked": true'; then
            log "SKIP $CONTEXT -- execd reports it active and $SRCIP is already blocked"
            exit 0
        fi
        log "OVERRIDE $CONTEXT -- execd reports it active but $SRCIP is not blocked; applying anyway"
    fi
fi

# fd 9 is opened for the whole script rather than redirected onto the
# assignment below: bash expands a command substitution *before* applying that
# command's redirections, so `OUTPUT=$(flock 9 ...) 9>"$AR_LOCK"` runs flock
# against an fd that does not exist yet and fails with EBADF. The lock is
# released when the script exits.
if command -v flock >/dev/null 2>&1 && exec 9>"$AR_LOCK" 2>/dev/null; then
    if ! flock -w "$AR_LOCK_WAIT" 9; then
        log "FAILED $CONTEXT -- gave up waiting ${AR_LOCK_WAIT}s for the lock; this block was NOT applied"
        exit 1
    fi
    # The child has no use for the lock fd, and must not keep it open.
    OUTPUT=$(run_tool 9>&-)
    RC=$?
else
    log "NOTE $CONTEXT -- running without a lock (flock or $AR_LOCK unavailable)"
    OUTPUT=$(run_tool)
    RC=$?
fi

# --------------------------------------------------------------------------
# Report. nginx-blocklist's exit codes:
#   0 applied or already in effect   1 usage, or refused by a safety guard
#   2 nginx rejected the config and it was rolled back
#   3 not root                       4 nginx missing, not running, or not wired up
# --------------------------------------------------------------------------
case "$RC" in
    0) if [ "$AR_DEFER" = "1" ]; then
           log "OK $CONTEXT ttl=$AR_TTL (staged; waiting for apply)"
       else
           log "OK $CONTEXT ttl=$AR_TTL"
       fi ;;
    1) log "REFUSED $CONTEXT -- rejected by nginx-blocklist (safety guard or bad input): $OUTPUT" ;;
    2) log "FAILED $CONTEXT -- nginx rejected the config and it was rolled back; nginx was NOT reloaded: $OUTPUT" ;;
    4) log "FAILED $CONTEXT -- nginx unavailable, or the blocklist is not wired into the running config (run: nginx-blocklist check): $OUTPUT" ;;
    *) log "FAILED $CONTEXT -- exit $RC: $OUTPUT" ;;
esac

exit "$RC"
