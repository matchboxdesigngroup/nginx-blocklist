# Wazuh active response

`nginx-blocklist-ar.sh` lets Wazuh block and unblock a source address in nginx.
`add` blocks the alert's `srcip` (served `444`), `delete` unblocks it.

## Install (on the agent running nginx)

```bash
sudo install -o root -g wazuh -m 750 nginx-blocklist-ar.sh \
    /var/ossec/active-response/bin/nginx-blocklist-ar.sh
```

`nginx-blocklist` itself must already be installed at
`/usr/local/sbin/nginx-blocklist` (or on `PATH`), and `nginx-blocklist setup`
must have been run — a responder that writes a list nothing enforces is the
failure mode worth ruling out first:

```bash
sudo nginx-blocklist check
```

## Manager configuration

```xml
<command>
  <name>nginx-blocklist</name>
  <executable>nginx-blocklist-ar.sh</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>

<active-response>
  <command>nginx-blocklist</command>
  <location>local</location>
  <rules_id>31151,31153,31516</rules_id>
  <timeout>1800</timeout>
</active-response>
```

`31151` is "Multiple web server 400 error codes from same source IP", `31153`
"Multiple web server 500 error codes", `31516` "Multiple attempts to exploit
known vulnerabilities". Pick whatever rules actually indicate abuse on your
estate — these are a starting point, not a recommendation.

With `<timeout_allowed>yes</timeout_allowed>` Wazuh calls `delete` itself once
`<timeout>` expires, so blocks lift on their own.

## Configuration

Via `/etc/default/nginx-blocklist-ar` or the environment:

| Variable | Default | Meaning |
|---|---|---|
| `AR_TTL` | `24h` | expiry written into the block |
| `AR_DEFER` | `0` | `1` stages the change without reloading nginx |
| `AR_LOCK_WAIT` | `30` | seconds to wait on a concurrent run |
| `AR_KEY_PREFIX` | `nginx-blocklist` | `check_keys` handshake key prefix |
| `AR_HANDSHAKE` | `1` | `0` skips the stateful handshake |
| `AR_V6_PREFIX` | `64` | prefix an IPv6 `srcip` is widened to (48–128) |
| `AR_V4_PREFIX` | `32` | prefix an IPv4 `srcip` is widened to (24–32) |
| `NGINX_BLOCKLIST_BIN` | `/usr/local/sbin/nginx-blocklist` | the tool |
| `AR_LOG` | `/var/ossec/logs/active-responses.log` | where events are logged |

### IPv6 sources are blocked as their /64

One IPv6 host normally holds a whole /64 and can rotate through it, so
blocking the single address an alert named only stops it until the client's
next request comes from a neighbour. By default an IPv6 `srcip` is widened to
its /64 before blocking (`2a13:9500:1e4:621::2d4:c6` → `2a13:9500:1e4:621::/64`);
IPv4 stays a single address. The original `srcip` is kept in the block's reason,
and the handshake key is the /64, so a second alert from the same /64 is
skipped as already blocked. `delete` lifts the /64, and also the bare address,
so blocks made before this change still clear.

`never-block` and the other safety guards are checked against the whole /64:
if your own monitoring sits in the same /64 as an alerting address, the block
is refused. Set `AR_V6_PREFIX=128` for the old single-address behaviour.

### `AR_TTL` is a backstop, not the primary expiry

Wazuh's `<timeout>` is. `AR_TTL` exists because a missed `delete` — agent
restart, manager failover, a dropped queue — would otherwise leave an address
blocked forever. Set it comfortably longer than `<timeout>`, and **run the
prune timer** from `contrib/systemd/`: the expiry is recorded in state but
nothing acts on it until `nginx-blocklist prune` runs.

### `AR_DEFER=1` for a noisy estate

Each `add` then writes the list and returns without reloading nginx, and the
apply timer from `contrib/systemd/` turns a storm of alerts into one reload
every 30 seconds. The cost is that a block is not live until the next apply, so
leave it at `0` if you need blocks to bite instantly.

## Behaviour worth knowing

**Safety guards are not bypassed.** The responder never passes `--force`. If an
alert names your load balancer, your monitoring host or the address you are
sitting on, `nginx-blocklist` refuses and the responder logs it as `REFUSED`
with a non-zero exit. That is the tool working. If an address genuinely needs
blocking despite a guard, do it by hand, deliberately.

**The handshake key is per-source.** Unlike the rate-limit responder, whose
action is global and whose key is therefore a constant, this one keys
`check_keys` on the address (`nginx-blocklist-<srcip>`), the way `firewall-drop`
does.

**A stale `abort` is overridden.** If execd says the response is already active
but `nginx-blocklist test` reports the address is not actually blocked — a
missed `delete`, a manual `remove` — the responder applies the block anyway and
logs `OVERRIDE`. Real system state beats execd's bookkeeping.

**Concurrent runs wait rather than give up.** An alert storm fires this
repeatedly, and unlike the rate-limit responder a concurrent caller usually has
a *different* address to block, so dropping it would silently lose a block.
`AR_LOCK_WAIT` bounds the wait; giving up is logged as a `FAILED` with a
non-zero exit, not swallowed.

**An alert with no `srcip` is an error, not a silent no-op.** Plenty of rules
do not carry one; blocking nothing quietly would hide a misconfigured
`<rules_id>`.

## Logged outcomes

One line per event in `AR_LOG`:

```
2026/09/17 11:31:43 nginx-blocklist-ar: OK command=add srcip=3.234.7.246 rule=31151 ttl=24h
2026/09/17 11:34:02 nginx-blocklist-ar: SKIP command=add srcip=3.234.7.246 -- execd reports it active and 3.234.7.246 is already blocked
2026/09/17 11:40:11 nginx-blocklist-ar: REFUSED command=add srcip=10.0.0.8 -- rejected by nginx-blocklist (safety guard or bad input): ...
2026/09/17 12:01:00 nginx-blocklist-ar: OK command=delete srcip=3.234.7.246 ttl=24h
```

Exit codes are `nginx-blocklist`'s own: `0` applied or already in effect, `1`
usage or a safety guard, `2` nginx rejected the config and it was rolled back,
`3` not root, `4` nginx unavailable or not wired up.

## Manual test

The responder accepts both the Wazuh 4.x JSON-on-stdin protocol and the older
positional form, so you can drive it by hand:

```bash
# argv form: $1 = add|delete, $3 = srcip
sudo /var/ossec/active-response/bin/nginx-blocklist-ar.sh add - 198.51.100.23
sudo nginx-blocklist test 198.51.100.23
sudo /var/ossec/active-response/bin/nginx-blocklist-ar.sh delete - 198.51.100.23
```

```bash
# JSON form (AR_HANDSHAKE=0 because execd is not there to answer)
echo '{"version":1,"command":"add","parameters":{"alert":{"rule":{"id":"31151",
  "description":"test"},"data":{"srcip":"198.51.100.23"}}}}' \
  | sudo AR_HANDSHAKE=0 /var/ossec/active-response/bin/nginx-blocklist-ar.sh
```

`tests/test_wazuh_ar.sh` in the repo root does all of this against a private,
unprivileged nginx.

## Portability

This script is bash, not POSIX `sh` — `read -r -t`, `[[ ]]` and arrays. The
sibling `nginx-ratelimit-ar.sh` is `sh` because Wazuh agents are not guaranteed
to have bash; if yours is one of those, those three constructs are the only
things to replace.

Note that the `OUTPUT=$(flock -w N 9 || exit 99; ...) 9>"$LOCK"` idiom used by
the `sh` responder does **not** work under bash: bash expands the command
substitution before applying the redirection, so `flock` gets `EBADF`. This
script opens the lock fd with `exec` up front instead.
