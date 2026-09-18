# nginx-blocklist

A Unix CLI for Ubuntu that blocks client addresses in nginx by serving them
`444`, with validated config changes and graceful rollback.

Companion to [`nginx-ratelimit`](../ratectl): same validate-then-commit
discipline, same exit codes, same flags. Python 3 standard library only — no
pip dependencies.

## Install

```bash
sudo install -m 0755 nginx-blocklist /usr/local/sbin/nginx-blocklist
sudo nginx-blocklist setup --enforce
```

`setup` creates the three generated files, adds the `conf.d` include to
`nginx.conf` if nothing covers it, and — with `--enforce` — adds the
enforcement include to **every `server` block nginx actually reads**, across
every enabled site. Run it with `--dry-run` first: it lists the files it would
touch and the diff. See [What `setup --enforce` touches](#what-setup---enforce-touches)
for the scope and how to narrow it with `--only`.

## Usage

```
nginx-blocklist add <ip|cidr>...      # block, optionally with --ttl/--reason/--source
nginx-blocklist remove <ip|cidr>...   # unblock (aliases: rm, del, unblock)
nginx-blocklist list                  # the blocklist, with expiry and provenance
nginx-blocklist test <ip>             # is this address blocked, and by which entry
nginx-blocklist status                # counts, pending changes, drift
nginx-blocklist prune                 # drop entries past their expiry
nginx-blocklist flush --yes           # remove everything
nginx-blocklist apply                 # reload if the list on disk is ahead of nginx
nginx-blocklist check                 # diagnostics
nginx-blocklist setup [--enforce]     # create the files and wire them in
                      [--only GLOB]   #   ...limiting --enforce to matching files
```

Global flags: `--dry-run`, `--quiet`, `--json`, `--force`, `--defer`,
`--reload-interval SECONDS`.

Exit codes: `0` success or no-op, `1` usage/argument error or refused by a
safety guard, `2` validation failed and the config was rolled back, `3` not
root, `4` nginx not installed, not running, or not wired up.

```bash
sudo nginx-blocklist add 3.234.7.246 --ttl 24h --reason "credential stuffing"
sudo nginx-blocklist add 198.51.100.0/24 --source manual
sudo nginx-blocklist remove 3.234.7.246
nginx-blocklist test 3.234.7.246
```

## What it generates

Three files, each rewritten whole. No existing config is ever parsed as the
source of truth or mutated, except by `setup`, which is the one command that
edits files it did not generate.

**`/etc/nginx/conf.d/blocklist.conf`** — the `geo` block, `http` context:

```nginx
geo $bad_client {
    default 0;
    include /etc/nginx/blocked_ips.conf;
}
```

**`/etc/nginx/blocked_ips.conf`** — the generated list:

```nginx
# Managed by nginx-blocklist. Do not edit by hand.
# Included inside `geo $bad_client` from /etc/nginx/conf.d/blocklist.conf.
# entries: 1  generated: 2026-09-17T16:00:00Z

3.234.7.246/32     1;  # added=2026-09-17T16:00:00Z expires=2026-09-18T16:00:00Z source=wazuh reason=rule 31151
```

**`/etc/nginx/snippets/blocklist.conf`** — the enforcement, `server` context:

```nginx
if ($bad_client) {
    return 444;
}
```

State lives in `/var/lib/nginx-blocklist/state.json`, backups in
`/var/lib/nginx-blocklist/backups/` (most recent 20).

### Why three files and not one

`geo` is an `http`-context directive and `return` is not, so the enforcement
cannot live in the same file as the map — it has to be included into each
`server` block. That is why `setup --enforce` exists, and why `check` treats a
loaded-but-unenforced blocklist as a `FAIL` rather than a warning: the geo
block on its own parses cleanly, reloads cleanly, and blocks nothing.

### What `setup --enforce` touches

Every `server` block in every config file the **running** nginx reads, as
reported by `nginx -T` — so on a Debian/Ubuntu layout that is all of
`sites-enabled/*` plus `conf.d/*` plus any `server` block in `nginx.conf`
itself. It is per *server block*, not per site: a vhost with a plain-HTTP
redirect block and a TLS block gets the include in both.

It is idempotent (a file already containing the include is skipped), it leaves
`stream` server blocks alone (`if` is invalid there), and it **follows
symlinks** — `sites-enabled/foo` is a link into `sites-available/`, so the
include is written to the real file and the symlink survives. Writing through
the link would otherwise replace it with a regular file and strand the config
the operator actually maintains. Existing mode and ownership are preserved.

Preview before committing to it:

```bash
sudo nginx-blocklist setup --enforce --dry-run
```

To narrow it, `--only` takes a repeatable glob matched against the config
file path:

```bash
sudo nginx-blocklist setup --enforce --only '/etc/nginx/sites-enabled/*.example.com'
```

Two things it does **not** cover: a site in `sites-available` that is not
symlinked into `sites-enabled` (nginx does not read it, so it is invisible),
and any site enabled *after* the last run. That second case is the quiet one —
enforcement exists elsewhere, so a naive present/absent check is satisfied
while the new vhost serves blocked addresses normally. `check` counts coverage
per server block and fails with the specific files:

```
[FAIL] enforcement  21 of 22 server blocks act on $bad_client. These do NOT,
                    and serve blocked addresses normally:
                    /etc/nginx/sites-enabled/new.example.com:1.
                    Re-run `nginx-blocklist setup --enforce`.
```

Re-running `setup --enforce` after enabling a site is the fix, and is safe at
any time.

The entry list is split from the `geo` wrapper because the wrapper is static
and the list changes constantly — and because it deliberately does **not** live
in `conf.d`. A bare `3.234.7.246/32 1;` is only valid inside a `geo` block; if
the file sat in `conf.d`, the usual `include /etc/nginx/conf.d/*.conf;` would
also pull it in at `http` level and nginx would refuse to start.

## Verified against nginx during development

All checked against nginx 1.30.4 on Ubuntu, and the findings are baked into the
implementation and the test suite.

**A missing entries file is `[emerg]`, not a warning.** `geo`'s `include` is a
hard requirement:

```
nginx: [emerg] open() "/etc/nginx/blocked_ips.conf" failed (2: No such file or
       directory) in /etc/nginx/conf.d/blocklist.conf:3
```

nginx will not start or reload without it. This is the worst failure this tool
could cause, so `flush` empties the file rather than removing it, an empty list
still renders a header, `status` and `check` both call the file's absence out
explicitly, and an integration test asserts `nginx -t` passes on an empty list.

**A conf.d include has several spellings, and adding a second one is quietly
destructive.** nginx resolves a relative include against its prefix, so
`include conf.d/*.conf;`, `include /etc/nginx/conf.d/*.conf;` and
`include /etc/nginx/conf.d/*;` are all the same directive. Detecting only the
literal absolute form makes `setup` add a *second* include, every file in
conf.d is then parsed twice, and the failure surfaces from somewhere else
entirely:

```
nginx: [emerg] "real_ip_header" directive is duplicate in
       /etc/nginx/conf.d/cloudflare-real-ip.conf:31
```

Nothing is wrong with that file — it is simply the first once-only directive
nginx meets on the second pass. `setup` now resolves every include pattern
against the prefix and globs it against the target, so any spelling counts as
covered. Validate-then-commit caught this and rolled back cleanly when it
happened, which is the point of the cycle; an integration test now reproduces
the relative-include case directly.

**`nginx -T` does list files included from inside a `geo` block.** Both the
wrapper and the entry list appear as `# configuration file <path>:` headers, so
the "is nginx actually reading this?" guard works for both — the same guard
`nginx-ratelimit` uses for `conf.d`.

**`return 444` closes the connection and is logged as 444.** Measured with
curl: `curl: (52) Empty reply from server`, and the access log records

```
127.0.0.1 - - [...] "GET / HTTP/1.1" 444 0 "-" "curl/7.81.0"
```

Nothing is written to the error log, so the access log is the only place a
block is recorded — which is where `check` counts them.

**There is no reload invariant to trip over.** `geo` builds a radix tree at
parse time and holds no shared memory, so unlike `limit_req`'s zone key,
nothing about the blocklist can make `nginx -t` pass and the live reload fail.
Entries can be added and removed freely across reloads. The reload's exit
status is still checked separately, because a reload can fail for reasons that
have nothing to do with this file.

**nginx accepts more than it should.** Duplicate networks are accepted silently
(no `duplicate network` warning in 1.30.4), overlapping prefixes resolve
longest-match, and a bare `1.2.3.4 1;` with no prefix is fine. The tool
normalises everything to explicit CIDR and de-duplicates anyway, so the
generated file is deterministic and a repeat run is byte-identical modulo the
`generated:` stamp. A malformed entry *is* caught — `invalid network "not-an-ip"`
— which is what makes validate-then-commit worth doing.

## Safety guards

The expensive mistake this tool can make is blocking the wrong thing, so `add`
refuses, and tells you why, when the target overlaps:

- loopback;
- any address configured on this host's interfaces;
- the peer of your current SSH session (`SSH_CLIENT`);
- any `set_real_ip_from` network — **blocking your CDN or load balancer takes
  every client behind it off the site at once**;
- anything listed in `/etc/nginx-blocklist/never-block`.

It also refuses a prefix looser than `/24` (IPv4) or `/48` (IPv6). `--force`
overrides every one of these and logs the override. `check` re-runs the guards
against the entries already in the list, so an address that became dangerous
after the fact — a proxy added to `set_real_ip_from` later — still surfaces.

## Reloads, and why `--defer` exists

Every change costs an nginx reload, and old workers persist until their
connections drain, so a rapid sequence piles up shutting-down processes. A
blocklist fed by alerts is exactly that workload — one reload per attacking IP
is not a sane steady state.

Two mechanisms, and they compose:

- a minimum reload interval (default 10s), waited out *before* the write so the
  file and the reload stay back-to-back — `--force` skips it;
- `--defer`, which writes and validates the list but does not reload.
  `nginx-blocklist apply` then makes everything staged since the last run go
  live in a single reload.

`contrib/systemd/` has an `apply` timer (every 30s) and a `prune` timer (every
5 min). With the Wazuh responder set to `AR_DEFER=1`, a storm of alerts becomes
one reload every 30 seconds:

```bash
sudo install -m 0644 contrib/systemd/*.service contrib/systemd/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now nginx-blocklist-apply.timer nginx-blocklist-prune.timer
```

The prune timer is not optional if you use `--ttl`: expiry is recorded in
state, but nothing acts on it until `prune` runs.

## Behind a proxy or CDN

`geo` keys on `$remote_addr`. Behind Cloudflare or a load balancer that is the
proxy's address unless `set_real_ip_from` and `real_ip_header` are configured —
in which case every block either misses its target or takes out every client
behind that proxy. `nginx-blocklist check` reports this as a `FAIL` when it
sees X-Forwarded-For in recent access log entries with no `real_ip` configured.

## Wazuh

`contrib/wazuh/nginx-blocklist-ar.sh` blocks an alert's `srcip` on `add` and
unblocks it on `delete`. See [contrib/wazuh/README.md](contrib/wazuh/README.md).

## Tests

```bash
./tests/run-all.sh
```

Unit tests need nothing but Python. Both integration suites drive a private,
unprivileged nginx on `127.0.0.1:18081`/`18083` and never touch the system's
configuration; they skip themselves if nginx is not installed. The integration
suite builds a Debian-style `sites-available`/`sites-enabled` pair, enables a
vhost *after* `setup --enforce` has already run, and asserts that `check`
catches the gap, that re-running `setup --enforce` closes it, and that the
symlink survives.

Every path is overridable by environment variable (`NGINX_BLOCKLIST_CONF`,
`NGINX_BLOCKLIST_ENTRIES`, `NGINX_BLOCKLIST_SNIPPET`,
`NGINX_BLOCKLIST_STATE_DIR`, `NGINX_BLOCKLIST_NGINX_ARGS`,
`NGINX_BLOCKLIST_NEVER_BLOCK`, …), which is how the suite exercises the real
code paths without root.
