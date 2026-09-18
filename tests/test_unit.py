#!/usr/bin/env python3
"""Unit tests: parsing, generation, state recovery, the config scanner and the
safety guards.

These need neither root nor a running nginx. The subset that shells out to
`nginx -t` (standalone candidate validation) is skipped when nginx is absent.
"""

import importlib.machinery
import importlib.util
import json
import os
import shutil
import stat
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "nginx-blocklist")


def load_module(env_overrides):
    """Import the script fresh under a given environment.

    Paths are read at import time, so each test gets its own sandbox.
    """
    saved = {k: os.environ.get(k) for k in env_overrides}
    os.environ.update(env_overrides)
    try:
        name = "nginx_blocklist_%d" % load_module.counter
        load_module.counter += 1
        spec = importlib.util.spec_from_loader(
            name, importlib.machinery.SourceFileLoader(name, SCRIPT)
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


load_module.counter = 0


class Sandbox:
    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="nbl-test.")
        self.conf_dir = os.path.join(self.root, "conf.d")
        os.makedirs(self.conf_dir)
        self.conf = os.path.join(self.conf_dir, "blocklist.conf")
        self.entries = os.path.join(self.root, "blocked_ips.conf")
        self.snippet = os.path.join(self.root, "blocklist-snippet.conf")
        self.state_dir = os.path.join(self.root, "state")
        self.never_block = os.path.join(self.root, "never-block")

    def module(self):
        return load_module({
            "NGINX_BLOCKLIST_CONF": self.conf,
            "NGINX_BLOCKLIST_ENTRIES": self.entries,
            "NGINX_BLOCKLIST_SNIPPET": self.snippet,
            "NGINX_BLOCKLIST_STATE_DIR": self.state_dir,
            "NGINX_BLOCKLIST_NEVER_BLOCK": self.never_block,
            # Fixes the prefix that relative include patterns resolve against,
            # so include_covers() does not depend on the host's nginx build.
            "NGINX_BLOCKLIST_NGINX_ARGS": "-p %s" % self.root,
        })

    def destroy(self):
        shutil.rmtree(self.root, ignore_errors=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.mod = self.box.module()
        self.addCleanup(self.box.destroy)


class TestDurations(Base):
    def test_units(self):
        self.assertEqual(self.mod.parse_duration("45"), 45)
        self.assertEqual(self.mod.parse_duration("45s"), 45)
        self.assertEqual(self.mod.parse_duration("30m"), 1800)
        self.assertEqual(self.mod.parse_duration("2h"), 7200)
        self.assertEqual(self.mod.parse_duration("7d"), 604800)
        self.assertEqual(self.mod.parse_duration("1w"), 604800)

    def test_rejects_nonsense(self):
        for bad in ("", "soon", "-5m", "5y", "m"):
            with self.assertRaises(self.mod.ToolError):
                self.mod.parse_duration(bad)

    def test_human(self):
        self.assertEqual(self.mod.human_duration(59), "59s")
        self.assertEqual(self.mod.human_duration(90), "1m")
        self.assertEqual(self.mod.human_duration(7200), "2h")
        self.assertEqual(self.mod.human_duration(-1), "expired")


class TestAddresses(Base):
    def test_bare_address_gains_a_prefix(self):
        self.assertEqual(self.mod.normalise_cidr("3.234.7.246"), "3.234.7.246/32")
        self.assertEqual(self.mod.normalise_cidr("2001:db8::1"), "2001:db8::1/128")

    def test_host_bits_are_normalised_away(self):
        self.assertEqual(self.mod.normalise_cidr("10.1.2.3/24"), "10.1.2.0/24")

    def test_rejects_nonsense(self):
        for bad in ("not-an-ip", "999.1.1.1", "10.0.0.0/33", ""):
            with self.assertRaises(self.mod.ToolError):
                self.mod.normalise_cidr(bad)

    def test_sort_is_v4_then_v6_then_numeric(self):
        got = self.mod.sort_networks(
            ["2001:db8::/32", "10.0.0.5/32", "1.2.3.4/32", "10.0.0.4/32"]
        )
        self.assertEqual(
            got, ["1.2.3.4/32", "10.0.0.4/32", "10.0.0.5/32", "2001:db8::/32"]
        )


class TestGeneration(Base):
    def test_entries_file_has_a_header_when_empty(self):
        text = self.mod.generate_entries({})
        self.assertIn("Managed by nginx-blocklist", text)
        self.assertIn("entries: 0", text)
        # nginx [emerg]s on a missing include, so an empty list is still a file.
        self.assertTrue(text.strip())

    def test_entry_shape_matches_what_geo_expects(self):
        text = self.mod.generate_entries(
            {"3.234.7.246/32": {"added": "2026-01-01T00:00:00Z",
                                "expires": None, "reason": "", "source": ""}}
        )
        self.assertRegex(text, r"(?m)^3\.234\.7\.246/32\s+1;")

    def test_metadata_becomes_a_trailing_comment(self):
        text = self.mod.generate_entries(
            {"1.2.3.4/32": {"added": "2026-01-01T00:00:00Z",
                            "expires": "2026-01-02T00:00:00Z",
                            "reason": "brute force", "source": "wazuh"}}
        )
        self.assertIn("# added=2026-01-01T00:00:00Z", text)
        self.assertIn("expires=2026-01-02T00:00:00Z", text)
        self.assertIn("source=wazuh", text)
        self.assertIn("reason=brute force", text)

    def test_a_newline_in_a_reason_cannot_escape_the_comment(self):
        # An alert payload reaches `reason` unfiltered; a newline there would
        # otherwise inject a config line into the geo block.
        text = self.mod.generate_entries(
            {"1.2.3.4/32": {"added": None, "expires": None, "source": "",
                            "reason": "evil\n5.6.7.8/32 1;\n"}}
        )
        self.assertEqual(len([l for l in text.splitlines() if " 1;" in l]), 1)

    def test_rendering_is_stable_modulo_the_timestamp(self):
        entries = {"1.2.3.4/32": {"added": "2026-01-01T00:00:00Z",
                                  "expires": None, "reason": "", "source": ""}}
        first = self.mod.generate_entries(entries)
        second = self.mod.generate_entries(entries)
        self.assertTrue(self.mod.same_config(first, second))

    def test_a_real_change_is_not_masked_away(self):
        a = self.mod.generate_entries({"1.2.3.4/32": {}})
        b = self.mod.generate_entries({"1.2.3.5/32": {}})
        self.assertFalse(self.mod.same_config(a, b))

    def test_wrapper_points_at_the_entries_file(self):
        text = self.mod.generate_wrapper()
        self.assertIn("geo $bad_client {", text)
        self.assertIn("default 0;", text)
        self.assertIn("include %s;" % self.box.entries, text)

    def test_snippet_returns_444(self):
        text = self.mod.generate_snippet()
        self.assertIn("if ($bad_client) {", text)
        self.assertIn("return 444;", text)

    def test_round_trip(self):
        entries = {c: {} for c in ("1.2.3.4/32", "10.0.0.0/24", "2001:db8::/48")}
        parsed = self.mod.parse_entries(self.mod.generate_entries(entries))
        self.assertEqual(sorted(parsed), sorted(entries))


class TestState(Base):
    def write_state(self, payload):
        os.makedirs(self.box.state_dir, exist_ok=True)
        with open(os.path.join(self.box.state_dir, "state.json"), "w") as handle:
            json.dump(payload, handle)

    def test_missing_state_recovers_from_the_entries_file(self):
        with open(self.box.entries, "w") as handle:
            handle.write(self.mod.generate_entries({"9.9.9.9/32": {}}))
        state = self.mod.load_state()
        self.assertTrue(state["_recovered"])
        self.assertIn("9.9.9.9/32", state["entries"])

    def test_corrupt_state_recovers_rather_than_failing(self):
        os.makedirs(self.box.state_dir, exist_ok=True)
        with open(os.path.join(self.box.state_dir, "state.json"), "w") as handle:
            handle.write("{not json")
        with open(self.box.entries, "w") as handle:
            handle.write(self.mod.generate_entries({"8.8.8.8/32": {}}))
        state = self.mod.load_state()
        self.assertTrue(state["_recovered"])
        self.assertIn("8.8.8.8/32", state["entries"])

    def test_garbage_entries_are_dropped_not_fatal(self):
        self.write_state({"entries": {"nonsense": {}, "1.2.3.4/32": {}}})
        state = self.mod.load_state()
        self.assertEqual(list(state["entries"]), ["1.2.3.4/32"])

    def test_expiry(self):
        self.write_state({"entries": {
            "1.1.1.1/32": {"expires": "2000-01-01T00:00:00Z"},
            "2.2.2.2/32": {"expires": "2999-01-01T00:00:00Z"},
            "3.3.3.3/32": {"expires": None},
        }})
        state = self.mod.load_state()
        self.assertEqual(self.mod.expired_entries(state["entries"]), ["1.1.1.1/32"])

    def test_save_and_load_round_trip(self):
        state = self.mod.default_state()
        state["entries"] = {"4.4.4.4/32": {"added": "2026-01-01T00:00:00Z",
                                           "expires": None, "reason": "x",
                                           "source": "y"}}
        state["pending_reload"] = True
        self.mod.save_state(state)
        loaded = self.mod.load_state()
        self.assertFalse(loaded["_recovered"])
        self.assertTrue(loaded["pending_reload"])
        self.assertEqual(loaded["entries"]["4.4.4.4/32"]["reason"], "x")


class TestSafety(Base):
    def test_loopback_is_protected(self):
        self.assertTrue(self.mod.safety_findings("127.0.0.1/32"))

    def test_broad_prefixes_need_force(self):
        self.assertTrue(self.mod.safety_findings("203.0.113.0/16"))
        self.assertTrue(self.mod.safety_findings("2001:db8::/32"))

    def test_a_single_public_address_is_fine(self):
        self.assertEqual(self.mod.safety_findings("203.0.113.7/32"), [])

    def test_trusted_proxies_are_protected(self):
        dump = "    set_real_ip_from 203.0.113.0/24;\n    real_ip_header X-Real-IP;\n"
        reasons = self.mod.safety_findings("203.0.113.7/32", dump)
        self.assertTrue(any("trusted proxy" in r for r in reasons))

    def test_never_block_file_is_honoured(self):
        with open(self.box.never_block, "w") as handle:
            handle.write("# ops jump host\n198.51.100.10\n\n")
        reasons = self.mod.safety_findings("198.51.100.10/32")
        self.assertTrue(any("never-block" in r for r in reasons))

    def test_an_enclosing_block_still_trips_the_guard(self):
        # /24 is not itself too broad, but it swallows the protected host.
        with open(self.box.never_block, "w") as handle:
            handle.write("198.51.100.10\n")
        self.assertTrue(self.mod.safety_findings("198.51.100.0/24"))


class TestAtomicWrite(Base):
    def test_a_symlink_is_followed_not_replaced(self):
        # sites-enabled/* are symlinks into sites-available on Debian/Ubuntu.
        # Replacing the link would strand the real config.
        available = os.path.join(self.box.root, "sites-available")
        enabled = os.path.join(self.box.root, "sites-enabled")
        os.makedirs(available)
        os.makedirs(enabled)
        real = os.path.join(available, "site")
        link = os.path.join(enabled, "site")
        with open(real, "w") as handle:
            handle.write("original\n")
        os.symlink(real, link)

        self.mod.write_atomic(link, "edited\n")

        self.assertTrue(os.path.islink(link), "the symlink must survive")
        with open(real) as handle:
            self.assertEqual(handle.read(), "edited\n")

    def test_an_existing_file_keeps_its_mode(self):
        path = os.path.join(self.box.root, "site.conf")
        with open(path, "w") as handle:
            handle.write("x\n")
        os.chmod(path, 0o640)
        self.mod.write_atomic(path, "y\n")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)

    def test_a_new_file_is_world_readable(self):
        path = os.path.join(self.box.root, "new.conf")
        self.mod.write_atomic(path, "y\n")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)


class TestEnforcementCoverage(Base):
    DUMP = """# configuration file /etc/nginx/nginx.conf:
http {
    include sites-enabled/*;
}

# configuration file /etc/nginx/sites-enabled/covered:
server {
    listen 443 ssl;
    include /etc/nginx/snippets/blocklist.conf;
    if ($bad_client) { return 444; }
    location / { proxy_pass http://app; }
}

# configuration file /etc/nginx/sites-enabled/missed:
server {
    listen 443 ssl;
    location / { proxy_pass http://app; }
}

# configuration file /etc/nginx/conf.d/stream.conf:
stream {
    server { listen 9000; proxy_pass backend; }
}
"""

    def test_counts_each_server_block(self):
        covered, uncovered = self.mod.enforcement_coverage(self.DUMP)
        self.assertEqual(len(covered), 1)
        self.assertEqual(len(uncovered), 1)

    def test_names_the_file_that_is_missing_it(self):
        _covered, uncovered = self.mod.enforcement_coverage(self.DUMP)
        self.assertTrue(uncovered[0].startswith("/etc/nginx/sites-enabled/missed:"))

    def test_stream_servers_are_not_counted(self):
        covered, uncovered = self.mod.enforcement_coverage(self.DUMP)
        joined = " ".join(covered + uncovered)
        self.assertNotIn("stream.conf", joined)

    def test_a_fully_covered_config_has_no_gaps(self):
        dump = self.DUMP.replace(
            "    listen 443 ssl;\n    location / { proxy_pass http://app; }\n}",
            "    listen 443 ssl;\n    if ($bad_client) { return 444; }\n}")
        _covered, uncovered = self.mod.enforcement_coverage(dump)
        self.assertEqual(uncovered, [])


class TestIncludeCoverage(Base):
    """A conf.d include has several spellings; missing one makes setup add a
    second include, and every file in conf.d is then parsed twice."""

    def covers(self, directive):
        return self.mod.include_covers(directive, self.box.conf)

    def test_absolute_glob(self):
        self.assertTrue(self.covers("    include %s/conf.d/*.conf;" % self.box.root))

    def test_relative_glob_resolves_against_the_prefix(self):
        self.assertTrue(self.covers("    include conf.d/*.conf;"))

    def test_glob_without_the_extension(self):
        self.assertTrue(self.covers("    include %s/conf.d/*;" % self.box.root))

    def test_the_exact_file(self):
        self.assertTrue(self.covers("    include %s;" % self.box.conf))

    def test_a_quoted_pattern(self):
        self.assertTrue(self.covers('    include "conf.d/*.conf";'))

    def test_an_unrelated_include_does_not_count(self):
        self.assertFalse(self.covers("    include %s/other/*.conf;" % self.box.root))
        self.assertFalse(self.covers("    include sites-enabled/*;"))

    def test_nothing_at_all(self):
        self.assertFalse(self.covers(""))

    def test_a_commented_out_include_is_ignored(self):
        self.assertFalse(self.covers("    # include conf.d/*.conf;"))


class TestScanner(Base):
    CONF = """
    # a comment with a brace { that must not count
    events { worker_connections 64; }
    http {
        server {
            listen 80;
            location / { return 200 "a } brace in a string"; }
        }
        server { listen 8080; }
    }
    stream {
        server { listen 9000; proxy_pass backend; }
    }
    """

    def test_finds_the_http_block(self):
        point = self.mod.find_http_insert_point(self.CONF)
        self.assertIsNotNone(point)
        self.assertTrue(self.CONF[:point].rstrip().endswith("http {"))

    def test_finds_http_server_blocks_only(self):
        points = self.mod.http_server_blocks(self.CONF)
        self.assertEqual(len(points), 2, "stream server must not be included")

    def test_inserting_at_those_points_lands_inside_the_block(self):
        text = self.CONF
        for point in reversed(self.mod.http_server_blocks(text)):
            text = text[:point] + "\n        include /x.conf;\n" + text[point:]
        self.assertEqual(text.count("include /x.conf;"), 2)
        self.assertNotIn("stream {\n        server { include", text)


@unittest.skipUnless(shutil.which("nginx"), "nginx not installed")
class TestStandaloneValidation(Base):
    def test_a_good_candidate_validates(self):
        code, output = self.mod.validate_standalone(
            self.mod.generate_wrapper(),
            self.mod.generate_entries({"1.2.3.4/32": {}}),
            self.mod.generate_snippet(),
        )
        self.assertEqual(code, 0, output)

    def test_a_malformed_entry_is_caught(self):
        code, _output = self.mod.validate_standalone(
            self.mod.generate_wrapper(), "not-an-ip 1;\n", self.mod.generate_snippet()
        )
        self.assertNotEqual(code, 0)

    def test_an_empty_list_validates(self):
        code, output = self.mod.validate_standalone(
            self.mod.generate_wrapper(), self.mod.generate_entries({}),
            self.mod.generate_snippet(),
        )
        self.assertEqual(code, 0, output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
