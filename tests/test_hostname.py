import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from unittest.mock import patch

import f5xc as xc


class AddHostname(unittest.TestCase):
    def setUp(self):
        self.lb = xc.path("http-load-balancer", "demo", "web")
        self.route = xc.path("route", "demo", "custom")
        self.ref = {"name": "custom", "namespace": "demo", "tenant": "demo-123"}
        self.lb_spec = {"domains": ["old.example.org", "other.example.org"],
                        "routes": [{"custom_route_object": {"route_ref": self.ref}}],
                        "more_option": {"request_headers_to_add": [{"name": "X-Private", "value": "hidden"}]}}
        self.matches = [
            {"headers": [{"name": "X-Private", "exact": "hidden"},
                         {"name": ":authority", "exact": "old.example.org", "invert_match": False}],
             "http_method": "GET", "path": {"prefix": "/private"}, "query_params": [{"key": "id", "exact": "hidden"}]},
            {"headers": [{"name": "Host", "exact": "other.example.org"}]},
        ]
        self.route_spec = {"routes": [{"match": self.matches, "route_destination": {"auto_host_rewrite": False}}]}
        self.forms = {
            self.lb: {"metadata": {"name": "web", "namespace": "demo", "annotations": {"note": "hidden"}},
                      "spec": self.lb_spec},
            self.route: {"metadata": {"name": "custom", "namespace": "demo"}, "spec": self.route_spec},
        }
        self.flags = ["--source", "old.example.org", "--hostname", "new.example.org", "--impact", "new alias", "--route", "custom"]
        self.consumers = [{"kind": "http_loadbalancer", "namespace": "demo", "name": "web", "tenant": "demo-123"}]
        self.consumer_reads = 0
        self.writes = []
        self.reads = []
        self.output = io.StringIO()

    def api(self, method, url, body=None):
        url, _, query = url.partition("?")
        if method == "GET":
            self.reads.append(url)
            if query == "response_format=GET_RSP_FORMAT_REFERRING_OBJECTS":
                self.assertEqual(url, self.route)
                self.consumer_reads += 1
                return {"referring_objects": deepcopy(self.consumers)}
            self.assertEqual(query, "response_format=GET_RSP_FORMAT_FOR_REPLACE")
            return {"replace_form": deepcopy(self.forms[url]), "system_metadata": {"tenant": "demo-123"}}
        self.assertEqual(method, "PUT")
        self.writes.append(url)
        self.forms[url] = body
        return {}

    def invoke(self, *args):
        argv = ["f5xc", "add-hostname", "demo", "web", *self.flags, *args]
        with patch("sys.argv", argv), patch.object(xc, "profile", return_value=("demo", "demo.console.ves.volterra.io", ["demo"])), \
                patch.object(xc, "credential", return_value="dummy"), patch.object(xc, "client", return_value=self.api), \
                redirect_stdout(self.output), redirect_stderr(self.output):
            xc.main()
        return self.output.getvalue().split()[-1]

    def tearDown(self):
        for value in ("X-Private", "hidden", "other.example.org", "/private"):
            self.assertNotIn(value, self.output.getvalue())

    def test_preview_apply_and_exact_readback(self):
        expected = deepcopy(self.forms)
        expected[self.lb]["spec"]["domains"].append("new.example.org")
        extra = deepcopy(self.matches[0])
        extra["headers"][1]["exact"] = "new.example.org"
        expected[self.route]["spec"]["routes"][0]["match"].append(extra)
        digest = self.invoke()
        self.assertFalse(self.writes)
        self.assertRegex(digest, "^[0-9a-f]{64}$")
        self.assertIn("new.example.org", self.output.getvalue())
        self.invoke("--direct", "--approve", digest)
        self.assertEqual(self.writes, [self.route, self.lb])
        self.assertEqual(self.reads[-2:], [self.route, self.lb])
        self.assertEqual(self.forms, expected)

    def test_literal_port(self):
        self.matches[0]["headers"][1] = {"name": "Host", "regex": r"^old\.example\.org:443$"}
        self.invoke("--direct", "--approve", self.invoke())
        added = self.forms[self.route]["spec"]["routes"][0]["match"][-1]
        self.assertEqual(added["headers"][1], {"name": "Host", "exact": "new.example.org:443"})

    def test_only_lb_when_already_covered_or_host_independent(self):
        extra = deepcopy(self.matches[0])
        extra["headers"][1]["exact"] = "new.example.org"
        self.matches.append(extra)
        self.invoke("--direct", "--approve", self.invoke())
        self.assertEqual(self.writes, [self.lb])
        self.forms[self.lb]["spec"]["domains"].pop()
        self.matches.clear()
        self.invoke("--direct", "--approve", self.invoke())
        self.assertEqual(self.writes, [self.lb, self.lb])
        self.assertEqual(self.consumer_reads, 0)

    def test_reject_unsafe_predicates_and_target_conflict(self):
        for predicate in ({"presence": True}, {"regex": "^old.example.org$"}, {"regex": ".*"},
                          {"exact": "old.example.org", "invert_match": True},
                          {"exact": "old.example.org:80"}, {"exact": "new.example.org"}):
            self.matches[0]["headers"][1] = {"name": "Host", **predicate}
            with self.subTest(predicate=predicate), self.assertRaises(ValueError):
                self.invoke()
        self.matches[0]["headers"][1] = {"name": "Host", "exact": "old.example.org"}
        self.matches.append({"headers": [{"name": "Host", "exact": "new.example.org"}]})
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertFalse(self.writes)

    def test_reject_invalid_names_and_foreign_references(self):
        for name in ("*.example.org", "127.0.0.1", "localhost", "bad-.org", "bad.org:443", "old.example.org"):
            self.flags[3] = name
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.invoke()
        self.flags[3] = "new.example.org"
        self.ref["tenant"] = "foreign"
        with self.assertRaises(ValueError):
            self.invoke()
        self.ref["namespace"] = "outside"
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.reads[-1], self.lb)
        self.assertFalse(self.writes)

    def test_no_masks_or_secret_replay(self):
        for entry in ({"value": "[redacted]"}, {"value": "*****"}, {"secret_value": {"value": "hidden"}},
                      {"value": "string:///hidden"}):
            self.lb_spec["more_option"]["request_headers_to_add"] = [entry]
            with self.subTest(entry=entry), self.assertRaises(ValueError) as error:
                self.invoke()
            self.assertNotIn("hidden", str(error.exception))
        self.assertFalse(self.writes)

    def test_direct_and_full_state_required(self):
        digest = self.invoke()
        with self.assertRaises(ValueError):
            self.invoke("--approve", digest)
        self.matches[0]["headers"][0]["exact"] = "changed"
        with self.assertRaises(ValueError):
            self.invoke("--direct", "--approve", digest)
        self.assertFalse(self.writes)

    def test_route_readback_failure_stops_before_lb(self):
        digest = self.invoke()
        api = self.api

        def fail(method, url, body=None):
            if method == "PUT":
                body = deepcopy(body)
                body["spec"]["routes"][0]["match"].pop()
            return api(method, url, body)

        self.api = fail
        with self.assertRaises(ValueError):
            self.invoke("--direct", "--approve", digest)
        self.assertEqual(self.writes, [self.route])
        self.assertIn("partial", self.output.getvalue())

    def test_paired_literal_variants_preserve_each_template(self):
        for match in self.matches.copy():
            extra = deepcopy(match)
            extra["headers"][-1]["exact"] += ":443"
            self.matches.append(extra)
        self.invoke("--direct", "--approve", self.invoke())
        actual = self.forms[self.route]["spec"]["routes"][0]["match"]
        self.assertEqual(actual[:4], self.matches)
        self.assertEqual([m["headers"][-1]["exact"] for m in actual[4:]],
                         ["new.example.org", "new.example.org:443"])

    def test_expected_route_is_checked_before_read(self):
        self.ref["name"] = "unexpected"
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.reads, [self.lb])
        del self.lb_spec["routes"]
        self.flags = self.flags[:-2]
        self.invoke("--direct", "--approve", self.invoke())
        self.assertEqual(self.writes, [self.lb])
        self.assertNotIn(self.route, self.reads)

    def test_do_not_copy_credential_headers(self):
        for name in ("Authorization", "Cookie", "X-API-Key", "X-Auth-Token"):
            self.matches[0]["headers"][0]["name"] = name
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.invoke()
            self.assertNotIn(name, self.output.getvalue())
        self.assertFalse(self.writes)

    def test_lb_drift_between_writes(self):
        digest = self.invoke()
        api = self.api

        def drift(method, url, body=None):
            if method == "PUT":
                self.lb_spec["domains"].append("drift.example.org")
            return api(method, url, body)

        self.api = drift
        with self.assertRaises(ValueError):
            self.invoke("--direct", "--approve", digest)
        self.assertEqual(self.writes, [self.route])
        self.assertNotIn("drift.example.org", self.output.getvalue())

    def test_shared_consumer_summary_binds_hidden_references(self):
        self.consumers.append({"kind": "hidden", "name": "hidden", "namespace": "hidden", "uid": "hidden"})
        digest = self.invoke()
        self.assertIn('"other": 1', self.output.getvalue())
        self.assertIn("selected load balancer present: True", self.output.getvalue())
        self.assertIn("shared route", self.output.getvalue())
        self.consumers.reverse()
        self.assertEqual(digest, self.invoke())
        self.consumers[0]["uid"] = "changed"
        with self.assertRaises(ValueError):
            self.invoke("--direct", "--approve", digest)
        self.assertFalse(self.writes)

    def test_no_reported_consumers_then_drift_before_route_write(self):
        self.consumers.clear()
        digest = self.invoke()
        self.assertIn("No consumers reported", self.output.getvalue())
        api = self.api

        def drift(method, url, body=None):
            if self.consumer_reads == 2:
                self.consumers.append({"kind": "virtual_host", "name": "hidden"})
            return api(method, url, body)

        self.api = drift
        with self.assertRaisesRegex(ValueError, "Route consumers changed"):
            self.invoke("--direct", "--approve", digest)
        self.assertFalse(self.writes)

    def test_virtual_host_must_match_selected_load_balancer_and_scope(self):
        host = self.consumers[0] | {"kind": "virtual_host", "name": "ves-io-http-loadbalancer-web"}
        self.consumers.append(host)
        self.invoke()
        self.assertIn("generated virtual host present: True", self.output.getvalue())
        self.assertNotIn("shared route", self.output.getvalue())
        for field in ("name", "tenant", "namespace"):
            with self.subTest(field=field):
                self.output = io.StringIO()
                self.consumers[1] = host | {field: "hidden"}
                self.invoke()
                self.assertIn("generated virtual host present: False", self.output.getvalue())
                self.assertIn("shared route", self.output.getvalue())
                self.assertNotIn("hidden", self.output.getvalue())

    def test_verify_released_digest_and_reject_drift_without_writes(self):
        # Original preview digest for this fixture before read-only verification was added.
        digest = "08f1add9b9ce58a642ef90769c59e37d3f8143e3f18e567e7d277b5ce1d0fdfe"
        self.assertEqual(self.invoke(), digest)
        flags = ("--verify", digest, "--added-matches", "1")
        extra = deepcopy(self.matches[0])
        extra["headers"][1]["exact"] = "new.example.org"
        self.matches.append(extra)
        with self.assertRaises(ValueError):
            self.invoke(*flags)
        self.lb_spec["domains"].append("new.example.org")
        self.invoke(*flags)
        self.assertIn("Verified complete hostname plan", self.output.getvalue())
        with self.assertRaises(ValueError):
            self.invoke(*flags[:-1], "0")
        extra["headers"][0]["exact"] = "changed"
        with self.assertRaises(ValueError):
            self.invoke(*flags)
        self.assertIn("Declared additions reproduced from current configuration: False", self.output.getvalue())
        extra["headers"][0]["exact"] = "hidden"
        self.forms[self.lb]["metadata"]["annotations"]["note"] = "changed"
        with self.assertRaises(ValueError):
            self.invoke(*flags)
        self.assertFalse(self.writes)

    def test_verify_preserves_zero_and_two_match_counts(self):
        paired = deepcopy(self.matches[0])
        paired["headers"][1]["exact"] += ":443"
        self.matches.append(paired)
        digest = self.invoke()
        self.invoke("--direct", "--approve", digest)
        self.writes.clear()
        self.invoke("--verify", digest, "--added-matches", "2")
        self.forms[self.lb]["spec"]["domains"].pop()
        digest = self.invoke()
        self.forms[self.lb]["spec"]["domains"].append("new.example.org")
        self.invoke("--verify", digest, "--added-matches", "0")
        self.assertFalse(self.writes)

    def test_verify_rejects_malformed_or_write_flags_before_reads(self):
        verify = ("--verify", "a" * 64, "--added-matches", "1")
        for flags in (verify[:2], verify[2:], (*verify, *verify[:2]), (*verify, *verify[2:]),
                      (*verify, "--direct"), (*verify, "--approve", "a" * 64),
                      ("--verify", "bad", *verify[2:]), (*verify[:-1], "3")):
            with self.subTest(flags=flags), self.assertRaises((ValueError, SystemExit)):
                self.invoke(*flags)
        self.assertFalse(self.reads or self.writes)

    def test_audit_only_after_failed_verification_never_authorizes(self):
        stamp = ("--audit-at", "2024-01-01T00:00:00Z")
        digest = self.invoke()
        self.invoke("--direct", "--approve", digest)
        self.writes.clear()
        flags = ("--verify", digest, "--added-matches", "1")
        with patch.object(xc.monitor, "hostname_audit", return_value={"added_lines": 1}) as audit:
            for bad in (stamp, (*flags, "--audit-at", "bad"), (*stamp, "--approve", digest, "--direct")):
                with self.assertRaises(ValueError):
                    self.invoke(*bad)
            self.invoke(*flags, *stamp)
            audit.assert_not_called()
            self.forms[self.lb]["metadata"]["annotations"]["note"] = "changed"
            with self.assertRaisesRegex(ValueError, "Readback does not match"):
                self.invoke(*flags, *stamp)
            self.assertIn("Declared additions reproduced from current configuration: True", self.output.getvalue())
            audit.assert_called_once()
            self.assertFalse(self.writes)

    def test_exact_empty_option_drift_explains_but_never_passes_verification(self):
        digest = self.invoke()
        self.invoke("--direct", "--approve", digest)
        self.writes.clear()
        spec = self.forms[self.lb]["spec"]
        spec["more_option"].update(enable_http10={}, no_request_limit_per_connection={})
        spec["routes"][0]["route_state_enabled"] = {}
        flags = ("--verify", digest, "--added-matches", "1")
        with self.assertRaisesRegex(ValueError, "Readback does not match"):
            self.invoke(*flags)
        for option in ("spec.more_option.enable_http10", "spec.more_option.no_request_limit_per_connection",
                       "spec.routes[0].route_state_enabled"):
            self.assertIn(option, self.output.getvalue())
        for change in ({"unrelated": {}}, {"enable_http10": {"unexpected": True}}):
            self.output = io.StringIO()
            with patch.dict(spec["more_option"], change), self.assertRaises(ValueError):
                self.invoke(*flags)
            self.assertNotIn("unapproved server-recorded options", self.output.getvalue())
        self.assertFalse(self.writes)
