import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import f5xc as xc


class Safety(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "patch.json"
        self.file.write_text('{"domains":["example.org"]}')
        self.args = SimpleNamespace(action="update", resource="http-load-balancer", name="web",
                                    namespace="demo", file=self.file, impact="example.org",
                                    approve=None, direct=True, replace_values=False)
        self.form = {"metadata": {"name": "web", "namespace": "demo", "labels": {"team": "blue"}},
                     "spec": {"domains": ["example.com"], "keep": True}}
        self.api = Mock(return_value={"replace_form": self.form})
        self.target = ["demo", "demo.console.ves.volterra.io"]

    def run_change(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            xc.change(self.api, self.args, self.target, "/api/object/web", "/api/object")
        return out.getvalue().strip().split()[-1]

    def test_apply_and_verify(self):
        self.args.approve = self.run_change()
        self.api.side_effect = [self.api.return_value, self.api.return_value, {},
                                {"replace_form": self.form | {"spec": {"domains": ["example.org"], "keep": True}}}]
        self.run_change()
        method, _, body = self.api.call_args_list[-2].args
        self.assertEqual(method, "PUT")
        self.assertTrue(body["spec"]["keep"])
        self.assertEqual(body["metadata"], self.form["metadata"])

    def test_stale_or_other_tenant(self):
        self.args.approve = self.run_change()
        self.target[0] = "other"
        with self.assertRaises(ValueError):
            self.run_change()
        self.target[0] = "demo"
        self.api.side_effect = [self.api.return_value, {"replace_form": self.form | {"spec": {}}}]
        with self.assertRaises(ValueError):
            self.run_change()
        self.assertTrue(all(c.args[0] == "GET" for c in self.api.call_args_list))

    def test_rrset(self):
        self.args.resource = "rrset"
        self.args.zone, self.args.group, self.args.rtype = "example.org", "base", "A"
        rr = {"a_record": {"name": "web", "values": ["192.0.2.1", "192.0.2.2"]}, "ttl": 300}
        self.api.return_value = {"rrset": rr}
        for change in ({"name": "other"}, {"values": ["192.0.2.3"]}):
            self.file.write_text(json.dumps({"a_record": change}))
            with self.assertRaises(ValueError):
                self.run_change()
        self.file.write_text('{"ttl":600}')
        self.args.approve = self.run_change()
        self.api.side_effect = [self.api.return_value, self.api.return_value, {}, {"rrset": rr | {"ttl": 600}}]
        self.run_change()
        self.assertEqual(self.api.call_args_list[-2].args[2]["rrset"]["a_record"], rr["a_record"])

    def test_create_delete(self):
        self.args.action = "create"
        self.api.side_effect = [xc.Status(404)] * 3 + [{}, {"replace_form": self.form | {"spec": {"domains": ["example.org"]}}}]
        self.args.approve = self.run_change()
        self.run_change()
        self.assertEqual(self.api.call_args_list[-2].args[:2], ("POST", "/api/object"))
        self.args.action, self.args.approve, self.args.file = "delete", None, None
        self.api.side_effect = [self.api.return_value] * 3 + [{}, xc.Status(404)]
        self.args.approve = self.run_change()
        self.run_change()
        self.assertTrue(self.api.call_args_list[-2].args[2]["fail_if_referred"])

    def test_uncertain_write_stops(self):
        self.args.approve = self.run_change()
        self.api.side_effect = [self.api.return_value, self.api.return_value, TimeoutError()]
        with self.assertRaises(TimeoutError):
            self.run_change()
        self.assertEqual([c.args[0] for c in self.api.call_args_list], ["GET", "GET", "GET", "PUT"])

    def test_host_and_conflicting_context(self):
        folder = self.file.parent
        (folder / ".f5xc-profile").write_text("demo")
        with patch.object(xc, "HOME", folder), patch.object(Path, "cwd", return_value=folder):
            for host in ("fake.invalid", "demo.console.ves.volterra.io@bad.example", self.target[1]):
                (folder / "demo.json").write_text(json.dumps({"host": host, "namespaces": ["demo"]}))
                if host == self.target[1]:
                    self.assertEqual(xc.profile(None)[1], host)
                else:
                    with self.assertRaises(ValueError):
                        xc.profile(None)
            with self.assertRaises(ValueError):
                xc.profile("other")

    def test_native_store(self):
        store = Mock()
        store.get_password.side_effect = [None, "dummy", None]
        with patch.object(xc, "backend", return_value=store), patch("sys.stdin.isatty", return_value=True), patch("getpass.getpass", return_value="dummy"):
            xc.credential(*self.target, enroll=True)
            store.set_password.assert_called_once_with("f5xc/" + self.target[1], "demo", "dummy")
            with self.assertRaises(ValueError):
                xc.credential("other", self.target[1])

    def test_no_redirect(self):
        with patch("http.client.HTTPSConnection") as conn:
            conn.return_value.getresponse.return_value.status = 302
            with self.assertRaises(xc.Status):
                xc.client(self.target[1], "dummy")("GET", "/api/test")
            self.assertEqual(conn.call_count, 1)

    def test_redact(self):
        for value in ({"password": "dummy"}, {"x": ["string:///dummy"]}, {"headers": ["dummy"]}):
            self.assertNotIn("dummy", str(xc.redact(value)))

    def test_removed_fields(self):
        old = {"primary": {"disabled": {}}}
        new = xc.merge(old, {"primary": {"disabled": None}})
        self.assertFalse(xc.removed_fields_absent(old, old, new))
        self.assertTrue(xc.removed_fields_absent(new, old, new))
