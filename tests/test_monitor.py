import json
import unittest
from unittest.mock import Mock, patch

from monitor import audit_time, hostname_audit, query


class MonitoringTest(unittest.TestCase):
    @patch("monitor.time.time", return_value=1800)
    def test_scoped_queries_and_redaction(self, clock):
        row = dict(req_id="private", path="private", src_ip="private", rsp_code="403",
                   sec_event_type="WAF_SEC_EVENT", action="block", waf_action="private")
        for kind, endpoint in (("logs", "access_logs"), ("events", "app_security/events")):
            request = Mock(return_value={kind: [json.dumps(row)], "total_hits": "130"})
            result = query(request, kind, "prod", "app", 5)
            request.assert_called_once_with("POST", f"/api/data/namespaces/prod/{endpoint}", {
                "query": '{vh_name="ves-io-http-loadbalancer-app"}',
                "start_time": "1500", "end_time": "1800", "limit": 100, "sort": "DESCENDING"})
            self.assertNotIn("private", json.dumps(result))
            self.assertTrue(result["truncated"])
            self.assertEqual(result[kind][0]["event"], "WAF")
            self.assertEqual(result[kind][0]["rsp_code"], 403)
            self.assertEqual(result[kind][0]["action"], "BLOCK")

    def test_traffic(self):
        buckets = [{"time": "123000", "count": "5", "sub_aggs": "private"}]
        request = Mock(return_value={"total_hits": "5", "aggs": {
            "traffic": {"date_aggregation": {"buckets": buckets}}}})
        result = query(request, "metrics", "prod", "ves-io-http-loadbalancer-app", 1)
        self.assertEqual(request.call_args.args[1], "/api/data/namespaces/prod/access_logs/aggregation")
        self.assertEqual(result, {"total_hits": 5, "access_logs_per_minute": [{"time_ms": 123000, "count": 5}]})

    def test_reject_unsafe_scope(self):
        request = Mock()
        for args in (("logs", "../all", "app", 1), ("events", "system", "app", 1),
                     ("logs", "prod", 'a"}', 1), ("metrics", "prod", "app", 61),
                     ("logs", "prod", "app", 0), ("delete", "prod", "app", 1)):
            with self.assertRaises(ValueError):
                query(request, *args)
        request.assert_not_called()

    def test_malformed_or_wrong_host(self):
        for row in ("private", {"vh_name": "private"}):
            with self.assertRaises(ValueError) as error:
                query(Mock(return_value={"logs": [row], "total_hits": "1"}), "logs", "prod", "app", 1)
            self.assertNotIn("private", str(error.exception))

    def test_scoped_audit_diff(self):
        stamp = "2024-01-01T00:00:00Z"
        row = dict(namespace="demo", req_path="/public/namespaces/demo/http_loadbalancers/web",
                   method="PUT", rsp_code=200, time=stamp, req_body="private", req_headers="private")
        diff = '--- before\n+++ after\n@@ -3,1 +3,2 @@\n-"private"\n+"private",\n+"new.example.org"'
        for key in ("oper_diff", "00000000-0000-0000-0000-000000000000.oper_diff"):
            request = Mock(return_value={"logs": [json.dumps(row | {key: diff})], "total_hits": "1"})
            result = hostname_audit(request, "demo", "web", "new.example.org", audit_time(stamp))
            self.assertEqual(result, {"added_lines": 2, "removed_lines": 1, "only_standalone_hostname_added": True,
                                      "structure": ["@@ 1", "- value#1", "+ value#1 ,", "+ target"],
                                      "expected_hostname_on_added_line": True})
            request.assert_called_once_with("POST", "/api/data/namespaces/demo/audit_logs", {
                "query": '{req_path="/public/namespaces/demo/http_loadbalancers/web",method="PUT"}',
                "start_time": "1704067170", "end_time": "1704067230", "limit": 2})

    def test_reject_unsafe_or_ambiguous_audit(self):
        stamp = "2024-01-01T00:00:00Z"
        args = ("demo", "web", "new.example.org", audit_time(stamp))
        request = Mock()
        for ns, lb in (("system", "web"), ("*", "web"), ("demo", 'web"}')):
            with self.assertRaises(ValueError):
                hostname_audit(request, ns, lb, *args[2:])
        request.assert_not_called()
        row = dict(namespace="demo", req_path="/public/namespaces/demo/http_loadbalancers/web",
                   method="PUT", rsp_code=200, time=stamp, oper_diff="@@ -1 +1 @@\n+private")
        for change in ({"req_path": "private"}, {"namespace": "private"}, {"method": "POST"},
                       {"rsp_code": "403"}, {"time": "2024-01-01T00:00:31Z"}, {"oper_diff": "private"}):
            request.return_value = {"logs": [json.dumps(row | change)], "total_hits": "1"}
            with self.assertRaises(ValueError) as error:
                hostname_audit(request, *args)
            self.assertNotIn("private", str(error.exception))
        for hits, reason in (("2", "Multiple"), ("0", "No matching")):
            request.return_value = {"logs": [], "total_hits": hits}
            with self.assertRaisesRegex(ValueError, reason):
                hostname_audit(request, *args)
        del row["oper_diff"]
        request.return_value = {"logs": [json.dumps(row)], "total_hits": "1"}
        with self.assertRaisesRegex(ValueError, "missing or unsupported"):
            hostname_audit(request, *args)
        for line, standalone in (('"new.example.org"', True), ('"private": "new.example.org"', False)):
            row["oper_diff"] = '---\n+++\n@@ -0,0 +1 @@\n+' + line
            request.return_value = {"logs": [json.dumps(row)], "total_hits": "1"}
            summary = hostname_audit(request, *args)
            self.assertEqual(summary["only_standalone_hostname_added"], standalone)
            self.assertNotIn("private", str(summary))

    def test_audit_structure_has_only_known_fields_and_local_value_labels(self):
        stamp = "2024-01-01T00:00:00Z"
        diff = """@@ -1,3 +1,3 @@ private
 system_metadata:
-  modificationTimestamp: 2024-01-01T00:00:00Z
+  modification_timestamp: 2024-01-01T00:00:01Z
   uid: 00000000-0000-0000-0000-000000000000
@@ -5,1 +5,2 @@
-{"domains":["old.example.org"],"private":"sensitive"}
+{"domains":["new.example.org","old.example.org"],"Authorization":"sensitive"}
+  - old.example.org"""
        row = dict(namespace="demo", req_path="/public/namespaces/demo/http_loadbalancers/web",
                   method="PUT", rsp_code=200, time=stamp, oper_diff=diff)
        request = Mock(return_value={"logs": [json.dumps(row)], "total_hits": "1"})
        result = hostname_audit(request, "demo", "web", "new.example.org", audit_time(stamp), ["old.example.org"])
        self.assertEqual(result["structure"], [
            "@@ 1", "  system_metadata:", "- modification_timestamp: timestamp#1",
            "+ modification_timestamp: timestamp#2", "  uid: uuid#3", "@@ 2",
            "- { domains: [ prior_domain#4 ] , field: value#5 }",
            "+ { domains: [ target , prior_domain#4 ] , field: value#5 }", "+ - prior_domain#6"])
        self.assertFalse(result["only_standalone_hostname_added"])
        self.assertTrue(result["expected_hostname_on_added_line"])
        row["oper_diff"] = "@@ -1,60 +1,61 @@\n" + " private\n" * 60 + "+  autoCert: private"
        request.return_value = {"logs": [json.dumps(row)], "total_hits": "1"}
        result = hostname_audit(request, "demo", "web", "new.example.org", audit_time(stamp))
        self.assertEqual(len(result["structure"]), 46)
        self.assertEqual(result["structure"][-2:], ["+ auto_cert: value#1", "..."])
