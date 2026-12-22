import json
import unittest
from unittest.mock import Mock, patch

from monitor import query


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
