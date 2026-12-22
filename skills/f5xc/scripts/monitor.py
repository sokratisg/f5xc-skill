"""Namespace-scoped F5 XC monitoring. Only validated fields leave this module."""

import hashlib
import json
import re
import time

_ENDPOINTS = {
    "logs": "access_logs",
    "events": "app_security/events",
    "metrics": "access_logs/aggregation",
}
_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
VIRTUAL_HOST_PREFIX = "ves-io-http-loadbalancer-"


def _number(value):
    if not re.fullmatch(r"[0-9]{1,20}", str(value)):
        raise ValueError("Invalid monitoring counter")
    return int(value)


def _summary(raw, vh):
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            raise ValueError("Invalid monitoring record") from None
    if not isinstance(raw, dict) or raw.get("vh_name", vh) != vh:
        raise ValueError("Unexpected monitoring record or virtual host")
    result = {}
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,9})?Z", str(raw.get("time"))):
        result["time"] = raw["time"]
    code = str(raw.get("rsp_code"))
    if re.fullmatch(r"0|[1-5][0-9]{2}", code):
        result["rsp_code"] = int(code)
    request_id = raw.get("req_id")
    if isinstance(request_id, str) and request_id:
        result["correlation"] = hashlib.sha256(request_id.encode()).hexdigest()[:16]
    for key in ("action", "waf_action"):
        action = str(raw.get(key)).upper()
        if action in ("BLOCK", "BLOCKED", "ALLOW", "DENY", "REPORT", "WAF_BLOCK", "WAF_ALLOW", "WAF_REPORT"):
            result[key] = action
    event = str(raw.get("sec_event_type")).upper().removesuffix("_SEC_EVENT")
    if event in ("WAF", "L7_POLICY", "JS_CHALLENGE", "CAPTCHA_CHALLENGE", "MALICIOUS_USER", "BOT_DEFENSE", "RATE_LIMIT"):
        result["event"] = event
    return result


def query(request, kind, namespace, lb, minutes):
    """Query one HTTP load balancer for the last 1–60 whole minutes."""
    if kind not in _ENDPOINTS or type(minutes) is not int or not 1 <= minutes <= 60:
        raise ValueError("Choose logs, events or metrics and a 1–60 minute window")
    # F5 can aggregate all namespaces for security queries in system.
    if not _NAME.fullmatch(namespace) or namespace == "system":
        raise ValueError("Monitoring requires an application namespace")
    name = lb.removeprefix(VIRTUAL_HOST_PREFIX)
    if not _NAME.fullmatch(name):
        raise ValueError("Invalid HTTP load balancer name")
    vh = VIRTUAL_HOST_PREFIX + name
    end = int(time.time())
    body = {"query": f'{{vh_name="{vh}"}}', "start_time": str(end - minutes * 60), "end_time": str(end)}
    if kind == "metrics":
        body["aggs"] = {"traffic": {"date_aggregation": {"step": "1m"}}}
    else:
        body.update(limit=100, sort="DESCENDING")
    response = request("POST", f"/api/data/namespaces/{namespace}/{_ENDPOINTS[kind]}", body)
    try:
        result = {"total_hits": _number(response["total_hits"])}
        if kind == "metrics":
            buckets = response["aggs"]["traffic"]["date_aggregation"]["buckets"]
            if not isinstance(buckets, list) or len(buckets) > minutes + 1:
                raise ValueError("Unexpected monitoring buckets")
            result["access_logs_per_minute"] = [
                {"time_ms": _number(b["time"]), "count": _number(b["count"])} for b in buckets
            ]
        else:
            rows = response[kind]
            if not isinstance(rows, list) or len(rows) > 100:
                raise ValueError("Unexpected monitoring records")
            result[kind] = [_summary(row, vh) for row in rows]
            result["truncated"] = result["total_hits"] > len(rows)
        return result
    except (KeyError, TypeError):
        raise ValueError("Unexpected F5 monitoring response") from None
