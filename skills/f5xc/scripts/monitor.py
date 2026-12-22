"""Namespace-scoped F5 XC monitoring. Only validated fields leave this module."""

from datetime import datetime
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


def audit_scope(namespace, lb):
    if namespace == "system" or not _NAME.fullmatch(namespace) or not _NAME.fullmatch(lb):
        raise ValueError("Audit requires one application namespace and load balancer.")


def audit_time(stamp):
    try:
        if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", stamp):
            return int(datetime.fromisoformat(stamp).timestamp())
    except ValueError:
        pass
    raise ValueError("Use a UTC update time YYYY-MM-DDTHH:MM:SSZ.")


def hostname_audit(request, namespace, lb, hostname, when):
    audit_scope(namespace, lb)
    path = f"/public/namespaces/{namespace}/http_loadbalancers/{lb}"
    body = {"query": f'{{req_path="{path}",method="PUT"}}',
            "start_time": str(when - 30), "end_time": str(when + 30), "limit": 2}
    response = request("POST", f"/api/data/namespaces/{namespace}/audit_logs", body)
    reason = "Invalid audit response."
    try:
        hits = _number(response["total_hits"])
        if hits != 1:
            reason = "No matching audit update." if not hits else "Multiple matching audit updates."
            raise ValueError
        raw, = response["logs"]
        row = json.loads(raw)
        reason = "Audit event outside the requested scope or unsuccessful."
        if (row["namespace"] != namespace or row["req_path"] != path or row["method"] != "PUT"
                or not 200 <= _number(row["rsp_code"]) < 300 or not row["time"].endswith("Z")
                or abs(datetime.fromisoformat(row["time"]).timestamp() - when) > 30):
            raise ValueError
        reason = "Successful update has a missing or unsupported audit diff."
        field = r"(?:[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}\.)?oper_diff"
        key, = [k for k in row if re.fullmatch(field, k)]
        lines = row[key].splitlines()
        if lines[0].startswith("---") and lines[1].startswith("+++"):
            lines = lines[2:]
        if not lines[0].startswith("@@ "):
            raise ValueError
        added = [line[1:].strip() for line in lines if line.startswith("+")]
        removed = [line[1:].strip() for line in lines if line.startswith("-")]
        if not added and not removed:
            raise ValueError
        # JSON may also add a comma to the preceding list element.
        single = not removed and len(added) == 1
        comma = (len(removed) == 1 and len(added) == 2 and re.fullmatch(r'"[a-zA-Z0-9.-]+"', removed[0])
                 and added[0] == removed[0] + ",")
        standalone = bool(single or comma) and added[-1] in (json.dumps(hostname), "- " + hostname)
        literal = re.compile(r"(?<![\w.*-])" + re.escape(hostname) + r"(?![\w.-])")
        return {"added_lines": len(added), "removed_lines": len(removed),
                "only_standalone_hostname_added": standalone,
                "expected_hostname_on_added_line": any(literal.search(line) for line in added)}
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError):
        raise ValueError(reason) from None
