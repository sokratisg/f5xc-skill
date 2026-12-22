# /// script
# requires-python = ">=3.11"
# dependencies = ["keyring==25.7.0"]
# ///
"""F5 Distributed Cloud operations. Run through uv with --no-config."""
import argparse
from collections import Counter
from copy import deepcopy
import difflib
import getpass
import hashlib
import http.client
import json
from pathlib import Path
import re
import secrets
import sys
import warnings

sys.path.insert(0, str(Path(__file__).resolve().parent))
import monitor
from resources import RESOURCES, READ_ONLY, RR_TYPES, path, create_path

HOME = Path.home() / ".config" / "f5xc"
HOST = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.console\.ves\.volterra\.io"
PRIVATE = re.compile(r"password|secret|token|private.?key|authorization|cookie|credential|api.?key|passphrase|inline_bytes|cleartext|sensitive|headers?|annotations|user_data|pem|encoded|tsig_key_value|inline_string|pass_?word|client_key|raw_data", re.I)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def profile(alias):
    for directory in (Path.cwd(), *Path.cwd().parents):
        marker = directory / ".f5xc-profile"
        if marker.is_file():
            hint = marker.read_text().strip()
            require(not alias or hint == alias, "Conflicting tenant selection. Confirm the intended project.")
            alias = hint
            break
    require(alias and re.fullmatch("[a-z0-9][a-z0-9-]{0,62}", alias), "Specify a valid --profile.")
    config = json.loads((HOME / (alias + ".json")).read_text())
    host, limits = config["host"], config["namespaces"]
    require(re.fullmatch(HOST, host), "Invalid F5 console host.")
    require(isinstance(limits, list) and all(isinstance(n, str) for n in limits), "Invalid namespace list.")
    return alias, host, limits


def backend():
    if sys.platform == "darwin":
        from keyring.backends.macOS import Keyring
    elif sys.platform == "win32":
        from keyring.backends.Windows import WinVaultKeyring as Keyring
    elif sys.platform == "linux":
        from keyring.backends.SecretService import Keyring
    else:
        raise ValueError("No supported native credential store.")
    return Keyring()


def credential(alias, host, enroll=False):
    store = backend()
    service = "f5xc/" + host
    token = store.get_password(service, alias)
    if enroll:
        require(not token, "Entry already exists. Manage it in the native credential store.")
        require(sys.stdin.isatty(), "Enroll in an interactive local terminal.")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            token = getpass.getpass(f"New API token for {alias} ({host}): ")
    require(token and re.fullmatch(r"[!-~]+", token), "Missing or invalid credential. Run enroll locally.")
    if enroll:
        store.set_password(service, alias, token)
        require(store.get_password(service, alias) == token, "Could not verify keychain entry.")
        return
    return token


class Status(Exception):
    pass


def client(host, token):
    def request(method, url, body=None):
        require(url.startswith("/api/") and ".." not in url and "//" not in url, "Invalid path.")
        conn = http.client.HTTPSConnection(host, timeout=30)
        try:
            conn.request(method, url, None if body is None else json.dumps(body).encode(),
                         {"Authorization": "APIToken " + token, "Content-Type": "application/json"})
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                raise Status(response.status)
            data = response.read(16777217)
            require(len(data) <= 16777216, "Response too large. Narrow the request.")
            return json.loads(data or b"{}")
        finally:
            conn.close()
    return request


def redact(value):
    if isinstance(value, dict):
        return {k: "[redacted]" if PRIVATE.search(k) and v else redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str) and re.search(r"string:///|-----BEGIN |(?:bearer|apitoken) |(?:password|token|secret)=", value, re.I):
        return "[redacted]"
    return value


def pretty(value):
    return json.dumps(value, sort_keys=True, indent=2)


def removed_fields_absent(actual, old, new):
    if not isinstance(old, dict) or not isinstance(new, dict):
        return True
    return not (old.keys() - new.keys()) & actual.keys() and all(
        removed_fields_absent(actual[k], old[k], new[k]) for k in old.keys() & new.keys()
    )


def contains(actual, expected):
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(k in actual and contains(actual[k], v) for k, v in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and len(actual) == len(expected) and all(map(contains, actual, expected))
    return type(actual) is type(expected) and actual == expected


def merge(current, patch):
    if isinstance(current, dict) and isinstance(patch, dict):
        result = current.copy()
        for k, v in patch.items():
            if v is None:
                result.pop(k, None)
            else:
                result[k] = merge(result.get(k), v)
        return result
    return patch


def replacement(request, url, namespace, name, tenant=None):
    response = request("GET", url + "?response_format=GET_RSP_FORMAT_FOR_REPLACE")
    form = response["replace_form"]
    require(form and form["metadata"]["name"] == name and
            form["metadata"]["namespace"] == namespace, "Unexpected replacement identity.")
    if tenant:
        owner = ((response.get("system_metadata") or {}).get("tenant") or
                 (response.get("metadata") or {}).get("tenant") or form["metadata"].get("tenant"))
        if not owner:
            owner = request("GET", url)["system_metadata"]["tenant"]
        require(owner == tenant, "Unexpected custom route tenant.")
    return form


def plan_digest(plan):
    return hashlib.sha256(pretty(plan).encode()).hexdigest()


def approved(args, plan):
    digest = plan_digest(plan)
    if not args.approve:
        print("Preview only. Approval digest:", digest)
        return False
    require(args.direct and secrets.compare_digest(args.approve, digest), "Missing ownership confirmation or stale approval.")
    return True


def safe_replacement(value):
    # Header settings can be replayed privately, but nested secrets and masks cannot.
    if isinstance(value, dict):
        if value.keys() & {"value", "exact", "regex", "presence"} and PRIVATE.search(value.get("name", "")):
            return False
        for key, child in value.items():
            if child and key != "annotations" and PRIVATE.search(key.replace("header", "")):
                return False
            if key in ("request_headers_to_add", "response_headers_to_add") and child:
                if any(not entry.get("value") for entry in child):
                    return False
            if not safe_replacement(child):
                return False
        return True
    if isinstance(value, list):
        return all(map(safe_replacement, value))
    if isinstance(value, str):
        return redact(value) == value and not re.search(r"redacted|masked|\*{3,}|^x{4,}$|[<\[]hidden[>\]]", value, re.I)
    return True


def fqdn(name):
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    require(len(name) <= 253 and re.fullmatch(rf"(?:{label}\.)+[a-z]{{2,63}}", name),
            "Use an exact lower-case DNS hostname.")


def append_matches(spec, source, hostname):
    routes = spec["routes"]
    require(len(routes) == 1, "Expected one custom route entry.")
    matches = routes[0].get("match", [])
    templates, targets = {}, {}
    host_count = 0
    for i, match in enumerate(matches):
        headers = match.get("headers", [])
        hosts = [h for h in headers if h["name"].lower() in ("host", ":authority")]
        if not hosts:
            continue
        require(len(hosts) == 1, "Multiple host predicates.")
        host_count += 1
        host = hosts[0]
        require(host.get("invert_match", False) is False and
                set(host) - {"name", "invert_match"} in ({"exact"}, {"regex"}), "Unsupported host predicate.")
        if "regex" in host:
            literal = host["regex"][1:-1].replace(r"\.", ".")
            require(host["regex"] == "^" + literal.replace(".", r"\.") + "$", "Expected an anchored literal host.")
        else:
            literal = host["exact"]
        name = literal.removesuffix(":443")
        fqdn(name)
        if name not in (source, hostname):
            continue
        suffix = literal[len(name):]
        if name == source:
            require(suffix not in templates, "Ambiguous source alternatives.")
            templates[suffix] = (i, headers.index(host))
        else:
            require(suffix not in targets, "Ambiguous target alternatives.")
            targets[suffix] = match
    if not host_count:
        return []
    require(host_count == len(matches) and templates, "Missing or ambiguous source host.")
    require(targets.keys() <= templates.keys(), "Conflicting target port.")
    additions = []
    for suffix, (i, j) in templates.items():
        extra = deepcopy(matches[i])
        header = extra["headers"][j]
        header.pop("regex", None)
        header["exact"] = hostname + suffix
        require(len(header["exact"]) <= 256, "Host match too long.")
        if suffix in targets:
            require(targets[suffix] == extra, "Conflicting target match.")
            continue
        require(len(matches) < 16, "Route match limit reached.")
        matches.append(extra)
        additions.append((i, j, suffix))
    return additions


def match_summary(match, index):
    headers = match["headers"]
    host = headers[index]
    kind = "exact" if "exact" in host else "anchored literal"
    method = match.get("http_method")
    if method not in ("ANY", "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH", "COPY"):
        method = "unspecified"
    style = next((key for key in ("path", "prefix", "regex") if key in match.get("path", {})), "unspecified")
    return (f"{host['name'].lower()} {kind}, method {method}, path type {style}, "
            f"{len(headers) - 1} other headers, {len(match.get('query_params', []))} query predicates")


def route_consumers(request, route):
    refs = request("GET", route + "?response_format=GET_RSP_FORMAT_REFERRING_OBJECTS").get("referring_objects")
    require(isinstance(refs, list) and all(isinstance(r, dict) for r in refs), "Missing route consumer list.")
    return sorted(refs, key=pretty)


def _only_empty_option_drift(plan, lb, digest):
    candidate = deepcopy(plan)
    for state in candidate[4:6]:  # Before and after replacement forms.
        spec = state[lb]["spec"]
        options = spec.get("more_option")
        if not isinstance(options, dict) or len(spec.get("routes", [])) != 1:
            return False
        if (options.pop("enable_http10", None) != {} or
                options.pop("no_request_limit_per_connection", None) != {} or
                spec["routes"][0].pop("route_state_enabled", None) != {}):
            return False
    return secrets.compare_digest(digest, plan_digest(candidate))


def add_hostname(request, args, target):
    source, hostname, ns = args.source, args.hostname, args.namespace
    fqdn(source)
    fqdn(hostname)
    lb = path("http-load-balancer", ns, args.name)
    before = {lb: replacement(request, lb, ns, args.name)}
    spec = before[lb]["spec"]
    domains = spec["domains"]
    if args.verify:
        # Undo only the declared suffixes in memory, then reproduce the original plan.
        current = deepcopy(before)
        require(domains[-1:] == [hostname], "Expected appended domain missing.")
        domains.pop()
    require(isinstance(domains, list) and domains.count(source) == 1 and len(domains) < 32,
            "Expected one source domain and space for another domain.")
    require(all("*" not in name and name.lower().rstrip(".") != hostname for name in domains),
            "Wildcard or existing target domain.")
    routes = spec.get("routes", [])
    writes = []
    require(bool(routes) == bool(args.route), "Specify --route for an existing custom route only.")
    if routes:
        require(len(routes) == 1 and "custom_route_object" in routes[0] and "route_state_disabled" not in routes[0],
                "Expected one enabled custom route reference.")
        ref = routes[0]["custom_route_object"]["route_ref"]
        require(ref["namespace"] == ns and ref["name"] == args.route, "Unexpected custom route reference.")
        route = path("route", ns, args.route)
        before[route] = replacement(request, route, ns, ref["name"], ref.get("tenant"))
        if args.verify:
            current[route] = deepcopy(before[route])
            if args.added_matches:
                matches = before[route]["spec"]["routes"][0]["match"]
                require(len(matches) >= args.added_matches, "Expected appended matches missing.")
                del matches[-args.added_matches:]
    after = deepcopy(before)
    after[lb]["spec"]["domains"].append(hostname)
    if routes:
        additions = append_matches(after[route]["spec"], source, hostname)
        if additions:
            writes.append(route)
    writes.append(lb)
    require(all(safe_replacement(after[url]) for url in writes), "Sensitive or masked replacement. Use the owning workflow.")
    consumers = route_consumers(request, route) if routes and additions else None
    plan = [target, args.action, source, hostname, before, after, writes, consumers, args.impact]
    if args.verify:
        reproduced = pretty(current) == pretty(after)
        if not reproduced or not secrets.compare_digest(args.verify, plan_digest(plan)):
            print("Declared additions reproduced from current configuration:", reproduced, file=sys.stderr)
            if reproduced and routes and _only_empty_option_drift(plan, lb, args.verify):
                print("Only unapproved server-recorded options differ: spec.more_option.enable_http10, "
                      "spec.more_option.no_request_limit_per_connection, spec.routes[0].route_state_enabled "
                      "(all empty objects).", file=sys.stderr)
            if args.audit_at:
                print("Readback mismatch. Checking the load balancer update only.", file=sys.stderr)
                summary = monitor.hostname_audit(request, ns, args.name, hostname, args.audit_at, domains)
                print("Audit diff evidence only:", json.dumps(summary, sort_keys=True))
            raise ValueError("Readback does not match the approved plan. Inspect current state.")
        print("Verified complete hostname plan by readback.")
        return

    print("Source:", source, "impact:", json.dumps(args.impact))
    if routes and additions:
        known = ("http_loadbalancer", "virtual_host", "route")
        counts = Counter(r["kind"] if r.get("kind") in known else "other" for r in consumers)

        def present(kind, name):
            return bool(ref.get("tenant")) and any(
                r.get("kind") == kind and r.get("name") == name and r.get("namespace") == ns
                and r.get("tenant") == ref["tenant"] for r in consumers)

        selected = present("http_loadbalancer", args.name)
        generated = present("virtual_host", monitor.VIRTUAL_HOST_PREFIX + args.name)
        print("Route consumers:", json.dumps(counts, sort_keys=True), "selected load balancer present:", selected,
              "generated virtual host present:", generated)
        if not consumers:
            print("No consumers reported. Ownership remains unverified.")
        elif not selected:
            print("Selected load balancer not directly listed. Check indirect references.")
        if len(consumers) > 1 and not (len(consumers) == 2 and selected and generated):
            print("Potentially shared route. Check unexpected or ambiguous consumers.")
        print("Verify ownership and impact for all consumers before approval.")
        for i, j, suffix in additions:
            match = before[route]["spec"]["routes"][0]["match"][i]
            print("PUT", route, f"append copy of routes[0].match[{i}] ({match_summary(match, j)})",
                  f"with headers[{j}] exact host", hostname + suffix)
    elif routes:
        print("Unchanged route:", route)
    print("PUT", lb, "append domain", hostname)
    print("Rollback after review: restore prior configuration through the owning workflow.")
    if not approved(args, plan):
        return

    def check():
        if routes:
            require(replacement(request, route, ns, ref["name"], ref.get("tenant")) == before[route],
                    "Unexpected route state. Inspect before retrying.")
        require(replacement(request, lb, ns, args.name) == before[lb],
                "Unexpected load balancer state. Inspect before retrying.")

    check()
    if consumers is not None:
        require(route_consumers(request, route) == consumers, "Route consumers changed. Preview again.")
    try:
        for url in writes:
            request("PUT", url, after[url])
            before[url] = after[url]
            check()
            print("Verified PUT", url)
    except Exception:
        print("Write may be partial. Inspect both resources before retrying.", file=sys.stderr)
        raise


def change(request, args, target, url, collection):
    rr = args.resource == "rrset"

    def read():
        try:
            if rr:
                return request("GET", url)
            return replacement(request, url, args.namespace, args.name)
        except Status as error:
            if error.args != (404,):
                raise
            return None

    before = read()
    creating = args.action == "create"
    require((before is None) == creating, "Resource exists or target is missing. Check the action.")
    identity = {"name": args.name, "namespace": args.namespace}
    if rr:
        identity = dict(dns_zone_name=args.zone, group_name=args.group, record_name=args.name, type=args.rtype)
    key = "rrset" if rr else "spec"
    old = None if creating else before[key]
    deleting = args.action == "delete"
    require(bool(args.file) != deleting, "Supply --file for create or update only.")
    if deleting:
        new = None
    else:
        patch = json.loads(Path(args.file).read_text())
        require(isinstance(patch, dict) and patch and key not in patch, "Use a nonempty spec or rrset fragment.")
        new = patch if creating else merge(old, patch)
        if rr:
            field = RR_TYPES[args.rtype]
            require(set(new) <= {field, "ttl", "description"} and
                    new.get(field, {}).get("name") == args.name, "Record name or type mismatch.")
            if not creating and not args.replace_values and "values" in old[field]:
                require(isinstance(new[field].get("values"), list) and all(v in new[field]["values"] for v in old[field].get("values", [])),
                        "Cannot drop sibling values. Use an explicit full record-set replacement.")

    require(redact(old) == old and redact(new) == new and "[redacted]" not in pretty([old, new]), "Sensitive fields cannot be safely previewed. Use the owning workflow.")
    require(old != new, "No change.")
    method = {"create": "POST", "update": "PUT", "delete": "DELETE"}[args.action]
    body = identity if deleting else (identity if rr else {"metadata": identity}) | {key: new}
    if rr and creating:
        body = {"dns_zone_name": args.zone, "group_name": args.group, "rrset": new}
    elif deleting:
        body = None if rr else dict(identity, fail_if_referred=True)
    elif not creating and not rr:
        meta = before["metadata"]
        body["metadata"].update({k: meta[k] for k in ("description", "labels", "annotations", "disable") if k in meta})
    endpoint = collection if creating else url
    print(method, endpoint, "target:", url, "impact:", json.dumps(args.impact))
    print("\n".join(difflib.unified_diff(pretty(old).splitlines(), pretty(new).splitlines(), "before", "after", lineterm="")))
    print("Rollback after review:", {"POST": "delete the created object", "PUT": "restore the previous configuration", "DELETE": "recreate from the prior configuration"}[method])
    if not approved(args, [target, method, endpoint, url, before, body, args.impact]):
        return
    require(read() == before, "State changed. Preview again.")
    try:
        request(method, endpoint, body)
        result = read()
        if deleting:
            require(result is None, "Deletion not verified.")
        else:
            require(result and contains(result.get(key), new) and
                    removed_fields_absent(result[key], old, new), "Verification failed.")
    except Exception:
        print("Write outcome unverified. Inspect current state before retrying.", file=sys.stderr)
        raise
    print("Verified", method, url)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("enroll")
    for action in ("list", "get", "create", "update", "delete", "logs", "events", "metrics", "add-hostname"):
        p = commands.add_parser(action)
        p.add_argument("namespace")
        if action in ("logs", "events", "metrics"):
            p.add_argument("lb")
            p.add_argument("--minutes", type=int, default=15)
            continue
        if action == "add-hostname":
            p.add_argument("name", metavar="LOAD_BALANCER")
            p.add_argument("--route", help="Expected custom route in the same namespace")
            p.add_argument("--source", required=True)
            p.add_argument("--hostname", required=True)
            p.add_argument("--audit-at", action="append", metavar="UTC", help="Inspect one failed verification's load balancer update")
            p.add_argument("--verify", action="append", metavar="DIGEST", help="Read back an approved hostname change without writing")
            p.add_argument("--added-matches", action="append", choices=("0", "1", "2"), help="Route matches appended in the preview")
        else:
            p.add_argument("resource", choices=sorted(RESOURCES))
            if action != "list":
                p.add_argument("name")
            for flag in ("zone", "group", "rtype"):
                p.add_argument("--" + flag)
        if action in ("create", "update", "delete"):
            p.add_argument("--file")
            p.add_argument("--replace-values", action="store_true", help="Allow removing DNS record values")
        if action in ("create", "update", "delete", "add-hostname"):
            p.add_argument("--impact", required=True)
            p.add_argument("--approve")
            p.add_argument("--direct", action="store_true", help="Confirmed outside IaC management")
    a = parser.parse_args()
    if a.action == "add-hostname" and (a.verify or a.added_matches or a.audit_at):
        require(len(a.verify or []) == len(a.added_matches or []) == 1
                and re.fullmatch("[0-9a-f]{64}", a.verify[0]) and a.approve is None and not a.direct,
                "Use --verify DIGEST and --added-matches once each without write flags.")
        a.verify, a.added_matches = a.verify[0], int(a.added_matches[0])
        require(a.route or not a.added_matches, "Nonzero --added-matches requires --route.")
        if a.audit_at:
            require(len(a.audit_at) == 1, "Supply one UTC update timestamp.")
            monitor.audit_scope(a.namespace, a.name)
            a.audit_at = monitor.audit_time(a.audit_at[0])
    alias, host, limits = profile(a.profile)
    print(f"Tenant {alias} ({host})", file=sys.stderr)
    if a.action == "enroll":
        credential(alias, host, True)
        print("Verified new native credential.")
        return
    require(not limits or a.namespace in limits, "Namespace outside profile scope.")
    if getattr(a, "resource", None) == "namespace" and limits:
        require(a.action == "get" and a.name in limits, "Restricted profile cannot enumerate namespaces.")
    token = credential(alias, host)
    request = client(host, token)
    if a.action == "add-hostname":
        return add_hostname(request, a, [alias, host])
    if hasattr(a, "lb"):
        data = monitor.query(request, a.action, a.namespace, a.lb, a.minutes)
    else:
        def resolve(name):
            return path(a.resource, a.namespace, name, zone=a.zone, group=a.group, rtype=a.rtype)
        url = resolve(getattr(a, "name", None))
        if a.action not in ("list", "get"):
            require(a.resource not in READ_ONLY, "Read-only resource.")
            return change(request, a, [alias, host], url, create_path(a.resource, a.namespace, a.name, zone=a.zone, group=a.group, rtype=a.rtype) if a.action == "create" else None)
        data = request("GET", url)
    print(pretty(redact(data)).replace(token, "[redacted]"))


if __name__ == "__main__":
    try:
        main()
    except Status as error:
        sys.exit(f"F5 HTTP {error.args[0]}. Stopped without retries.")
    except FileNotFoundError:
        sys.exit("Missing local profile or input file.")
    except Exception as error:
        sys.exit(str(error) if type(error) is ValueError else f"{type(error).__name__}: operation stopped, details withheld.")
