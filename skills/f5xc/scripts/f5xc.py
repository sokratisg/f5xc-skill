# /// script
# requires-python = ">=3.11"
# dependencies = ["keyring==25.7.0"]
# ///
"""F5 Distributed Cloud operations. Run through uv with --no-config."""
import argparse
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


def change(request, args, target, url, collection):
    rr = args.resource == "rrset"

    def read():
        try:
            if rr:
                return request("GET", url)
            response = request("GET", url + "?response_format=GET_RSP_FORMAT_FOR_REPLACE")
            form = response["replace_form"]
            require(form and form["metadata"]["name"] == args.name and
                    form["metadata"]["namespace"] == args.namespace, "Unexpected replacement identity.")
            return form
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
    digest = hashlib.sha256(pretty([target, method, endpoint, url, before, body, args.impact]).encode()).hexdigest()
    print(method, endpoint, "target:", url, "impact:", json.dumps(args.impact))
    print("\n".join(difflib.unified_diff(pretty(old).splitlines(), pretty(new).splitlines(), "before", "after", lineterm="")))
    print("Rollback after review:", {"POST": "delete the created object", "PUT": "restore the previous configuration", "DELETE": "recreate from the prior configuration"}[method])
    if not args.approve:
        print("Preview only. Approval digest:", digest)
        return
    require(args.direct and secrets.compare_digest(args.approve, digest), "Missing ownership confirmation or stale approval.")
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
    for action in ("list", "get", "create", "update", "delete", "logs", "events", "metrics"):
        p = commands.add_parser(action)
        p.add_argument("namespace")
        if action in ("logs", "events", "metrics"):
            p.add_argument("lb")
            p.add_argument("--minutes", type=int, default=15)
            continue
        p.add_argument("resource", choices=sorted(RESOURCES))
        if action != "list":
            p.add_argument("name")
        for flag in ("zone", "group", "rtype"):
            p.add_argument("--" + flag)
        if action in ("create", "update", "delete"):
            p.add_argument("--file")
            p.add_argument("--impact", required=True)
            p.add_argument("--approve")
            p.add_argument("--replace-values", action="store_true", help="Allow removing DNS record values")
            p.add_argument("--direct", action="store_true", help="Confirmed outside IaC management")
    a = parser.parse_args()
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
