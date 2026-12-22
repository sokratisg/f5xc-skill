"""Named configuration endpoints from https://docs.f5.com/api/distributed-cloud/."""

import re
from urllib.parse import quote

_CONFIG = "/api/config/namespaces/{namespace}/"
_DNS = "/api/config/dns/namespaces/{namespace}/"
# F5's API uses "policys" and two distinct DNS prefixes.
RESOURCES = {
    "namespace": "/api/web/namespaces",
    "dns-domain": _CONFIG + "dns_domains",
    "dns-zone": _DNS + "dns_zones",
    "rrset": _DNS + "dns_zones/{zone}/rrsets/{group}",
    "dns-load-balancer": _DNS + "dns_load_balancers",
    "dns-lb-health-check": _DNS + "dns_lb_health_checks",
    "dns-lb-pool": _DNS + "dns_lb_pools",
    "health-check": _CONFIG + "healthchecks",
    "origin-pool": _CONFIG + "origin_pools",
    "http-load-balancer": _CONFIG + "http_loadbalancers",
    "rate-limiter": _CONFIG + "rate_limiters",
    "rate-limiter-policy": _CONFIG + "rate_limiter_policys",
    "route": _CONFIG + "routes",
    "service-policy": _CONFIG + "service_policys",
    "service-policy-rule": _CONFIG + "service_policy_rules",
    "service-policy-set": _CONFIG + "service_policy_sets",
    "waf-exclusion-policy": _CONFIG + "waf_exclusion_policys",
    "certificate": _CONFIG + "certificates",
    "app-firewall": _CONFIG + "app_firewalls",
    "api-definition": _CONFIG + "api_definitions",
    "api-group": "/api/web/namespaces/{namespace}/api_groups",
    "app-api-group": _CONFIG + "app_api_groups",
    "bot-defense-app-infrastructure": _CONFIG + "bot_defense_app_infrastructures",
}
READ_ONLY = {"namespace", "api-group", "service-policy-set"}
RR_TYPES = {
    kind: kind.lower() + "_record"
    for kind in "A AAAA ALIAS CAA CNAME MX NS PTR SRV TXT NAPTR AFSDB EUI48 EUI64 DS CDS LOC SSHFP TLSA CERT".split()
}
RR_TYPES["DNSLB"] = "lb_record"


def _check(value, pattern):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError("Invalid F5 resource path segment.")


def path(resource, namespace, name=None, *, zone=None, group=None, rtype=None):
    if not isinstance(resource, str) or resource not in RESOURCES:
        raise ValueError("Unknown F5 resource.")
    _check(namespace, r"[a-z0-9][a-z0-9-]*")
    if resource == "rrset":
        if namespace != "system" or not isinstance(rtype, str) or rtype not in RR_TYPES:
            raise ValueError("Use system and a supported uppercase RR type.")
        _check(zone, r"[a-z0-9-]+(?:\.[a-z0-9-]+)*")
        _check(group, r"[a-z](?:[-a-z0-9_]*[a-z0-9])?")
        _check(name, r"@|(?:\*|[A-Za-z0-9_-]+)(?:\.[A-Za-z0-9_-]+)*\.?")
        base = RESOURCES[resource].format(namespace=namespace, zone=zone, group=group)
        return f"{base}/{quote(name, safe='')}/{rtype}"
    if any(v is not None for v in (zone, group, rtype)):
        raise ValueError("RR selectors are only valid for rrset.")
    base = RESOURCES[resource].format(namespace=namespace)
    if name is None:
        return base
    _check(name, r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
    return f"{base}/{name}"


def create_path(resource, namespace, name, *, zone=None, group=None, rtype=None):
    if name is None or resource in READ_ONLY:
        raise ValueError("Creation requires a named writable resource.")
    item = path(resource, namespace, name, zone=zone, group=group, rtype=rtype)
    return item.rsplit("/", 2 if resource == "rrset" else 1)[0]
