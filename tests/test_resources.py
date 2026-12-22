import unittest

from resources import READ_ONLY, RESOURCES, create_path, path


class ResourceTests(unittest.TestCase):
    def test_collections(self):
        for resource in RESOURCES.keys() - READ_ONLY - {"rrset"}:
            with self.subTest(resource=resource):
                base = path(resource, "system")
                self.assertEqual(create_path(resource, "system", "obj"), base)
                self.assertEqual(path(resource, "system", "obj"), base + "/obj")
        self.assertEqual(path("dns-zone", "system"), "/api/config/dns/namespaces/system/dns_zones")
        self.assertEqual(path("service-policy", "app"), "/api/config/namespaces/app/service_policys")
        self.assertEqual(path("namespace", "system"), "/api/web/namespaces")
        for resource in READ_ONLY:
            with self.assertRaises(ValueError):
                create_path(resource, "system", "obj")

    def test_rrset(self):
        opts = dict(zone="example.org", group="default", rtype="TXT")
        base = "/api/config/dns/namespaces/system/dns_zones/example.org/rrsets/default"
        self.assertEqual(create_path("rrset", "system", "_acme", **opts), base)
        self.assertEqual(path("rrset", "system", "_acme", **opts), base + "/_acme/TXT")
        for override in ({"group": ".."}, {"zone": "x/y"}, {"rtype": "FAKE"}):
            with self.assertRaises(ValueError):
                path("rrset", "system", "www", **(opts | override))
        with self.assertRaises(ValueError):
            path("rrset", "other", "www", **opts)
        with self.assertRaises(ValueError):
            path("rrset", "system", **opts)

    def test_invalid_inputs(self):
        for value in ("", ".", "..", "a/b", "a%2fb", "a?b", "a#b", "a\nb", "a\\b"):
            with self.subTest(value=value):
                for args in ((value, "system"), ("route", value), ("route", "system", value)):
                    with self.assertRaises(ValueError):
                        path(*args)
        with self.assertRaises(ValueError):
            path("route", "system", zone="example.org")
