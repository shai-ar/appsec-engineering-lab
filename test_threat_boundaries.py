import unittest

from appsec import (approved_destination, approved_redirect, allowed_origin,
                    authorize_document, can_read, render_title, MAX_TEXT)


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.record = {"tenant": "a", "owner": "u"}
        self.principal = {"tenant": "a", "subject": "u", "scopes": ["documents:read"]}
        self.url = "https://api.example.com/doc"

    def test_malformed_object_identity_fails_closed(self):
        self.assertTrue(can_read("a", "u", self.record))
        for tenant, subject, record in [(True, "u", self.record), ("a", 1, self.record),
                                         ("a", "u", None), ("a", "u", []),
                                         ("a", "u", {"tenant": "a", "owner": True}),
                                         (" ", "u", self.record)]:
            self.assertFalse(can_read(tenant, subject, record))

    def test_explicit_scope_and_tenant_are_independent(self):
        self.assertTrue(authorize_document(self.principal, self.record))
        for change in ({"scopes": []}, {"scopes": "documents:read"},
                       {"scopes": ["documents:read", 1]}, {"tenant": "b"},
                       {"subject": "v"}, {"scopes": ["documents:write"]}):
            self.assertFalse(authorize_document(dict(self.principal, **change), self.record))
        self.assertFalse(authorize_document(None, self.record))

    def test_bounded_text_preserves_html_escaping(self):
        self.assertEqual(render_title("<&\"'"), "<h1>&lt;&amp;&quot;&#x27;</h1>")
        self.assertEqual(render_title("x" * MAX_TEXT), "<h1>" + "x" * MAX_TEXT + "</h1>")
        for value in (None, 7, "x" * (MAX_TEXT + 1)):
            with self.assertRaises(ValueError):
                render_title(value)

    def test_strict_origin_input_and_parser_edge_cases(self):
        for url in (self.url, "HTTPS://API.EXAMPLE.COM:443/doc?q=1"):
            self.assertTrue(allowed_origin(url))
        for url in (None, 7, " https://api.example.com", "https://api.example.com\\evil",
                    "https://api.example.com:", "https://api.example.com:0443",
                    "https://api.example.com./", "https://api.example.com#fragment",
                    "https://api.example.com/\n", "https://api.example.com/" + "x" * 2048,
                    "https://api.example.com/é", "https://api.example.com@evil.test"):
            with self.subTest(url=url):
                self.assertFalse(allowed_origin(url))

    def test_dns_approval_checks_every_address_and_normalizes(self):
        destination = approved_destination(self.url, lambda host: ["8.8.8.8", "8.8.8.8",
                                                                    "2606:4700:4700::1111"])
        self.assertEqual(destination.server_name, "api.example.com")
        self.assertEqual(len(destination.addresses), 2)
        for answers in ([], ["8.8.8.8", "127.0.0.1"], ["10.0.0.1"],
                        ["169.254.169.254"], ["::1"], ["::ffff:127.0.0.1"],
                        ["224.0.0.1"], ["ff02::1"], ["fe80::1%eth0"],
                        ["bad"], ["8.8.8.8"] * 17, "8.8.8.8"):
            with self.subTest(answers=answers), self.assertRaises(ValueError):
                approved_destination(self.url, lambda host: answers)

    def test_deny_origin_before_resolver_invocation(self):
        def forbidden_resolve(host):
            self.fail("denied origins must not resolve")
        with self.assertRaises(ValueError):
            approved_destination("https://evil.test/", forbidden_resolve)

    def test_each_redirect_rechecks_destination(self):
        seen = []
        def resolve(host):
            seen.append(host)
            return ["8.8.8.8"]
        target = approved_redirect(self.url, "/next", resolve)
        self.assertEqual(target.url, "https://api.example.com/next")
        self.assertEqual(seen, ["api.example.com"])
        for location in ("//evil.test/x", "http://api.example.com/x", "/x#fragment",
                         "\\evil.test", " https://api.example.com"):
            with self.assertRaises(ValueError):
                approved_redirect(self.url, location, resolve)
        self.assertEqual(len(seen), 1)
        with self.assertRaises(ValueError):
            approved_redirect(self.url, "/next", lambda host: ["127.0.0.1"])


if __name__ == "__main__":
    unittest.main()
