# -*- coding: utf-8 -*-
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ipv6sync import panel as P


class TestDDNS(unittest.TestCase):
    def test_password_hash(self):
        h = P.hash_password("s3cret!!")
        self.assertTrue(P.verify_password("s3cret!!", h))
        self.assertFalse(P.verify_password("wrong", h))

    def test_ipv6_equivalence(self):
        self.assertTrue(P.same_ipv6("240e:0:0:0:0:0:0:1", "240e::1"))
        self.assertFalse(P.same_ipv6("240e::1", "240e::2"))

    def test_full_ddns_self_test(self):
        # exercises MockCloudflare: create/idempotent/prefix change/rename/conflict/protected
        P.self_test()


if __name__ == "__main__":
    unittest.main()
