# -*- coding: utf-8 -*-
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ipv6sync import cli, doctor


class TestCLI(unittest.TestCase):
    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_doctor_returns_checks(self):
        checks = doctor.run_doctor()
        self.assertIsInstance(checks, list)
        self.assertTrue(any(c["name"] == "配置文件" for c in checks))


if __name__ == "__main__":
    unittest.main()
