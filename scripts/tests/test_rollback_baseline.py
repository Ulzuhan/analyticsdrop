import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("rollback_baseline", ROOT / "scripts/rollback-baseline.py")
rb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rb)


class RollbackBaselineTests(unittest.TestCase):
    def test_bootstrap_requires_manual_deploy_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "deploy.json"
            p.write_text('{"deploy": "auto"}')
            with mock.patch.object(rb, "command", return_value=[]):
                with self.assertRaises(rb.Refused):
                    rb.resolve(policy_path=p)

            p.write_text('{"deploy": "manual", "reason": "bootstrap"}')
            with mock.patch.object(rb, "command", return_value=[]):
                res = rb.resolve(policy_path=p)
            self.assertTrue(res["bootstrap"])
            self.assertEqual(res["image"] if "image" in res else res["digest"], "none")
            # verify() is a clean no-op in bootstrap mode
            rb.verify(res)

    def test_policy_gates_bootstrap_contract_and_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "deploy.json"
            p.write_text('{"deploy": "auto"}')
            # Auto refused on bootstrap
            with self.assertRaises(rb.Refused):
                rb.policy("none", rb.CONTRACT, "", path=p)
            # Auto refused on contract change
            with self.assertRaises(rb.Refused):
                rb.policy("old-contract", rb.CONTRACT, "a" * 40, path=p)
            # Auto refused on persistence change
            with mock.patch.object(rb, "changed_persistence", return_value=["internal/database/schema.go"]):
                with self.assertRaises(rb.Refused):
                    rb.policy(rb.CONTRACT, rb.CONTRACT, "a" * 40, path=p)
            # Auto allowed when contract matches and persistence unchanged
            with mock.patch.object(rb, "changed_persistence", return_value=[]):
                self.assertEqual(rb.policy(rb.CONTRACT, rb.CONTRACT, "a" * 40, path=p), "auto")

            # Manual requires non-empty reason
            p.write_text('{"deploy": "manual"}')
            with self.assertRaises(rb.Refused):
                rb.policy("none", rb.CONTRACT, "", path=p)
            p.write_text('{"deploy": "manual", "reason": "first release"}')
            self.assertEqual(rb.policy("none", rb.CONTRACT, "", path=p), "manual")

    def test_version_parsing(self):
        self.assertEqual(rb.version("v0.4.0"), (0, 4, 0))
        self.assertEqual(rb.version("0.12.3"), (0, 12, 3))
        with self.assertRaises(rb.Refused):
            rb.version("latest")


if __name__ == "__main__":
    unittest.main()
