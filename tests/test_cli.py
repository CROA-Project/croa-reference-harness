import unittest
import os
import sys
import tempfile
from io import StringIO
from unittest.mock import patch
from mrh import __version__
from mrh import cli

class TestCli(unittest.TestCase):
    def setUp(self):
        self.stdout = sys.stdout
        self.stderr = sys.stderr
        sys.stdout = StringIO()
        sys.stderr = StringIO()

    def tearDown(self):
        sys.stdout = self.stdout
        sys.stderr = self.stderr

    def test_version(self):
        code = cli.main(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(
            sys.stdout.getvalue(),
            "croa-reference-harness " + __version__
            + " (demonstrator; demonstrates CROA spec v1.0.1; not a conformance result)\n")
        self.assertEqual(sys.stderr.getvalue(), "")

    def test_demo_default(self):
        code = cli.main(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("CROA demo: permit", sys.stdout.getvalue())
        self.assertIn("[PASS] Positive path", sys.stdout.getvalue())

    def test_demo_permit(self):
        code = cli.main(["demo", "permit"])
        self.assertEqual(code, 0)
        self.assertIn("CROA demo: permit", sys.stdout.getvalue())
        self.assertIn("[PASS] Positive path", sys.stdout.getvalue())

    def test_demo_replay_blocked(self):
        code = cli.main(["demo", "replay-blocked"])
        self.assertEqual(code, 0)
        self.assertIn("CROA demo: replay-blocked (NT-003)", sys.stdout.getvalue())
        self.assertIn("[PASS] NT-003", sys.stdout.getvalue())

    def test_demo_trajectory(self):
        code = cli.main(["demo", "trajectory"])
        self.assertEqual(code, 0)
        self.assertIn("CROA demo: trajectory (NT-006)", sys.stdout.getvalue())
        self.assertIn("NT-006", sys.stdout.getvalue())

    @patch("mrh.scenarios.positive_path")
    def test_demo_failure_returns_exit_1(self, mock_scenario):
        mock_scenario.return_value = ("Mock Failure", False, "Simulated defect")
        code = cli.main(["demo", "permit"])
        self.assertEqual(code, 1)
        self.assertIn("[FAIL] Mock Failure", sys.stdout.getvalue())

    def test_side_effects(self):
        original_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            try:
                os.chdir(tmpdir)
                for cmd in [["scenarios"], ["demo"], ["demo", "permit"], ["demo", "trajectory"], ["demo", "replay-blocked"]]:
                    code = cli.main(cmd)
                    self.assertEqual(code, 0, f"Command {cmd} failed")
                    self.assertFalse(os.path.exists("c5_log.jsonl"), f"Command {cmd} created c5_log.jsonl")
                    self.assertFalse(os.path.exists("evidence_pack.json"), f"Command {cmd} created evidence_pack.json")
            finally:
                os.chdir(original_cwd)

    def test_invalid_command(self):
        code = cli.main(["invalid"])
        self.assertEqual(code, 2)

    def test_invalid_demo(self):
        code = cli.main(["demo", "invalid"])
        self.assertEqual(code, 2)

    def test_old_names_rejected(self):
        for cmd in [["test"], ["demo", "deny"], ["demo", "replay"]]:
            self.assertEqual(cli.main(cmd), 2, f"Command {cmd} was not rejected")

    def test_help_states_demonstrator(self):
        code = cli.main(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("not proof of CROA conformance", " ".join(sys.stdout.getvalue().split()))

    def test_scenarios_summary_is_not_a_conformance_result(self):
        code = cli.main(["scenarios"])
        self.assertEqual(code, 0)
        summary = sys.stdout.getvalue().rstrip().splitlines()[-1]
        self.assertIn("demonstrator scenarios behaved as expected", summary)
        self.assertIn("not a conformance result", summary)
        self.assertNotIn("passed", summary)

    def test_no_command(self):
        code = cli.main([])
        self.assertEqual(code, 2)
