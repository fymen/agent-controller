"""Only synthetic inputs. The controller has no production adapters."""
import ast
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from replay import Day, read, replay


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.manifest = read("migration/baseline.json")
        self.day = Day(self.manifest)
        self.rows = read("fixtures/day.json")

    def test_reference_outcomes_are_repeatable(self):
        report = replay()
        self.assertEqual(report, replay())
        self.assertEqual(len(report["cases"]), 11)
        self.assertEqual(report["uniqueIssues"], 2)

    def test_cross_project_numbers_are_distinct_but_share_quota(self):
        self.day.limit = 2
        first, other = self.rows[0], self.rows[3]
        self.assertEqual(self.day.decide(first), "plan")
        self.assertEqual(self.day.decide(first), "duplicate")
        self.assertEqual(self.day.decide(dict(other, delivery=first["delivery"])), "assess")
        self.assertEqual(self.day.decide(dict(first, number=15, delivery=99)), "quota")
        self.assertEqual(self.day.decide(dict(other, delivery=100)), "assess")
        self.assertEqual(len(self.day.issues), 2)

    def test_controller_cannot_dispatch_itself(self):
        record = dict(self.rows[0], repo=self.manifest["projects"]["agent-controller"])
        self.assertEqual(self.day.decide(record), "manual_review")
        self.assertFalse(self.day.issues)

    def test_missing_or_untrusted_identity(self):
        for patch in ({"repo": 0}, {"repo": True}, {"number": -1}, {"delivery": None}):
            self.assertEqual(self.day.decide(dict(self.rows[0], **patch)), "invalid_event")
        self.assertEqual(self.day.decide(dict(self.rows[0], actor="app")), "ignore_actor")
        self.assertFalse(self.day.issues)

    def test_l5_requires_exact_unedited_pair_and_owner(self):
        sample = self.rows[9]
        for patch, result in (({"head": "c"*40}, "stale_or_invalid"), ({"base": "c"*40}, "stale_or_invalid"),
                              ({"edited": True}, "ignore_edit"), ({"actor": "bot"}, "ignore_actor"),
                              ({"comment": sample["comment"]+" extra"}, "stale_or_invalid"),
                              ({"ci": False}, "wait_ci"), ({"paused": True}, "paused")):
            self.assertEqual(Day(self.manifest).decide(dict(sample, **patch)), result)
        self.assertEqual(self.day.decide(sample), "manual_review")
        self.assertFalse(self.day.issues)

    def test_live_mode_and_duplicate_identity_rejected(self):
        with self.assertRaises(ValueError):
            Day(dict(self.manifest, mode="live"))
        with self.assertRaises(ValueError):
            Day(dict(self.manifest, projects={"one": 123, "two": 123}))

    def test_replay_has_no_execution_or_network_imports(self):
        for file in (ROOT / "src").rglob("*.py"):
            for node in ast.walk(ast.parse(file.read_text())):
                if isinstance(node, ast.Import):
                    self.assertTrue({n.name for n in node.names} <= {"json", "re"})
                if isinstance(node, ast.ImportFrom):
                    self.assertEqual(node.module, "pathlib")
        with redirect_stdout(StringIO()) as output:
            report = replay()
        self.assertEqual(output.getvalue(), "")
        self.assertNotIn("/agent", str(report))
