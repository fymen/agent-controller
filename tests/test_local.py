import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime"))
import candidate
import observe


class Candidates(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))/"nixos-servers"
        self.root.mkdir()
        self.git("init", "-q", "--initial-branch=master")
        self.base = self.commit("docs/setup.org", "first\n")

    def git(self, *args):
        return subprocess.check_output(["git", "-c", "user.name=Fixture", "-c", "user.email=test@example.invalid",
                                        "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
                                       cwd=self.root, timeout=12, text=True,
                                       env={"HOME":str(self.root.parent), "GIT_CONFIG_NOSYSTEM":"1",
                                            "PATH":os.environ["PATH"]}).strip()

    def commit(self, name, data):
        path = self.root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        self.git("add", "--", name)
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def test_git_preflight(self):
        head = self.commit("docs/setup.org", "second\n")
        result = candidate.inspect(self.root, self.base, head)
        self.assertFalse(result["productionWrites"])
        self.assertEqual(result["level"], 1)
        other = self.commit("migration/artifacts.nix", "{}\n")
        self.assertRaises(ValueError, candidate.inspect, self.root, self.base, other)
        self.assertRaises(ValueError, candidate.inspect, self.root, self.base, head)

    def test_privileged_diff_blocked(self):
        head = self.commit("config/testing.nix", "sudo true\n")
        self.assertRaises(ValueError, candidate.inspect, self.root, self.base, head)

    def test_timer_refuses_unreviewed_changes_before_evaluation(self):
        with patch.object(observe, "profile") as evaluate:
            report = observe.inspect_project(self.root, None, None, None, "0"*40)
            self.assertEqual(report["status"], "unverified_revision")
            (self.root/"dirty.txt").write_text("test")
            report = observe.inspect_project(self.root, None, None, None, self.base)
            self.assertEqual(report["status"], "pending_local_changes")
            evaluate.assert_not_called()

    def test_observer_not_a_general_client(self):
        for path in ("https://example.invalid", "repos/fymen/agent-controller", "repos/NixOS/nixpkgs/../user"):
            with self.assertRaises(ValueError):
                observe.public_api(path)

    def test_recovery_is_an_isolated_review_only(self):
        sys.path.insert(0, str(ROOT/"checks"))
        import recovery
        html = ":root{color-scheme:dark;--base:#123456}\n"
        base = self.commit(recovery.PAGE, html)
        head = self.commit(recovery.PAGE, html.replace("#123456", "#010203"))
        host = "104-vps"
        data = dict(repo_id=recovery.PROJECTS[self.root.name], host=host)
        before = dict(data, commit=base, healthy=True, seen=100, previous="a"*64, desired="b"*64)
        row = dict(data, commit=head, state="unhealthy", failed=["accepted"], live="b"*64,
                   generation="b"*64, branch="deploy/"+host, monitorFailure=True, now=110, age=0)
        last = dict(row, now=155)
        def preview(target=host, prior=before, end=last):
            result = recovery.preview(self.root, base, head, target, prior, [row, end])
            self.assertFalse(result["execute"] or result["continue"])
            return result["status"]
        self.assertEqual(preview(), "review_recovery")
        for other in ("laptop", "vps", "desktop", "oracle-vps"):
            self.assertEqual(preview(target=other), "halt")
        self.assertEqual(preview(prior=dict(before, healthy=False)), "halt")
        for patch in (dict(now=154), dict(commit=base), dict(live="a"*64), dict(age=54),
                      dict(state="unknown"), dict(monitorFailure=False), dict(repo_id=1),
                      dict(failed=["accepted", "network"]), dict(host="racknerd-vps")):
            self.assertEqual(preview(end=dict(last, **patch)), "halt")
        head = self.commit(recovery.PAGE, html + "<p>other change</p>\n")
        row["commit"] = last["commit"] = head
        self.assertEqual(preview(), "halt")
