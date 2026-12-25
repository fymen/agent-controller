import tempfile
from datetime import datetime, timedelta
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime"))
import queue_local as q
import security

S, W = "nixos-servers", "nixos-workstations"
NOW = datetime(2026, 12, 26, 23, 55, tzinfo=q.ZONE)
BASE, HEAD = "a"*40, "b"*40


def request(project=S, **kwargs):
    return dict(dict(project=project, number=7, actor=q.OWNER, author=q.OWNER, state="open",
                     repo_id=q.PROJECTS[project], source="webhook", kind="issue", delivery="evt1",
                     base=BASE, fixture=True, title="Synthetic", body="One", edited=0,
                     grant=dict(owner=q.OWNER, repo=q.PROJECTS[project], issue=7, id=1, at=1,
                                revoked=False, labels=["task:implement"]),
                     labels=["priority:high", "task:implement"]), **kwargs)


class Controller(unittest.TestCase):
    def setUp(self):
        self.file = Path(self.enterContext(tempfile.TemporaryDirectory()))/"local.db"
        self.book = q.Ledger(self.file)
        self.addCleanup(self.book.close)

    def test_pause_priority_and_actor(self):
        self.assertEqual(q.route(request(labels=["task:plan"])), "daily")
        self.assertEqual(q.route(request(labels=["task:plan"], source="daily")), "plan")
        self.assertEqual(q.route(request(labels=["control:paused"])), "paused")
        self.assertEqual(q.route(request(labels=["task:plan", "task:implement"])), "clarify")
        for fields in ({"actor": 1}, {"author": 2}, {"repo_id": q.PROJECTS[W]}, {"kind": "pr"}):
            self.assertRaises(ValueError, q.route, request(**fields))

    def test_comment(self):
        data = {"id": 8, "user": {"type": "User", "id": q.OWNER},
                "body": "/agent plan scope", "created_at": "x", "updated_at": "x"}
        self.assertEqual(q.route(request(comment=data)), "plan")
        self.assertEqual(q.route(request(comment=dict(data, body="/agent plan /agent start"))), "notice")
        for changed in (dict(updated_at="y"),
                        dict(body="<!-- agent-reply-123 -->"), dict(performed_via_github_app=True)):
            self.assertEqual(q.route(request(comment=dict(data, **changed))), "manual")

    def test_shared_accounting_restart_and_retry(self):
        for name in (S, W):
            self.assertEqual(self.book.admit(request(name), NOW), "assess")
        self.assertEqual(self.book.admit(request(S, delivery="evt2", grant=dict(request()["grant"], id=2, at=2)), NOW), "assess")
        other = q.Ledger(self.file)
        self.addCleanup(other.close)
        self.assertEqual(other.admit(request(), NOW), "duplicate")
        for i in range(10, 18):
            self.assertEqual(other.record(S, i, "issue", i, NOW), "reserved")
        self.assertEqual(self.book.record(W, 31, "issue", 50, NOW), "quota")
        self.assertEqual(other.record(W, 31, "issue", 50, NOW+timedelta(minutes=5)), "reserved")

    def test_pending_and_merges(self):
        for i in range(1, 6):
            self.assertEqual(self.book.record(S, f"d{i}", "draft", i, NOW), "reserved")
        self.assertEqual(self.book.record(W, "e", "draft", 1, NOW), "pending_limit")
        self.assertEqual(self.book.record(W, "m", "merge", 1, NOW), "no_pending")
        for i in range(1, 6):
            self.assertEqual(self.book.record(S, f"m{i}", "merge", i, NOW), "reserved")
        self.assertEqual(self.book.record(W, "e", "draft", 1, NOW), "reserved")
        self.assertEqual(self.book.record(W, "m", "merge", 1, NOW), "quota")

    def test_deny_production_and_stale_reviews(self):
        evidence = dict.fromkeys(("original_intent", "checks", "cost", "review", "not_paused",
                                  "scope", "healthy", "budget", "protection"), True)
        for role in ("ci", "reviewer", "developer", "maintainer"):
            evidence[role] = dict(identity_verified=True, role=role, binding=[q.PROJECTS[S], 1, BASE, HEAD])
        def check():
            return q.decision(S, 1, BASE, HEAD, 2, evidence)
        self.assertEqual(check(), "shadow_only")
        self.assertEqual(q.decision(S, 1, BASE, HEAD, 5, evidence), "owner_review")
        evidence["reviewer"]["binding"][2] = "c"*40
        self.assertEqual(check(), "stale")
        evidence["protection"] = False
        self.assertEqual(check(), "blocked_protection")

    def test_waves_and_pending_boot(self):
        targets = ["oracle-vps","104-vps"]
        first = q.release(S, targets, HEAD, [])
        self.assertEqual(first, {"host": "104-vps", "next": "switch", "execute": False})
        item = dict(repo_id=q.PROJECTS[S], host="104-vps", commit=HEAD, mode="switch",
                    status="accepted", samples=2, healthy=True, branch="deploy/104-vps")
        self.assertEqual(q.release(S, targets, HEAD, [item])["host"], "oracle-vps")
        for patch in (dict(healthy=False), dict(samples=1), dict(commit=BASE), dict(status="pending-boot")):
            self.assertRaises(ValueError, q.release, S, targets, HEAD, [dict(item, **patch)])
        self.assertRaises(ValueError, q.release, W, targets, HEAD, [])
        boot = dict(item, repo_id=q.PROJECTS[W], host="laptop", mode="boot", branch="deploy/laptop",
                    status="pending-boot", bootVerified=True)
        self.assertEqual(q.release(W, ["laptop"], HEAD, [boot])["status"], "pending-boot")
        self.assertRaises(ValueError, q.release, W, ["laptop"], HEAD, [dict(boot, bootVerified=False)])

    def test_security_history(self):
        sample = {"severity":"high", "fix":"not-in-pin", "enabledHosts":["vps"]}
        report = {"security":{"nixpkgs":{"GHSA-aaaa-bbbb-cccc": sample}}}
        history = {}
        def update():
            return security.update(report, history, {}, NOW.date().isoformat(), BASE, q.HOSTS[S])
        self.assertEqual(update()["counts"]["P1"], 1)
        self.assertEqual(update()["changes"], 0)
        sample["fix"] = "in-pin"
        self.assertEqual(update()["counts"]["P3"], 1)
        self.assertEqual(len(sample["unchecked"]), 4)
        self.assertEqual(security.compare(None, HEAD, HEAD), "included")
