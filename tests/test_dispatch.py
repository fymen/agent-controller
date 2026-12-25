"""Synthetic events only. A fresh receipt is required even for a simulated draft."""
from datetime import datetime, timedelta
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runtime"))
import queue_local as q

S, W = "nixos-servers", "nixos-workstations"
NOW = datetime(2026, 12, 27, 23, 59, tzinfo=q.ZONE)


def request(project=S, number=7, verb=None, priority="high", **extra):
    repo = q.PROJECTS[project]
    item = dict(fixture=True, title="local", body="one", base="a"*40, edited=0,
                repo_id=repo, project=project, number=number, author=q.OWNER, actor=q.OWNER,
                source="webhook", kind="issue", state="open", delivery=f"event-{number}",
                labels=["task:implement"] + (["priority:"+priority] if priority else []),
                grant=dict(owner=q.OWNER, repo=repo, issue=number, id=1, at=1,
                           revoked=False, labels=["task:implement"]))
    if verb:
        item["comment"] = dict(id=12, user=dict(type="User", id=q.OWNER), body="/agent " + verb,
                               created_at="2026-12-26T12:30:00Z", updated_at="2026-12-26T12:30:00Z")
    return dict(item, **extra)


class Dispatch(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))/"fixture.db"
        self.db = q.Ledger(self.path)
        self.addCleanup(self.db.close)

    def test_controls_and_notices_never_spend(self):
        ident = 0
        for priority in ["high", "normal", "low", None]:
            for verb in ["pause", "status", "cancel", "invalid", "status /agent start"]:
                event = request(priority=priority, verb=verb)
                ident += 1
                event["comment"]["id"] = ident
                result = self.db.admit(event, NOW)
                self.assertEqual(self.db.admit(dict(event, source="daily"), NOW), "duplicate")
                self.assertEqual(result, verb if verb in ("pause", "status", "cancel") else "notice")
        self.assertEqual(q.route(request(verb="status", labels=["control:paused"])), "status")
        self.assertEqual(q.route(request(verb="cancel", labels=[])), "cancel")
        self.assertEqual(q.route(request(verb="resume", priority="low")), "daily")
        self.assertEqual(q.route(request(verb="resume", source="daily")), "plan")
        self.assertEqual(self.db.db.execute("SELECT count(*) FROM budget").fetchone()[0], 0)

    def test_missing_fixture_or_invalid_grant_consumes_nothing(self):
        e = request()
        for bad in [dict(fixture=False), dict(edited=1), dict(grant=dict(e["grant"], owner=1)),
                    dict(grant=dict(e["grant"], revoked=True)), dict(grant=dict(e["grant"], labels=[]))]:
            self.assertRaises(ValueError, self.db.admit, dict(e, **bad), NOW)
        self.assertEqual(self.db.db.execute("SELECT count(*) FROM events").fetchone()[0], 0)

    def test_daily_order_and_ambiguous_priority(self):
        ambiguous = request(number=2, labels=["task:implement","priority:high","priority:low"])
        self.assertEqual(q.route(ambiguous), "daily")
        ordered = q.daily([request(number=1, priority="low"), ambiguous, request(number=9)])
        self.assertEqual([e["number"] for e in ordered], [9, 2, 1])
        self.assertTrue(all(q.route(e) == "assess" for e in ordered))
        self.assertEqual(q.route(request(labels=["task:implement","host:desktop"])), "clarify")

    def test_restart_daily_duplicate_and_new_revision(self):
        e = request()
        self.assertEqual(self.db.admit(e, NOW), "assess")
        other = q.Ledger(self.path)
        self.addCleanup(other.close)
        self.assertEqual(other.admit(dict(e, source="daily", delivery="daily"), NOW), "duplicate")
        self.assertEqual(other.admit(request(W), NOW), "assess")
        new = dict(e, body="revision", edited=2, grant=dict(e["grant"], id=2, at=3), delivery="next")
        self.assertEqual(other.admit(new, NOW), "assess")
        self.assertFalse(self.db.current(q.ticket(e), NOW))
        self.assertEqual(self.db.admit(dict(e, delivery="older"), NOW), "duplicate")
        self.assertEqual(self.db.db.execute("SELECT count(*) FROM budget").fetchone()[0], 2)

    def test_fresh_evidence_for_every_stage(self):
        e = request()
        claim = q.ticket(e)
        self.db.admit(e, NOW)
        for change in (dict(edited=1), dict(title="edited"), dict(body="edited"),
                       dict(base="b"*40), dict(state="closed"), dict(actor=1),
                       dict(grant=dict(e["grant"], revoked=True)), dict(labels=["control:paused"]),
                       dict(project=W, repo_id=q.PROJECTS[W]), dict(fixture=False)):
            with self.subTest(keys=list(change)), self.assertRaises(ValueError):
                self.db.draft(claim, dict(e, **change), 3, "draft", NOW)
        self.assertRaises(ValueError, self.db.recheck, claim, e, NOW+timedelta(minutes=1))
        self.assertEqual(self.db.admit(request(verb="cancel"), NOW), "cancel")
        self.assertRaises(ValueError, self.db.draft, claim, e, 3, "draft", NOW)

    def test_pending_cross_day_and_limits(self):
        e = request()
        self.db.admit(e, NOW)
        self.assertEqual(self.db.draft(q.ticket(e), e, 42, "draft", NOW), "reserved")
        tomorrow = NOW + timedelta(minutes=1)
        self.assertEqual(self.db.admit(dict(e, delivery="tomorrow"), tomorrow), "busy")
        for n in range(4):
            self.db.record(W, f"d{n}", "draft", n+1, tomorrow)
        self.assertEqual(self.db.admit(request(W, 90), tomorrow), "pending_limit")
        self.assertEqual(self.db.admit(request(W, 91, "plan"), tomorrow), "plan")

    def test_weekly_proposals_and_nonrefundable_pr_limit(self):
        for i, project in enumerate((S, W, S), 1):
            e = request(project, i, proposal=True)
            self.assertEqual(self.db.admit(e, NOW), "unverified_proposal")
            self.assertEqual(self.db.record(project, f"p{i}", "proposal", i, NOW), "reserved")
            outcome = self.db.admit(e, NOW)
            if i == 3:
                self.assertEqual(outcome, "proposal_limit")
                break
            self.assertEqual(outcome, "assess")
            self.assertEqual(self.db.draft(q.ticket(e), e, i, f"d{i}", NOW), "reserved")
            self.assertEqual(self.db.record(project, f"c{i}", "close", i, NOW), "reserved")
        self.assertEqual(self.db.record(W, "p4", "proposal", 4, NOW), "quota")
        self.assertEqual(self.db.record(W, "p4", "proposal", 4, NOW+timedelta(minutes=1)), "reserved")
