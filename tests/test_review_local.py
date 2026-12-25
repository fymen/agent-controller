"""End-to-end and negative tests using only synthetic in-memory data."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"runtime"))
import review_local as r

S, W = "nixos-servers", "nixos-workstations"
BASE, HEAD = "a"*40, "b"*40


def sample(project=S, **options):
    return r.fixture(project, BASE, options.pop("head", HEAD), **options)


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.book = r.ReviewBook()

    def check(self, s, expected, live=None):
        result = r.review(s, deepcopy(s) if live is None else live, self.book)
        self.assertIs(result["execute"], False)
        self.assertEqual(result["status"], expected)
        return result

    def confirm(self, row, expected):
        result = r.confirm(self.book, row)
        self.assertIs(result["execute"], False)
        self.assertEqual(result["status"], expected)

    def test_end_to_end(self):
        for project, targets in ((S, ["104-vps", "oracle-vps", "racknerd-vps", "vps"]), (W, ["laptop"])):
            record = r.exercise(project, BASE, HEAD, "synthetic-ticket")
            self.assertEqual(record["status"], "verified_simulation")
            self.assertIs(record["execute"], False)
            self.assertEqual(record["repairs"], 2)
            self.assertEqual(record["waves"], targets)
            self.assertIn("repair_limit", record["blocked"])

    def test_source_identities_branch_and_checks(self):
        for role in r.ROLES:
            for field in ("app", "installation", "user", "repositories"):
                with self.subTest(role=role, field=field):
                    s = sample()
                    s["actors"][role][field] = [s["repo"], r.PROJECTS[W]] if field == "repositories" else "other"
                    self.check(s, "identity")
        for rule in (dict(strict=False), dict(branch="staging"), dict(bypass=["someone"]),
                     dict(resolved_threads=False), dict(force_push=True), dict(required={"checks":"mock-app/ci"})):
            s = sample()
            s["rules"].update(rule)
            self.check(s, "protection")
        for patch in (dict(workflow=".github/workflows/ci.yml"), dict(event="push"), dict(suite="previous"),
                      dict(status="pending"), dict(result="failed"), dict(app="mock-app/reviewer")):
            s = sample()
            s["checks"][0].update(patch)
            self.check(s, "checks")
        for patch in (dict(kind="owner"), dict(kind="probe"), dict(actor="other"), dict(result="blocked")):
            s = sample()
            s["checks"][1].update(patch)
            self.check(s, "review")
        s = sample()
        s["checks"].append(deepcopy(s["checks"][0]))
        self.check(s, "checks")
        self.assertIsNone(self.book.pending)

    def test_binding_freshness_and_withdrawal(self):
        for field in ("task", "base", "head", "master", "pr", "run", "issue", "day", "repo"):
            s = sample()
            self.check(s, "stale", dict(s, **{field: "changed"}))
        for index, value in enumerate([r.PROJECTS[W], 42, "different", 8, "c"*40, "d"*40, True]):
            s = sample()
            s["checks"][1]["binding"][index] = value
            self.check(s, "review")
        for flag in ("cancelled", "edited", "paused"):
            s = sample()
            changed = deepcopy(s)
            changed["intent"][flag] = True
            self.check(s, "stale", changed)
            self.check(changed, "intent")
        self.check(dict(sample(), paths=["docs/unreviewed.org"]), "review")
        s = sample(W, changed=["laptop"])
        s["hosts"]["laptop"]["after"] = "d"*64
        self.check(s, "review")
        s = sample()
        s["candidate"]["head_repo"] = r.PROJECTS[W]
        self.check(s, "candidate")
        self.check(dict(sample(), master="f"*40), "stale")
        for fields in (dict(state="closed"), dict(native_merge=True), dict(threads=[1]), dict(labels=["pause"])):
            self.check(dict(sample(), **fields), "hold")
        self.assertFalse(self.book.daily)

    def test_l5_and_malformed_fixtures(self):
        self.check(dict(sample(), level=5), "owner_review")
        self.check(dict(sample(), paths=[".github/workflows/checks.yml"]), "scope")
        self.check(dict(sample(), paths=None), "scope")
        for fields in (dict(repo=True), dict(run=True), dict(pr=0), dict(day="tomorrow"),
                       dict(source="live"), dict(head=BASE), dict(task="")):
            self.check(dict(sample(), **fields), "invalid")
        self.check({}, "invalid")

    def test_repair_limit_is_per_repository_and_pr(self):
        def trial(index, **fields):
            return sample(run=index, head=str(index)*40, verdict="CHANGES_REQUESTED", **fields)
        one = trial(1)
        self.check(one, "repair_preview")
        self.check(one, "duplicate")
        self.check(trial(2, task="changed"), "intent")
        self.check(trial(2, changed=["vps"]), "intent")
        self.check(trial(2), "repair_preview")
        self.check(trial(3), "repair_limit")
        self.check(trial(3, project=W), "repair_preview")
        self.check(trial(4, pr=8), "repair_preview")
        self.assertFalse(self.book.daily)
        self.check(sample(run=5, head="2"*40), "duplicate")
        self.check(sample(run=5, head="5"*40), "reserved_simulation")

    def test_repair_cannot_touch_sensitive_or_unreviewed_lines(self):
        for patch in (dict(reason="privacy"), dict(row=0), dict(row=2), dict(path="other"), dict(added=False),
                      dict(replacement="sudo true"), dict(replacement="ok\nmore")):
            s = sample(verdict="CHANGES_REQUESTED")
            s["repair"].update(patch)
            self.check(s, "unsafe_repair")
        self.check(dict(sample(verdict="CHANGES_REQUESTED"), draft=False), "unsafe_repair")
        self.assertFalse(self.book.repairs)

    def test_host_scope_and_trust(self):
        for patch, reason in ((dict(trust_after="0"*64), "hosts"), (dict(checks_after=["other"]), "hosts"),
                              (dict(baseline_healthy=False), "hosts"), (dict(warnings=["warning"]), "cost"),
                              (dict(cost="unknown"), "cost"), (dict(published="0"*64), "unpublished_baseline")):
            s = sample(W, changed=["laptop"])
            s["hosts"]["laptop"].update(patch)
            self.check(s, reason)
        s = sample()
        del s["hosts"]["vps"]
        self.check(s, "hosts")
        s = sample(W)
        s["hosts"]["vps"] = sample()["hosts"]["vps"]
        self.check(s, "hosts")
        s = sample(W, changed=["laptop"])
        s["intent"]["hosts"] = []
        self.check(s, "scope")
        s = sample(W, changed=["desktop"])
        self.assertEqual(self.check(s, "reserved_simulation")["targets"], [])
        self.confirm(r.receipt(s), "verified_simulation")

    def test_shared_quota_duplicate_and_missing_receipt(self):
        for n, project in enumerate([S, W, S, W, S]):
            s = sample(project, pr=7+n//2, run=n+1)
            self.check(s, "reserved_simulation")
            self.check(sample(W, pr=90, run=91), "frozen")
            self.confirm(r.receipt(s), "verified_simulation")
            self.confirm(r.receipt(s), "no_pending")
            self.check(s, "duplicate")
        self.check(sample(W, pr=90, run=91), "quota")
        self.check(sample(W, pr=90, run=91, day="2026-12-27"), "reserved_simulation")

    def test_wrong_wave_or_recovery_stops_both_projects(self):
        hosts = ["104-vps", "racknerd-vps"]
        s = sample(changed=hosts)
        first, second = [r.receipt(s, host) for host in hosts]
        for row in (second, dict(first, status="recover"), dict(first, attempt=2),
                    dict(first, actor="other"), dict(first, generation="0"*64),
                    dict(first, samples=first["samples"][:1]), dict(first, master=BASE)):
            self.book = r.ReviewBook()
            self.check(s, "reserved_simulation")
            self.confirm(row, "halt")
            self.confirm(first, "frozen")
            self.check(sample(W), "frozen")
        self.book = r.ReviewBook()
        self.check(s, "reserved_simulation")
        self.confirm(first, "waiting_receipt")
        self.confirm(first, "halt")
        self.assertFalse(self.book.merged)

    def test_laptop_boot_and_cache_only(self):
        for project, host, invalid in ((W, "laptop", {"mode":"switch"}), (W, "laptop", {"boot_verified":False}),
                                       (S, "vps", {"branch":"deploy/vps"}), (S, "vps", {"status":"accepted"})):
            self.book = r.ReviewBook()
            s = sample(project, changed=[host])
            self.check(s, "reserved_simulation")
            self.confirm(dict(r.receipt(s, host), **invalid), "halt")
