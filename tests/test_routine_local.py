"""Pure migration regressions. No credentials, services, rule files or upstream downloads."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"runtime"))
import routine_local as r


NOW = datetime(2026, 12, 26, 10, tzinfo=r.ZONE)
SERVERS = r.PROJECTS["nixos-servers"]


class Routine(unittest.TestCase):
    def status(self, row, book=None, when=NOW):
        reply = (book or r.RoutineBook()).preview(row, when)
        self.assertFalse(reply["execute"] or reply["productionWrites"])
        self.assertEqual(set(reply), {"execute", "productionWrites", "status"})
        return reply["status"]

    def test_both_paths_require_complete_current_evidence(self):
        for kind in ("weekly", "honk"):
            row = r.fixture(kind, NOW)
            for patch in (dict(repo=SERVERS), dict(branch="master"), dict(master="c"*40), dict(head="c"*40),
                          dict(parents=[row["head"]]), dict(checks=[]), dict(scan=False), dict(clean=False),
                          dict(cost=False), dict(ci=None), dict(created=10), dict(pending=5), dict(pending=True),
                          dict(usedToday=True), dict(regularFiles=False), dict(unavailable=["upstream"]),
                          dict(hostChanges=["laptop"]), dict(issueWaiting=True), dict(openPRs=[{}]*100)):
                with self.subTest(kind=kind, field=next(iter(patch))):
                    self.assertEqual(self.status(dict(row, **patch)), "blocked")
            self.assertEqual(self.status(dict(row, after=dict(row["after"], other="data"))), "blocked")
            for path in row["after"]:
                pr = dict(ref="test", files=[dict(filename="new", previous_filename=path)])
                self.assertEqual(self.status(dict(row, openPRs=[pr])), "blocked")
            self.assertEqual(self.status(row), "draft_only_simulation")

    def test_weekly_split_lock_coverage(self):
        row = r.fixture("weekly", NOW)
        lock, heads = row["lock"], row["heads"]
        lock["nodes"]["root"]["inputs"]["untracked"] = "missing"
        shared = {k: heads[k] for k in r.SHARED}
        self.assertEqual(len(r.public_inputs("nixos-servers", lock, shared)), 4)
        self.assertEqual(self.status(dict(row, heads=shared)), "blocked")
        heads["hypruse"]["sha"] = "d" * 40
        result = r.public_inputs(r.WORK, lock, heads)
        self.assertEqual(len(result), 9)
        self.assertEqual(result["hypruse"], "different")
        self.assertEqual(self.status(row), "draft_only_simulation")
        heads["hypruse"]["sha"] = "short"
        self.assertEqual(self.status(row), "blocked")
        heads["hypruse"]["sha"] = "e" * 40
        lock["nodes"]["nixpkgs"]["locked"]["repo"] = "untrusted"
        self.assertEqual(self.status(row), "blocked")

    def test_weekly_only_exact_patch_and_asset(self):
        row = r.fixture("weekly", NOW)
        release = row["release"]
        asset, = release["assets"]
        for patch in (dict(prerelease=True), dict(draft=True), dict(tag_name="v1.2.0"), dict(tag_name="v2.0.1"),
                      dict(tag_name="v1.1.0"), dict(tag_name="v1.1.2-rc"), dict(assets=[asset, asset]),
                      dict(assets=[dict(asset, browser_download_url="https://example.invalid/file")]),
                      dict(assets=[dict(asset, size=256*1024**2+1)]), dict(assets=[dict(asset, digest="x")])):
            self.assertEqual(self.status(dict(row, release=dict(release, **patch))), "blocked")
        for patch in (dict(payload=b"wrong"), dict(usedWeek=True), dict(builds=["unexpected.drv"]),
                      dict(after={r.SOURCE: row["after"][r.SOURCE] + "# extra\n"})):
            self.assertEqual(self.status(dict(row, **patch)), "blocked")

    def test_honk_privacy_and_priority(self):
        row = r.fixture("honk", NOW)
        self.assertEqual(self.status(dict(row, snapshotCheck=False)), "blocked")
        self.assertEqual(self.status(dict(row, resampled=row["before"])), "blocked")
        for path, old, new in ((r.DNS, "direct", "proxy"), (r.DNS, "@nodeDomains@", "example.invalid"),
                               (r.ROUTING, "editor", "example.invalid"), (r.ROUTING, "editor", "editor#note"),
                               (r.ROUTING, "editor", "editor\u200b"), (r.ROUTING, "pname", "domain"),
                               (r.ROUTING, "direct(must)", "direct"), (r.ROUTING, "@relayIPs@", "editor"),
                               (r.ROUTING, " -> proxy", " -> new"),
                               (r.ROUTING, "routing {", "routing {\n  pname(editor) -> proxy")):
            changed = row["after"].copy()
            changed[path] = changed[path].replace(old, new)
            with self.subTest(path=path, field=old):
                self.assertEqual(self.status(dict(row, after=changed, resampled=changed)), "blocked")

    def test_beijing_day_and_iso_week_shared_across_routines(self):
        book = r.RoutineBook()
        def run(kind, when):
            return self.status(r.fixture(kind, when), book, when.astimezone(timezone.utc))
        before = NOW.replace(hour=23, minute=59)
        after = before + timedelta(minutes=1)
        self.assertEqual(run("weekly", before), "draft_only_simulation")
        self.assertEqual(run("honk", before), "blocked")
        self.assertEqual(run("weekly", after), "blocked")
        self.assertEqual(run("honk", after), "draft_only_simulation")
        self.assertEqual(run("weekly", after + timedelta(days=1)), "draft_only_simulation")

    def test_private_templates_are_deduplicated_and_bounded(self):
        item = dict(repo=SERVERS, topic="cost", number=1, text="unsafe data")
        duplicate = [item] * 3
        self.assertFalse(r.knowledge(duplicate)["drafts"])
        entries = duplicate + [dict(item, repo=r.PROJECTS[r.WORK])]
        notes = r.knowledge(entries)
        self.assertEqual(set(notes["drafts"]), {"agents-cost", "adr-cost"})
        entries.append(dict(item, number=2))
        entries.extend(dict(item, topic=t) for t in [*r.LESSONS, "unsafe data"])
        entries.extend(dict(item, topic="delivery", number=i, verified=True) for i in (1, 2))
        notes = r.knowledge(entries)
        self.assertEqual(len(notes["advice"]), 4)
        self.assertIn("skill-cost", notes["drafts"])
        self.assertNotIn("skill-delivery", notes["drafts"])
        self.assertNotIn("unsafe data", json.dumps(notes))
        entries.append(dict(item, topic="delivery", number=3, verified=True))
        self.assertIn("skill-delivery", r.knowledge(entries)["drafts"])

    def test_watch_never_resumes_an_incomplete_claim(self):
        state = dict(paused=False, halt=False, pending=False, daily="absent", incomplete=False)
        def decision(now=NOW, **patch):
            return r.watch(now, NOW.date(), dict(state, **patch))
        self.assertTrue(decision()["catchUp"])
        for patch in (dict(paused=True), dict(halt=True), dict(pending=True), dict(incomplete=None),
                      dict(daily="interrupted"), dict(daily="finished"), dict(daily="started", started=NOW)):
            self.assertFalse(decision(**patch)["catchUp"])
        self.assertEqual(decision(daily="started", started=NOW-timedelta(hours=5))["alerts"], ["daily"])
        for hour in (9, 23):
            self.assertFalse(decision(now=NOW.replace(hour=hour))["catchUp"])

    def test_exercise_has_no_writes(self):
        result = r.exercise()
        self.assertFalse(result["execute"] or result["productionWrites"])
        self.assertEqual(result["security"], "P1-to-P3")
        self.assertEqual(result["watch"], ["halt"])
