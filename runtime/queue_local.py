"""Shadow decisions and accounting. No GitHub writes, credentials, activation or model calls."""
from datetime import timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3

import agent_scope
import issue_comments
import issue_lifecycle as lifecycle

ZONE = timezone(timedelta(hours=8))
OWNER = 15723862
SHA = re.compile("[0-9a-f]{40}")
MANIFEST = json.loads((Path(__file__).resolve().parents[1] / "migration/baseline.json").read_text())
PROJECTS = MANIFEST["projects"]
BOUNDS = MANIFEST["limits"]
HOSTS = {
    "nixos-servers": {"vps": "cache", "104-vps": "switch", "oracle-vps": "switch", "racknerd-vps": "switch"},
    "nixos-workstations": {"desktop": "manual", "laptop": "boot"},
}


def require(value):
    if not value:
        raise ValueError("unverified evidence")


def route(event):
    """Handle control messages before priority filtering. Never grant authority here."""
    name = event["project"]
    require(name in HOSTS and type(event["repo_id"]) is int and event["repo_id"] == PROJECTS[name])
    require(type(event["number"]) is int and 0 < event["number"] < 10**10)
    require(event["source"] in {"daily", "webhook"} and event["kind"] == "issue")
    require(all(type(event[k]) is int and event[k] == OWNER for k in ("author", "actor")))
    require(isinstance(event["labels"], list) and all(isinstance(l, str) for l in event["labels"]))
    labels = set(event["labels"])
    if event["state"] != "open":
        return "paused"
    verb = None
    if event.get("comment") is not None:
        verb, _ = issue_comments.parse(event["comment"], OWNER)
        if verb in issue_comments.CONTROL:
            return verb
        if verb in issue_comments.DIAGNOSTICS:
            return "notice"
        if verb not in {"retry", "start", "plan", "reply", "resume", "approve"}:
            return "manual"
    if lifecycle.PAUSE in labels:
        return "paused"
    if lifecycle.conflict(labels) or any(l.startswith("host:") and l[5:] not in HOSTS[name] for l in labels):
        return "clarify"
    if event["source"] == "webhook" and lifecycle.priority(labels) != "high":
        return "daily"
    if labels & {"status:review", "status:working"}:
        return "busy"
    if verb in {"plan", "resume", "approve"}:
        # No previous plan is inferred from an isolated comment.
        return "plan"
    if verb == "start":
        return "assess"
    if not labels & lifecycle.TASKS:
        return "clarify"
    if verb == "reply" and lifecycle.AUTH in labels:
        return "plan"
    return "plan" if "task:plan" in labels else "assess"


def ticket(event):
    """Bind a synthetic grant to a specific revision. Never carry issue text to Symphony."""
    mode = route(event)
    require(mode in {"plan", "assess"} and event.get("fixture") is True)
    labels = sorted(l for l in event["labels"] if l.startswith(("task:", "auth:", "host:")))
    base = event["base"]
    require(isinstance(base, str) and SHA.fullmatch(base))
    number, repo = event["number"], event["repo_id"]
    grant = event["grant"]
    require(type(grant["owner"]) is int and grant["owner"] == OWNER)
    require(grant["repo"] == repo and grant["issue"] == number and grant["labels"] == labels)
    require(all(type(x) is int and x >= 0 for x in (event["edited"], grant["at"], grant["id"])))
    require(grant["id"] > 0 and grant["at"] > event["edited"] and grant["revoked"] is False)
    require(isinstance(event["body"], str) and isinstance(event["title"], str))
    proposal = event.get("proposal", False)
    require(type(proposal) is bool)
    payload = [repo, number, base, event["title"], event["body"], event["edited"], labels,
               grant, mode, event.get("comment"), proposal]
    stamp = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    return dict(project=event["project"], repo=repo, number=number, base=base, mode=mode,
                task=stamp, proposal=proposal)


def daily(events):
    order = {"high": 0, "normal": 1, "low": 2}
    return sorted((dict(e, source="daily") for e in events),
                  key=lambda e: (order[lifecycle.priority(set(e["labels"]))], e["number"], e["repo_id"]))


class Ledger:
    """Reservations in an isolated database. Only task digests and synthetic IDs persist."""
    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=10)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS events(
              repo INTEGER, event TEXT, action TEXT, PRIMARY KEY(repo,event));
            CREATE TABLE IF NOT EXISTS budget(
              period TEXT, repo INTEGER, action TEXT, identity TEXT,
              PRIMARY KEY(period,repo,action,identity));
            CREATE TABLE IF NOT EXISTS pending(
              repo INTEGER, pr TEXT, PRIMARY KEY(repo,pr));
            CREATE TABLE IF NOT EXISTS attempts(
              day TEXT, repo INTEGER, issue INTEGER, task TEXT, active INTEGER,
              PRIMARY KEY(day,repo,issue,task));
            CREATE TABLE IF NOT EXISTS notices(
              repo INTEGER, issue INTEGER, comment INTEGER, PRIMARY KEY(repo,issue,comment));
            CREATE TABLE IF NOT EXISTS links(
              repo INTEGER, issue INTEGER, pr INTEGER, PRIMARY KEY(repo,issue), UNIQUE(repo,pr));
        """)

    def close(self):
        self.db.close()

    def record(self, project, event, action, identity, now, *, claim=None):
        require(project in HOSTS and now.utcoffset() is not None)
        require(action in {"issue", "draft", "merge", "close", "proposal"})
        require(type(event) in (int, str) and re.fullmatch("[a-zA-Z0-9_-]{1,100}", str(event)))
        require(type(identity) is int and identity > 0)
        repo = PROJECTS[project]
        date = now.astimezone(ZONE).date()
        day, week = str(date), str(date - timedelta(days=date.weekday()))
        period = week if action == "proposal" else day
        limits = {"issue": BOUNDS["issuesPerDay"], "draft": BOUNDS["draftsPerDay"],
                  "merge": BOUNDS["mergesPerDay"], "proposal": BOUNDS["proposalsPerWeek"]}
        with self.db as db:
            db.execute("BEGIN IMMEDIATE")
            def exists(query, *args):
                return db.execute("SELECT 1 FROM " + query, args).fetchone() is not None

            def count(table, *args):
                return db.execute("SELECT count(*) FROM " + table, args).fetchone()[0]

            if exists("events WHERE repo=? AND event=?", repo, event):
                return "duplicate"
            if claim:
                require(action in ("issue", "draft") and claim["repo"] == repo)
                issue = claim["number"]
                if exists("links WHERE repo=? AND issue=?", repo, issue):
                    return "busy"
                if action == "issue":
                    require(identity == issue)
                    if exists("attempts WHERE day=? AND repo=? AND issue=? AND task=?",
                              day, repo, issue, claim["task"]):
                        return "duplicate"
                elif claim["mode"] != "assess" or not self.current(claim, now):
                    return "stale"
                if claim["proposal"] and not exists(
                        "budget WHERE repo=? AND action='proposal' AND identity=?", repo, issue):
                    return "unverified_proposal"
            if action == "draft" and exists("budget WHERE repo=? AND action='draft' AND identity=?", repo, identity):
                return "duplicate"
            if action in ("merge", "close") and not exists("pending WHERE repo=? AND pr=?", repo, identity):
                return "no_pending"
            if action == "draft" or (claim and claim["mode"] != "plan"):
                if count("pending") >= BOUNDS["pendingDrafts"]:
                    return "pending_limit"
                if count("budget WHERE period=? AND action='draft'", day) >= BOUNDS["draftsPerDay"]:
                    return "quota"
                if claim and claim["proposal"] and count(
                        "budget WHERE period=? AND action='proposal_pr'", week) >= 2:
                    return "proposal_limit"
            if action != "close":
                params = period, repo, action, identity
                if exists("budget WHERE period=? AND repo=? AND action=? AND identity=?", *params):
                    if action != "issue":
                        return "duplicate"
                else:
                    if count("budget WHERE period=? AND action=?", period, action) >= limits[action]:
                        return "quota"
                    db.execute("INSERT INTO budget VALUES (?,?,?,?)", params)
            if action == "issue" and claim:
                db.execute("UPDATE attempts SET active=0 WHERE repo=? AND issue=?", (repo, issue))
                db.execute("INSERT INTO attempts VALUES (?,?,?,?,1)", (day, repo, issue, claim["task"]))
            if action == "draft":
                db.execute("INSERT INTO pending VALUES (?,?)", (repo, identity))
                if claim:
                    db.execute("INSERT INTO links VALUES (?,?,?)", (repo, issue, identity))
                    db.execute("UPDATE attempts SET active=0 WHERE repo=? AND issue=?", (repo, issue))
                    if claim["proposal"]:
                        db.execute("INSERT INTO budget VALUES (?,?,?,?)", (week, repo, "proposal_pr", identity))
            if action in ("close", "merge"):
                db.execute("DELETE FROM pending WHERE repo=? AND pr=?", (repo, identity))
                db.execute("DELETE FROM links WHERE repo=? AND pr=?", (repo, identity))
            db.execute("INSERT INTO events VALUES (?,?,?)", (repo, event, action))
            return "reserved"

    def current(self, claim, now):
        require(now.utcoffset() is not None)
        return bool(self.db.execute("SELECT 1 FROM attempts WHERE day=? AND repo=? AND issue=? "
                                    "AND task=? AND active=1", (str(now.astimezone(ZONE).date()),
                                    claim["repo"], claim["number"], claim["task"])).fetchone())

    def admit(self, event, now):
        next_step = route(event)
        if next_step in {"notice", "pause", "cancel", "status", "paused"}:
            require(event.get("fixture") is True)
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                if next_step != "paused":
                    row = (event["repo_id"], event["number"], event["comment"]["id"])
                    if not self.db.execute("INSERT OR IGNORE INTO notices VALUES (?,?,?)", row).rowcount:
                        return "duplicate"
                if next_step in {"status", "notice"}:
                    return next_step
                self.db.execute("UPDATE attempts SET active=0 WHERE repo=? AND issue=?",
                                (event["repo_id"], event["number"]))
        if next_step not in ("plan", "assess"):
            return next_step
        claim = ticket(event)
        outcome = self.record(event["project"], event["delivery"], "issue", event["number"], now, claim=claim)
        return next_step if outcome == "reserved" else outcome

    def recheck(self, claim, fresh, now):
        require(ticket(fresh) == claim and self.current(claim, now))

    def draft(self, claim, fresh, pr, delivery, now):
        self.recheck(claim, fresh, now)
        return self.record(claim["project"], delivery, "draft", pr, now, claim=claim)


def inspect_candidate(root, project, base, head):
    """Inspect Git objects only. This cannot approve or run candidate code."""
    require(project in HOSTS and root.name == project)
    files, rows = agent_scope.inspect(root, base, head)
    level = max(agent_scope.level(p) for p in files)
    return {"repository": PROJECTS[project], "base": base, "head": head, "level": level,
            "paths": len(files), "lines": len(rows), "mode": "local-only"}


def decision(project, pr, base, head, level, evidence):
    require(project in HOSTS and type(pr) is int and pr > 0)
    require(SHA.fullmatch(head) and SHA.fullmatch(base) and head != base)
    if level not in (1, 2, 4) or type(level) is not int:
        return "owner_review"
    if evidence.get("protection") is not True:
        return "blocked_protection"
    for role in ("developer", "reviewer", "maintainer", "ci"):
        row = evidence.get(role)
        if not row or row.get("identity_verified") is not True or row.get("role") != role:
            return "blocked_identity"
        if row.get("binding") != [PROJECTS[project], pr, base, head]:
            return "stale"
    if not all(evidence.get(key) is True for key in (
            "original_intent", "checks", "cost", "review", "not_paused", "scope", "healthy", "budget")):
        return "blocked_evidence"
    return "shadow_only"


def release(project, targets, commit, receipts):
    """Calculate the next checkpoint. No ability to push deployment branches."""
    require(project in HOSTS and SHA.fullmatch(commit) and targets)
    require(len(set(targets)) == len(targets) and set(targets) <= set(HOSTS[project]))
    waves = sorted(targets)
    require(len(receipts) <= len(waves))
    for host, item in zip(waves, receipts):
        mode = HOSTS[project][host]
        require(mode != "manual" and item["repo_id"] == PROJECTS[project])
        require(item["host"] == host and item["commit"] == commit and item["mode"] == mode)
        if mode == "cache":
            require(item["status"] == "cached")
        else:
            require(item["branch"] == "deploy/" + host and item["healthy"] is True and item["samples"] >= 2)
            require(item["status"] == "accepted" or
                    (mode == "boot" and item["status"] == "pending-boot" and item.get("bootVerified") is True))
    if len(receipts) == len(waves):
        return {"status": "pending-boot" if any(r["status"] == "pending-boot" for r in receipts)
                else "verified", "execute": False}
    host = waves[len(receipts)]
    return {"host": host, "next": HOSTS[project][host], "execute": False}
