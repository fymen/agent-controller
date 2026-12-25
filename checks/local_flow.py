"""End-to-end local rehearsal. Temporary Git objects and synthetic event evidence only."""
from datetime import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime"))
sys.path.insert(0, str(ROOT / "integration"))
import candidate
import probe
import queue_local as q
import review_local
import routine_local


def exercise(folder, ledger, name, book):
    root = folder / name
    root.mkdir()
    repo = q.PROJECTS[name]
    now = datetime.now(q.ZONE)

    def git(*args):
        return subprocess.check_output(["git", "-c", "user.name=LocalFixture", "-c",
                                        "user.email=local@example.invalid", "-c", "core.hooksPath=/dev/null",
                                        "-c", "commit.gpgsign=false", *args],
                                       text=True, cwd=root, timeout=15,
                                       env={"HOME":str(folder), "PATH":os.environ["PATH"],
                                            "GIT_ALLOW_PROTOCOL":"file", "GIT_CONFIG_NOSYSTEM":"1"}).strip()

    git("init", "--initial-branch=master", "-q")
    git("commit", "--allow-empty", "-qm", "base")
    base = git("rev-parse", "HEAD")
    event = dict(project=name, repo_id=repo, actor=q.OWNER, author=q.OWNER, kind="issue", number=17,
                 delivery="fixture-17", source="webhook", labels=["priority:high", "task:implement"],
                 state="open", title="Synthetic", body="Fixture", base=base, edited=0, fixture=True,
                 grant=dict(repo=repo, issue=17, id=1, owner=q.OWNER, labels=["task:implement"],
                            revoked=False, at=1))
    live = dict(event)
    q.require(ledger.admit(event, now) == "assess")
    q.require(ledger.admit(dict(event, delivery="daily-17", source="daily"), now) == "duplicate")
    claim = q.ticket(event)

    def recheck():
        ledger.recheck(claim, live, datetime.now(q.ZONE))
        q.require(git("rev-parse", "master") == claim["base"])

    reply = probe.probe(name, folder/("probe-"+name), number=claim["number"],
                        task=claim["task"], recheck=recheck)

    git("switch", "-qc", "trial/17")
    (root/"docs").mkdir()
    (root/reply["file"]).write_text(reply["text"])
    git("add", "--", "docs/fixture.org")
    git("commit", "-qm", "docs: exercise a safe change")
    head = git("rev-parse", "HEAD")
    result = candidate.inspect(root, base, head)
    q.require(result["level"] == 1)
    q.require(ledger.draft(claim, live, 7, "candidate", datetime.now(q.ZONE)) == "reserved")
    status = q.decision(name, 7, base, head, result["level"], {"protection":False})
    q.require(status == "blocked_protection" and git("rev-parse", "master") == base)
    q.require(not git("remote"))
    simulation = review_local.exercise(name, base, head, claim["task"], issue=claim["number"], book=book)
    q.require(simulation["status"] == "verified_simulation" and simulation["execute"] is False)
    print(json.dumps({"reviewScenario": simulation, "repository": name, "scope":"fixture", "preflight":result["status"],
                      "merge":status, "published":False, "deployed":False}))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="local-flow-") as temp:
        folder = Path(temp)
        ledger = q.Ledger(folder/"shadow.sqlite")
        try:
            book = review_local.ReviewBook()
            for name in q.HOSTS:
                exercise(folder, ledger, name, book)
            summary = routine_local.exercise()
            q.require(summary["execute"] is False and summary["productionWrites"] is False)
            print(json.dumps(summary))
        finally:
            ledger.close()
