"""Offline decision model. No I/O beyond reading local fixtures and printing a report."""
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def read(relative):
    return json.loads((ROOT / relative).read_text())


def positive(value):
    return type(value) is int and value > 0


def inspect_comment(event):
    if event.get("edited") is not False:
        return "ignore_edit"
    head, base = event.get("head"), event.get("base")
    if head == base or not all(isinstance(s, str) and re.fullmatch("[a-f0-9]{40}", s) for s in (head, base)):
        return "stale_or_invalid"
    if event.get("comment") != f"/agent approve-l5 {head} {base}":
        return "stale_or_invalid"
    return "manual_review" if event.get("ci") is True else "wait_ci"


class Day:
    """Simulate a single Beijing calendar day with an in-memory, shared Issue quota."""

    def __init__(self, manifest):
        if manifest["mode"] != "offline" or manifest["schema"] != 1:
            raise ValueError("Unsupported replay mode")
        self.projects = {value: name for name, value in manifest["projects"].items()}
        if len(self.projects) != len(manifest["projects"]) or not all(map(positive, self.projects)):
            raise ValueError("Invalid project identities")
        self.limit = manifest["limits"]["issuesPerDay"]
        if not positive(self.limit):
            raise ValueError("Invalid quota")
        self.seen = set()
        self.issues = set()

    def decide(self, event):
        repo, number, delivery = (event.get(key) for key in ("repo", "number", "delivery"))
        if not all(map(positive, (repo, number, delivery))):
            return "invalid_event"
        if repo not in self.projects:
            return "unknown_project"
        if (repo, delivery) in self.seen:
            return "duplicate"
        self.seen.add((repo, delivery))
        if event.get("actor") != "owner":
            return "ignore_actor"
        if event.get("paused", False) is not False:
            return "paused"
        if event.get("type") == "l5_comment":
            return inspect_comment(event)
        if self.projects[repo] == "agent-controller":
            return "manual_review"
        if event.get("type") != "issue" or event.get("intent") not in ("plan", "implement"):
            return "invalid_event"
        source = event.get("source", "webhook")
        if source not in ("daily", "webhook"):
            return "invalid_event"
        if source == "webhook" and event.get("priority") != "high":
            return "defer"
        key = (repo, number)
        if key not in self.issues and len(self.issues) >= self.limit:
            return "quota"
        self.issues.add(key)
        return "plan" if event["intent"] == "plan" else "assess"


def replay():
    day = Day(read("migration/baseline.json"))
    results = []
    for index, event in enumerate(read("fixtures/day.json"), start=1):
        outcome = day.decide(event)
        if outcome != event["expected"]:
            raise ValueError(f"Unexpected decision for fixture {index}")
        results.append({"case": index, "result": outcome})
    return {"mode": "offline", "uniqueIssues": len(day.issues), "cases": results}


if __name__ == "__main__":
    print(json.dumps(replay(), indent=2))
