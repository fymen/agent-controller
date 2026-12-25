"""Synthetic reviews and ordered release receipts. No clients or production actions."""
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import date
from hashlib import sha256
import json
import re

import agent_scope
from queue_local import BOUNDS, HOSTS, PROJECTS, SHA

# Symbols from the fixture protocol, never GitHub identities or credentials.
ROLES = ("developer", "reviewer", "maintainer", "ci")
WORKFLOW = ".github/workflows/checks.yml"


def _digest(value):
    return sha256(value.encode()).hexdigest()


def _same(left, right):
    # JSON type equality matters. A numeric ID of 1 is not a boolean.
    def encode(value):
        return json.dumps(value, sort_keys=True, allow_nan=False)
    return encode(left) == encode(right)


def _result(status, **fields):
    return dict(status=status, execute=False, **fields)


class _Decision(ValueError):
    """Closed internal reason code. Never echo malformed fixture contents."""


def _require(ok, status="invalid"):
    if not ok:
        raise _Decision(status)


def _actors(repo):
    return {role: dict(app=f"mock-app/{role}", user=f"mock-user/{role}",
                       installation=f"mock-install/{repo}/{role}", repositories=[repo])
            for role in ROLES}


def _rules():
    return dict(branch="master", strict=True, deletion=False, force_push=False,
                pull_request=True, resolved_threads=True, bypass=[],
                required={"agent-review": "mock-app/reviewer", "checks": "mock-app/ci"})


def _binding(s):
    return [s[k] for k in ("repo", "issue", "task", "pr", "base", "head", "run")]


def _proof(s, role):
    return dict(binding=_binding(s), actor=_actors(s["repo"])[role]["user"])


def _check(s, role, result):
    row = dict(_proof(s, role), app="mock-app/" + role, status="completed", result=result)
    if role == "ci":
        row.update(name="checks", event="pull_request", workflow=WORKFLOW,
                   suite="mock-suite/" + str(s["run"]))
    else:
        # Reuse of a verdict with another scope or later system evidence must fail.
        evidence = [s[k] for k in ("paths", "level", "intent", "hosts")]
        row.update(name="agent-review", kind="automatic", scope=agent_scope.BOUNDARY,
                   evidence=_digest(json.dumps(evidence, sort_keys=True, allow_nan=False)))
    return row


def fixture(project, base, head, task="fixture-7", *, issue=7, pr=7, run=1,
            day="2026-12-26", changed=(), verdict="PASS"):
    """Construct fictional evidence only. Day represents the Beijing calendar date."""
    _require(project in HOSTS and set(changed) <= HOSTS[project].keys())
    s = dict(source="synthetic", project=project, repo=PROJECTS[project], issue=issue,
             pr=pr, task=task, base=base, head=head, master=base, day=day, run=run,
             paths=["config/fixture.nix" if changed else "docs/fixture.org"],
             level=2 if changed else 1, state="open", draft=True, native_merge=False,
             threads=[], labels=[], actors=_actors(PROJECTS[project]), rules=_rules())
    s["intent"] = dict(_proof(s, "maintainer"), mode="implement", edited=False,
                       cancelled=False, paused=False, hosts=sorted(changed))
    s["candidate"] = dict(_proof(s, "developer"), branch="mock/task-" + str(issue),
                          base_branch="master", head_repo=s["repo"])
    if verdict == "CHANGES_REQUESTED":
        s["repair"] = dict(reason="text", path=s["paths"][0], row=1, added=True,
                           replacement="fixture correction")
    s["hosts"] = {}
    for host in HOSTS[project]:
        old = _digest(host + base)
        new = _digest(host + head) if host in changed else old
        s["hosts"][host] = dict(binding=_binding(s), host=host, before=old, after=new,
                                published=old, trust_before=_digest(host), trust_after=_digest(host),
                                checks_before=["fixture"], checks_after=["fixture"],
                                baseline_healthy=True, cost="allowed", warnings=[])
    s["checks"] = [_check(s, "ci", "success"), _check(s, "reviewer", verdict)]
    return s


@dataclass
class ReviewBook:
    """One in-memory book per simulation, shared by both projects."""
    repairs: Counter = field(default_factory=Counter)
    grants: dict = field(default_factory=dict)
    versions: set = field(default_factory=set)
    runs: set = field(default_factory=set)
    merged: set = field(default_factory=set)
    daily: Counter = field(default_factory=Counter)
    pending: dict | None = None
    halted: bool = False


def _targets(s):
    hosts = HOSTS[s["project"]]
    allowed = s["intent"]["hosts"]
    _require(type(allowed) is list and set(allowed) <= hosts.keys() and
             len(set(allowed)) == len(allowed), "scope")
    _require(s["hosts"].keys() == hosts.keys(), "hosts")
    changed = []
    for host, row in s["hosts"].items():
        _require(row["host"] == host and _same(row["binding"], _binding(s)), "hosts")
        for name in ("before", "after", "trust_before", "trust_after"):
            _require(re.fullmatch("[0-9a-f]{64}", row[name]), "hosts")
        checks = row["checks_before"]
        _require(isinstance(checks, list) and checks and all(isinstance(c, str) and c for c in checks)
                 and checks == row["checks_after"] and row["trust_before"] == row["trust_after"]
                 and row["baseline_healthy"] is True, "hosts")
        if row["before"] != row["after"]:
            _require(host in allowed, "scope")
            _require(row["cost"] == "allowed" and row["warnings"] == [], "cost")
            if hosts[host] in {"switch", "boot"}:
                _require(row["published"] == row["before"], "unpublished_baseline")
            if hosts[host] != "manual":
                changed.append(host)
    return sorted(changed)


def _validate(s, live):
    _require(s["source"] == "synthetic" and s["project"] in HOSTS and
             s["repo"] == PROJECTS[s["project"]] and type(s["repo"]) is int)
    _require(all(type(s[k]) is int and s[k] > 0 for k in ("issue", "pr", "run")))
    _require(all(SHA.fullmatch(s[k]) for k in ("base", "head")) and s["base"] != s["head"])
    _require(isinstance(s["task"], str) and s["task"].strip() and
             date.fromisoformat(s["day"]).isoformat() == s["day"])
    _require(s["master"] == s["base"] and _same(s, live), "stale")
    _require(type(s["level"]) is int and s["level"] in (1, 2, 4), "owner_review")
    paths = s["paths"]
    _require(isinstance(paths, list) and 0 < len(paths) <= 100 and
             agent_scope.classify([dict(status="modified", filename=p) for p in paths])
             == "L" + str(s["level"]), "scope")
    _require(_same(s["rules"], _rules()), "protection")
    _require(_same(s["actors"], _actors(s["repo"])), "identity")
    _require(s["state"] == "open" and type(s["draft"]) is bool and
             s["native_merge"] is False and s["labels"] == [] and s["threads"] == [], "hold")
    _require(_same(s["intent"], dict(_proof(s, "maintainer"), mode="implement", edited=False,
                                      cancelled=False, paused=False, hosts=s["intent"]["hosts"])), "intent")
    _require(_same(s["candidate"], dict(_proof(s, "developer"), base_branch="master",
                                         head_repo=s["repo"], branch="mock/task-" + str(s["issue"]))), "candidate")
    rows = s["checks"]
    _require(type(rows) is list and len(rows) == 2, "checks")
    by_name = {row["name"]: row for row in rows}
    _require(_same(by_name.get("checks"), _check(s, "ci", "success")), "checks")
    targets = _targets(s)
    verdict = by_name.get("agent-review", {}).get("result")
    _require(verdict in ("PASS", "CHANGES_REQUESTED") and
             _same(by_name["agent-review"], _check(s, "reviewer", verdict)), "review")
    return verdict, targets


def review(snapshot, live, book):
    """Re-read before reserving. Even a positive outcome only creates an in-memory expectation."""
    try:
        s = snapshot
        verdict, targets = _validate(s, live)
        key = s["repo"], s["pr"]
        version = (*key, s["head"])
        run = s["repo"], s["run"]
        grant = s["issue"], s["task"], tuple(s["intent"]["hosts"])
        _require(book.grants.get(key, grant) == grant, "intent")
        _require(key not in book.merged and version not in book.versions and run not in book.runs, "duplicate")
        _require(not book.halted and book.pending is None, "frozen")
        if verdict == "CHANGES_REQUESTED":
            r = s["repair"]
            # The fixture models a single added line, never a user-supplied file edit.
            _require(s["draft"] and r["reason"] == "text" and r["added"] is True and
                     type(r["row"]) is int and r["row"] == 1 and s["paths"] == [r["path"]] and
                     isinstance(r["replacement"], str) and r["replacement"].strip() and
                     not agent_scope.sensitive(s["paths"][0], r["replacement"]), "unsafe_repair")
            _require(book.repairs[key] < 2, "repair_limit")
            book.repairs[key] += 1
            result = _result("repair_preview", attempt=book.repairs[key])
        else:
            _require("repair" not in s, "review")
            _require(book.daily[s["day"]] < BOUNDS["mergesPerDay"], "quota")
            book.daily[s["day"]] += 1
            # A missing acknowledgement blocks all subsequent projects.
            book.pending = dict(snapshot=deepcopy(s), targets=tuple(targets), seen=0)
            result = _result("reserved_simulation", targets=targets)
        book.grants[key] = grant
        book.versions.add(version)
        book.runs.add(run)
        return result
    except _Decision as exc:
        return _result(str(exc))
    except (KeyError, IndexError, ValueError, TypeError, AttributeError, RecursionError):
        return _result("invalid")


def receipt(s, host=None):
    """Return a made-up push receipt. None explicitly represents no deployment."""
    commit = _digest(json.dumps(_binding(s)))[:40]
    row = dict(_proof(s, "maintainer"), source="synthetic", event="push", attempt=1,
               master=commit, parents=[s["base"], s["head"]], host=host, mode="no-deploy")
    if host is not None:
        mode = HOSTS[s["project"]][host]
        _require(mode in {"switch", "boot", "cache"})
        system = s["hosts"][host]
        row.update(mode=mode, generation=system["after"])
        if mode == "cache":
            row["status"] = "cached"
        else:
            row.update(branch="deploy/" + host, previous=system["before"],
                       context=f"mock-comin/{s['run']}/1/{_targets(s).index(host)}",
                       status="pending-boot" if mode == "boot" else "accepted",
                       samples=[dict(sequence=i, healthy=True, generation=system["after"])
                                for i in (1, 2)])
            if mode == "boot":
                row.update(boot_verified=True, live=system["before"])
    return row


def confirm(book, row):
    """Check one wave in order. Any mismatch or recovery signal freezes this simulation."""
    if book.halted:
        return _result("frozen")
    pending = book.pending
    if pending is None:
        return _result("no_pending")
    s = pending["snapshot"]
    targets = pending["targets"] or (None,)
    host = targets[pending["seen"]]
    try:
        valid = _same(receipt(s, host), row)
    except (ValueError, TypeError, RecursionError):
        valid = False
    if not valid:
        # The separate recovery preview can inspect source-level evidence. It never resumes a wave.
        book.halted = True
        return _result("halt")
    pending["seen"] += 1
    if pending["seen"] < len(targets):
        return _result("waiting_receipt")
    book.merged.add((s["repo"], s["pr"]))
    book.pending = None
    return _result("verified_simulation")


def exercise(project, base, head, task="fixture-7", *, issue=7, book=None):
    """Exercise a document-only candidate and an independent fictional host change."""
    book = book or ReviewBook()
    s = fixture(project, base, head, task, issue=issue)
    blocked = []
    for name, mutate in (("stale", {"master": head}), ("protection", {"rules": {}})):
        check = dict(s, **mutate)
        result = review(s if name == "stale" else check, check, book)
        _require(result["status"] == name)
        blocked.append(name)
    _require(review(s, deepcopy(s), book)["targets"] == [])
    merged = receipt(s)
    _require(confirm(book, merged)["status"] == "verified_simulation")
    _require(review(s, deepcopy(s), book)["status"] == "duplicate")
    blocked.append("duplicate")
    base = merged["master"]
    changed = tuple(HOSTS[project])
    for run in (2, 3, 4):
        trial = fixture(project, base, _digest(head + str(run))[:40], "mock-repair",
                        issue=8, pr=8, run=run, changed=changed, verdict="CHANGES_REQUESTED")
        status = review(trial, deepcopy(trial), book)["status"]
        _require(status == ("repair_preview" if run < 4 else "repair_limit"))
    blocked.append("repair_limit")
    change = fixture(project, base, _digest(head + "corrected")[:40], "mock-repair",
                     issue=8, pr=8, run=5, changed=changed)
    plan = review(change, deepcopy(change), book)
    waves = plan["targets"]
    _require(waves)
    for host in waves:
        result = confirm(book, receipt(change, host))
    _require(result["status"] == "verified_simulation")
    return _result("verified_simulation", project=project, waves=waves,
                   repairs=book.repairs[PROJECTS[project], 8], blocked=blocked)
