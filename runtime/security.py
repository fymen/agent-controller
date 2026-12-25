"""Local-only risk assessment. Never execute upstream text or probe a host."""
from datetime import date, datetime, timedelta
import json
import os
from pathlib import Path
import re
import subprocess



SOURCES = ("nixpkgs", "nix")
MODULES = {"redis", "nginx", "openssh", "discourse", "writefreely", "postgresql"}
LEVELS = ("P0", "P1", "P2", "P3", "Unknown")
IDENT = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")
SHA = re.compile(r"[a-f0-9]{40}")
BASE = "repos/NixOS/nixpkgs"
ERRORS = (OSError, RuntimeError, ValueError, LookupError, TypeError, AttributeError, subprocess.SubprocessError)


def pin(root):
    lock = json.loads((Path(root) / "flake.lock").read_text())
    nodes = lock["nodes"]
    source = nodes[nodes[lock.get("root", "root")]["inputs"]["nixpkgs"]]
    original, locked = source["original"], source["locked"]
    match = re.fullmatch(r"nixos-(\d\d\.\d\d)", original["ref"])
    if (not match or not SHA.fullmatch(locked["rev"])
            or any((v["owner"], v["repo"]) != ("NixOS", "nixpkgs") for v in (original, locked))):
        raise ValueError("Unexpected nixpkgs input")
    return match[1], locked["rev"]


def module(row):
    names = set()
    for item in row.get("vulnerabilities") or []:
        pkg = item["package"]
        if pkg.get("ecosystem") not in ("nixos", "nixos/nixpkgs"):
            return None
        name = pkg["name"]
        # A bare package name need not describe the NixOS service module.
        if (name in MODULES and pkg["ecosystem"] == "nixos"
                and re.search(r"\bservices\." + name + r"\b", row.get("description") or "")):
            names.add(name)
        elif m := re.fullmatch(r"(?:services\.|nixos/)([a-z]+)", name):
            names.add(m[1])
        else:
            return None
    return next(iter(names)) if len(names) == 1 and names <= MODULES else None


def resolve(row, branch, get):
    """Only accept a version-specific SHA or a verified release branch merge."""
    version = re.escape(branch)
    commits = {m[1] for item in row.get("vulnerabilities") or []
               if (m := re.fullmatch(version + r" \(([a-f0-9]{40})\)", item.get("patched_versions") or ""))}
    # Whole lines, no URL forwarding or arbitrary references. Build API paths locally.
    line = re.compile(r"[ \t]*(?:[-*] )?(?:NixOS )?" + version
                      + r":[ \t]+https://github\.com/NixOS/nixpkgs/pull/([1-9]\d{0,8})"
                      + r"(?: \(\[Progress tracking\]\(https://nixpk\.gs/pr-tracker\.html\?pr=\1\)\))?[ \t]*",
                      re.ASCII)
    prs = {int(m[1]) for text in (row.get("description") or "").splitlines() if (m := line.fullmatch(text))}
    if len(commits) > 1 or len(prs) > 1:
        return {}
    if prs:
        number, = prs
        pr = get(f"{BASE}/pulls/{number}")
        sha = pr["merge_commit_sha"]
        if (pr["number"] != number or pr["merged"] is not True or not pr["merged_at"]
                or pr["base"]["repo"]["full_name"] != "NixOS/nixpkgs"
                or pr["base"]["ref"] != "release-" + branch or not SHA.fullmatch(sha)
                or (commits and sha not in commits)):
            return {}
        return {"fixCommit": sha, "backport": number, "fixSource": "both" if commits else "backport"}
    if commits:
        return {"fixCommit": commits.pop(), "fixSource": "metadata"}
    return {}


def compare(get, patch, target):
    if patch == target:
        return "included"
    result = get(f"{BASE}/compare/{patch}...{target}?per_page=1")
    status, ancestor = result["status"], result["merge_base_commit"]["sha"]
    if status in ("ahead", "identical") and ancestor == patch:
        return "included"
    if status == "behind" and ancestor == target:
        return "missing"
    return "unknown"


def advisories(project, now, local, api, root, tracked=()):
    if project not in SOURCES:
        raise ValueError("Unsupported source")
    base = f"repos/NixOS/{project}/security-advisories"
    rows = api(base + "?state=published&per_page=100&sort=updated&direction=desc")
    cutoff = now - timedelta(days=30)
    if not isinstance(rows, list) or len(rows) > 100:
        raise ValueError("Invalid advisory window")
    selected, older = {}, {}
    for row in rows:
        ident = row["ghsa_id"]
        updated = datetime.fromisoformat(row["updated_at"])
        if not IDENT.fullmatch(ident) or updated.tzinfo is None or ident in selected or ident in older:
            raise ValueError("Invalid advisory")
        if updated >= cutoff:
            selected[ident] = row
        elif ident in tracked:
            older[ident] = row
    if len(rows) == 100 and updated >= cutoff:
        raise ValueError("Incomplete advisory window")

    # Revisit known IDs outside the discovery window. Missing data never closes a finding.
    budget = 48

    def get(path):
        nonlocal budget
        if budget <= 0:
            raise ValueError("Advisory request limit")
        budget -= 1
        return api(path)

    # Oldest successful observation first. Reserve capacity for recent advisories.
    backlog = [ident for ident in tracked if ident not in selected]
    for ident in backlog[:6]:
        if not IDENT.fullmatch(ident):
            raise ValueError("Invalid history ID")
        try:
            record = older.get(ident) or get(base + "/" + ident)
            if record["ghsa_id"] != ident:
                raise ValueError("Advisory mismatch")
            selected[ident] = record
        except ERRORS:
            continue
    channel = None
    if project == "nixpkgs":
        branch, rev = pin(root)
        try:
            head = get(f"{BASE}/commits/nixos-{branch}")["sha"]
            if SHA.fullmatch(head):
                channel = head
        except ERRORS:
            pass
    results = {}
    for ident, row in selected.items():
        if row.get("withdrawn_at"):
            results[ident] = {"withdrawn": True}
            continue
        severity = row["severity"] if row["severity"] in ("critical", "high", "medium", "low") else "unknown"
        updated = datetime.fromisoformat(row["updated_at"])
        if updated.tzinfo is None:
            raise ValueError("Missing timezone")
        signal = {"severity": severity, "updated": updated.isoformat(), "fix": "unknown"}
        results[ident] = signal
        if project != "nixpkgs":
            continue
        signal.update(branch=branch, pin=rev, channel=channel, channelFix="unknown")
        service = module(row)
        if service:
            signal["module"] = service
            if local is not None:
                active = local["enabled"][service]
                signal.update(enabledHosts=active, moduleEnabledCount=len(active))
        try:
            signal.update(resolve(row, branch, get))
        except ERRORS:
            pass
        if patch := signal.get("fixCommit"):
            for field, target in (("fix", rev), ("channelFix", channel)):
                if target:
                    try:
                        status = compare(get, patch, target)
                        signal[field] = ({"included": "in-pin", "missing": "not-in-pin"}.get(status, "unknown")
                                         if field == "fix" else status)
                    except ERRORS:
                        pass
    return results


def assess(info, evidence, previous, day, hosts):
    """Dated manual records cannot certify today's configuration or a later deployment."""
    active = info.get("enabledHosts")
    residual = set(previous.get("reviewHosts", []))
    for host, fact in evidence.items():
        if fact["result"] == "exposed":
            residual.add(host)
        if fact["result"] == "cleared" and fact["day"] >= previous.get("reviewSince", {}).get(host, day):
            residual.discard(host)
    if info.get("module") == "writefreely":
        # First observing an already patched installation cannot date its account creation.
        for host in active or []:
            if info["fix"] != "in-pin" or evidence.get(host, {}).get("result") != "cleared":
                residual.add(host)
    since = {host: previous.get("reviewSince", {}).get(host, day) for host in residual}
    # A previous positive finding persists until explicitly reviewed.
    high = info["severity"] in ("critical", "high")
    if any(f["result"] == "exposed" for f in evidence.values()) and high:
        level, reason = "P0", "confirmed-exposure"
    elif residual:
        level, reason = ("P1" if high else "Unknown"), "review-existing-state"
    elif active is None or info["severity"] == "unknown" or info["fix"] == "unknown":
        level, reason = "Unknown", "insufficient-evidence"
    elif info["fix"] == "in-pin":
        level, reason = "P3", "fixed-in-configuration"
    elif not active:
        level, reason = "P2", "disabled"
    elif high:
        level, reason = "P1", "enabled-unpatched"
    else:
        level, reason = "P2", "routine-patch"
    return {"risk": level, "reason": reason, "reviewHosts": sorted(residual), "reviewSince": since,
            "lastChecks": evidence, "unchecked": sorted(set(hosts) - evidence.keys())}


def update(report, history, evidence, day, commit, hosts):
    """Append transitions only. Recheck the same snapshot without generating another event."""
    counts = dict.fromkeys(LEVELS, 0)
    changes = pending = withdrawn = urgent = 0
    for source, records in report["security"].items():
        entries = history.setdefault(source, {})
        records = records or {}
        pending += sum(not entry["changes"][-1]["assessment"].get("withdrawn")
                       for ident, entry in entries.items() if ident not in records)
        for ident, info in records.items():
            entry = entries.setdefault(ident, {"firstSeen": day, "changes": []})
            events = entry["changes"]
            previous = events[-1]["assessment"] if events else {}
            if info.get("withdrawn"):
                withdrawn += 1
            else:
                checks = evidence.get(source, {}).get(ident, {})
                info.update(assess(info, checks, previous, day, hosts))
                counts[info["risk"]] += 1
            entry["lastSeen"] = day
            # Channel head drift alone is not a change in risk or patch availability.
            if {k: v for k, v in previous.items() if k != "channel"} != {
                    k: v for k, v in info.items() if k != "channel"}:
                events.append({"day": day, "commit": commit, "assessment": info})
                changes += 1
                urgent += info.get("risk") == "P0" and previous.get("risk") != "P0"
    return {"counts": counts, "newUrgent": urgent, "changes": changes, "notRefreshed": pending, "withdrawn": withdrawn}
