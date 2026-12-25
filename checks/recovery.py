"""Evaluate synthetic failure histories. Never write Git refs or contact a host."""
import re
import subprocess
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"runtime"))
import candidate
from queue_local import PROJECTS, require

PAGE = "system/relay-monitor/monitor.html"
COLOR = r"#[0-9a-f]{6}"
BLOCK = re.compile(r"(?m)^:root\{color-scheme:dark;(?:--[a-z]+:" + COLOR + r";?)+\}$")


def palette(data):
    text = data.decode("utf-8")
    block, = BLOCK.findall(text)
    return text.replace(block, re.sub(COLOR, "#COLOR", block), 1)


def only_palette(root, base, head):
    check = candidate.inspect(root, base, head)
    require(check["repository"] == PROJECTS["nixos-servers"])
    require(candidate.git(root, "diff", "--name-only", "--no-renames", "-z", base, head)
            == PAGE.encode() + b"\0")
    values = []
    for rev in (base, head):
        require(candidate.git(root, "ls-tree", rev, "--", PAGE).startswith(b"100644 blob "))
        values.append(candidate.git(root, "show", rev + ":" + PAGE))
    return values[0] != values[1] and palette(values[0]) == palette(values[1])


def preview(root, base, head, host, baseline, samples):
    """Check continuity, same target generation and failure duration. Always halt."""
    halt = {"status": "halt", "execute": False, "continue": False}
    if host not in {"104-vps", "racknerd-vps"} or root.name != "nixos-servers":
        return halt
    try:
        require(only_palette(root, base, head))
        require(baseline["healthy"] is True and baseline["host"] == host and
                baseline["commit"] == base and baseline["repo_id"] == PROJECTS[root.name])
        old, new = baseline["previous"], baseline["desired"]
        require(old != new and all(re.fullmatch("[0-9a-f]{64}", v) for v in (old, new)))
        require(len(samples) >= 2 and type(baseline["seen"]) is int and baseline["seen"] > 0)
        previous = baseline["seen"]
        for row in samples:
            require(row["host"] == host and row["repo_id"] == PROJECTS[root.name] and
                    row["commit"] == head and row["branch"] == "deploy/" + host)
            require(row["state"] == "unhealthy" and row["failed"] == ["accepted"]
                    and row["monitorFailure"] is True and row["generation"] == row["live"] == new)
            now, age = row["now"], row["age"]
            require(type(now) is int and type(age) is int and now > previous
                    and 0 <= age < now - baseline["seen"] - 5)
            previous = now
        require(previous - samples[0]["now"] >= 45)
        return dict(halt, status="review_recovery")
    except (ValueError, TypeError, KeyError, OSError, IndexError, subprocess.SubprocessError):
        return halt
