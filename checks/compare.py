"""Compare the reference objects without running legacy code or reading secrets."""
import ast
import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
data = json.loads((root / "migration/baseline.json").read_text())
source = data["source"]
if not os.environ.get("SOURCE"):
    raise SystemExit("Set SOURCE to the local legacy repository")


def git(*args):
    return subprocess.check_output(
        ["git", "--no-optional-locks", "--no-replace-objects", "-C", os.environ["SOURCE"], *args],
        text=True, timeout=15,
    ).strip()


for path, blob in source["blobs"].items():
    if git("rev-parse", source["commit"] + ":" + path) != blob:
        raise SystemExit(f"Reference mismatch for {path}")
tree = ast.parse(git("show", source["commit"] + ":scripts/maintenance_gate.py"))
constants = {node.targets[0].id: node.value.value for node in tree.body
             if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
             and isinstance(node.value, ast.Constant)}
for old, new in (("ISSUE_LIMIT", "issuesPerDay"), ("DRAFT_LIMIT", "draftsPerDay"),
                 ("PENDING_LIMIT", "pendingDrafts"), ("MERGE_LIMIT", "mergesPerDay")):
    if constants.get(old) != data["limits"][new]:
        raise SystemExit(f"Different quota for {new}")
print("Controller source objects and four daily/pending limits match")
