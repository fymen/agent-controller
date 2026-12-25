"""Local preflight. Checks untrusted Git blobs without running the changes."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import queue_local as policy
import review_code


def git(root, *args):
    return subprocess.check_output(["git", "--no-optional-locks", "--no-replace-objects", *args],
                                   stdin=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                   cwd=root, timeout=25)


def inspect(root, base, head):
    project = root.name
    policy.require(project in policy.HOSTS and all(policy.SHA.fullmatch(x) for x in (base, head)))
    policy.require(git(root, "rev-parse", "HEAD").decode().strip() == head)
    policy.require(not git(root, "status", "--porcelain"))
    result = policy.inspect_candidate(root, project, base, head)
    paths = git(root, "diff", "--no-renames", "--name-only", "-z", base, head).decode().rstrip("\0").split("\0")
    def blob(ref, path):
        if not git(root, "ls-tree", "-z", ref, "--", ":(literal)"+path):
            return None
        return git(root, "show", ref+":"+path)
    for path in paths:
        if path.startswith(("scripts/test_", "tools/offline/")):
            review_code.validate(path, blob(base, path), blob(head, path))
    result.update(status="requires_independent_review", productionWrites=False)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("base")
    parser.add_argument("head")
    args = parser.parse_args()
    try:
        print(json.dumps(inspect(args.root.resolve(), args.base, args.head)))
    except (ValueError, OSError, subprocess.SubprocessError):
        raise SystemExit("Unverified, protected or unsupported change. Owner review required.")
