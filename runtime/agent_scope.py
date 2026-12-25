"""Shared review levels and the non-delegable L5 boundary. No mutations."""
from difflib import SequenceMatcher
from pathlib import Path
import re
import subprocess
import unicodedata


TIERS = {"L1", "L2", "L4"}
BOUNDARY = 3
# A single new data fixture, never executable prose, commands, or a skill definition.
EXAMPLE = re.compile(r"skills/(nixos-config|deployment|troubleshooting|package-maintenance|"
                     r"network-maintenance|emacs-config|hyprland-desktop)/examples/(config-change|diagnosis|delivery)\.json")
SCENARIOS = {"config-change": ["impact", "syntax", "tests", "evaluation", "cost"],
             "diagnosis": ["identity", "baseline", "services", "evidence"],
             "delivery": ["scope", "baseline", "checks", "receipt"]}


def example(path, old, new, body, files):
    import json
    sub = EXAMPLE.fullmatch(path)
    require(sub and len(files) == 1 and old is None and new == b"100644")
    scenario = sub[2]
    require(scenario in SCENARIOS)
    expected = dict(scenario=scenario, checks=SCENARIOS[scenario])
    require(body == json.dumps(expected, indent=2) + "\n")

# Policy documents and the controller's trusted inputs change who may act.
POLICY = {"scripts/issue_implementation.py", "scripts/test_issue_implementation.py",
          "scripts/github_roles.py", "scripts/github_broker.py", "scripts/agent_developer.py",
          "scripts/test_agent_identities.py", "system/agent-identities.nix", "scripts/weekly.py",
          "scripts/honk_rules.py", "scripts/honk_dns.py",
          "docs/deployment.org", "docs/testing.org", "agents.org", "docs/review.org", "docs/agent-workflow.org", "docs/issue-webhook.org",
          "docs/issue-intake.org", "docs/weekly-maintenance.org", "docs/continuous-improvement.org",
          "docs/honk-snapshots.org", "scripts/agent_scope.py", "scripts/inventory.py",
          "scripts/autonomy.py", "scripts/agent_release.py", "scripts/test_autonomy.py",
          "scripts/test_pr_review.py", "scripts/test_review_code.py", "scripts/test_delivery.py",
          "scripts/test_issue_queue.py", "scripts/test_issue_worker.py", "scripts/test_issue_comments.py",
          "scripts/test_issue_lifecycle.py", "scripts/test_evolution.py", "scripts/test_evolution_security.py",
          "scripts/test_honk_snapshot.py", "scripts/test_ci_checks.py", "checks/hosts.nix",
          ".github/CODEOWNERS", ".gitattributes", ".gitmodules", "CODEOWNERS"}
# Scan additions and deletions. The model must also check indirect effects.
PRIVILEGED = re.compile(
    r"(?i)(?:\bsudo(?:ers)?\b|security\s*\.\s*(?:polkit|pam|wrappers|doas|sudo)|"
    r"trusted[-_ ]?(?:users|public.keys|substituters)|extra[-_ ]?substituters|\bsubstituters\b|"
    r"\b(?:authorizedKeys|passwordFile|hashedPassword|initialPassword|privateKey|secretFile|"
    r"permitRootLogin|passwordAuthentication|allowUsers|allowGroups|extraGroups|"
    r"capabilities|keyFile|identityFile|sops|agenix|disko|luks|fileSystems|swapDevices|"
    r"mkfs|wipefs|parted|mount|chown|setcap|setuid|setgid|wheel)\b|"
    r"ssh-(?:ed25519|rsa)|BEGIN [A-Z ]*PRIVATE KEY|(?:_TOKEN|_SECRET|_PASSWORD)\b|"
    r"review-policy|worker\.lock|reviews\.json|policy\.txt|\.codex/|\.ssh/|\.git/|"
    r"GITHUB_(?:ENV|PATH|OUTPUT|TOKEN)|branch.protection|rulesets|permissions:|refs/heads/deploy/|agent-no-deploy|Agent-Deployment|"
    r"nixos-rebuild\s+(?:switch|boot|test)|switch-to-configuration|systemctl\s+(?:restart|enable)|"
    r"trusted[-_]keys|build-users-group|\.secrets\b|"
    r"\b(?:sudoers|nopasswd|pkexec|polkit|password|passwd|shadow|secret|credentials?)\b)"
)


def require(ok):
    if not ok:
        raise ValueError("Authority or evidence unavailable")


def level(path):
    """Conservative review hints. A path never grants permission to act."""
    if path.startswith(("migration/", "checks/", "runtime/", "integration/")) or path == "WORKFLOW.md":
        return 5
    if EXAMPLE.fullmatch(path):
        return 1
    if (path in POLICY or path.startswith((".github/actions/", ".codex/", ".agents/", "docs/decisions/",
                                           ".github/ISSUE_TEMPLATE/"))
            or Path(path).name in {"AGENTS.md", "SKILL.md", "CODEOWNERS"}
            or path.endswith((".gpg", ".p12", ".pfx", ".kdbx"))
            or path in {"AGENTS.md", "docs/security.org", "scripts/delivery.py", "scripts/issue_queue.py",
                 "scripts/honk_snapshot.py", "scripts/relay_users.py", "scripts/ci_checks.py"}
            or path.startswith(("inventory/", ".github/workflows/", "skills/", "scripts/evolution", "scripts/test_evolution",
                                "scripts/nixos-evolution-", "scripts/nixos-issue-"))
            or path in {"scripts/pr_review.py", "scripts/review_code.py", "scripts/review_runner.py", "scripts/issue_worker.py", "scripts/maintenance_gate.py", "scripts/issue_comments.py", "scripts/issue_lifecycle.py"}
            or any(part.lower() in {"secrets", "mysecrets", ".ssh", ".gnupg", "credentials", ".env"}
                   for part in Path(path).parts)
            or path.endswith((".age", ".pem", ".key", "hardware-configuration.nix", "configuration.nix"))
            or path in {"hosts/laptop/media.nix", "scripts/laptop-media.sh"}):
        return 5
    if path.startswith("deploy/") or path in {
        "Makefile", "scripts/vps_plan.py", "flake.nix", "scripts/rollout.py",
        "scripts/rollout-worker.sh", "scripts/doctor.py", "scripts/comin_accept.py", "system/comin-acceptance.nix",
    }:
        return 4
    if (path.startswith("docs/") or path in {"Readme.org", "agents.org", ".github/pull_request_template.md"}
            or (path.startswith("scripts/test_") and path.endswith(".py"))):
        return 1
    return 2


def paths(files):
    result = []
    for f in files:
        require(f["status"] in {"added", "modified", "removed", "renamed"})
        if f["status"] == "renamed":
            require(f.get("previous_filename"))
        for key in ("filename", "previous_filename"):
            if key not in f:
                continue
            path = f[key]
            require(path and path == Path(path).as_posix() and not Path(path).is_absolute()
                    and ".." not in Path(path).parts and ".git" not in Path(path).parts
                    and all(c.isprintable() for c in path))
            result.append(path)
    require(result and len(result) == len(set(result)))
    return sorted(result)


def classify(files):
    try:
        tier = max(map(level, paths(files)))
    except (KeyError, TypeError, ValueError):
        return "protected"
    return "L" + str(tier) if tier < 5 else "protected"


def sensitive(path, line):
    text = unicodedata.normalize("NFKC", line)
    return (any(unicodedata.category(c) in ("Cf", "Cc") and c != "\t" for c in text)
            or bool(PRIVILEGED.search(text)) or "AGE-SECRET-" in text)


def source_identity(lines):
    import json
    value = json.loads("\n".join(lines))
    for name, node in value["nodes"].items():
        if name != "mysecrets":
            for field in ("rev", "lastModified", "narHash", "revCount"):
                node.get("locked", {}).pop(field, None)
    return value


def inspect(root, base, head, *, implementation_paths=()):
    """Read exact Git blobs, including both sides of renames, never a GitHub patch fragment."""
    def git(*args, allowed=(0,)):
        p = subprocess.run(["git", "--no-replace-objects", "--no-optional-locks", *args], cwd=root, capture_output=True,
                           stdin=subprocess.DEVNULL, timeout=30)
        require(p.returncode in allowed)
        return p.stdout
    require(all(re.fullmatch("[a-f0-9]{40}", rev) for rev in (base, head)))
    git("merge-base", "--is-ancestor", base, head)
    git("diff", "--check", "--no-ext-diff", "--no-textconv", base, head)
    files = git("diff", "--name-only", "--no-ext-diff", "--no-textconv", "--no-renames",
                "-z", base, head).decode().rstrip("\0").split("\0")
    require(0 < len(files) <= 100)
    require(not implementation_paths)
    require(classify([{"filename": p, "status": "modified"} for p in files]) in TIERS)
    def source(ref, path):
        record = git("ls-tree", "-z", ref, "--", ":(literal)" + path)
        if not record:
            return None, []
        mode, obj = record.split(b"\t", 1)
        require(obj == path.encode() + b"\0" and mode.split()[0] in (b"100644", b"100755")
                and mode.split()[1] == b"blob")
        blob = mode.split()[2].decode()
        require(int(git("cat-file", "-s", blob)) <= 1024*1024)
        raw = git("cat-file", "blob", blob)
        require(b"\0" not in raw)
        return mode.split()[0], raw.decode().split("\n")
    rows = []
    for path in files:
        old, a = source(base, path)
        new, b = source(head, path)
        if EXAMPLE.fullmatch(path):
            example(path, old, new, "\n".join(b), files)
            require(source(base, "/".join(path.split("/")[:2]) + "/SKILL.md")[0] == b"100644")
        if path == "flake.lock":
            # Pin changes may update hashes, never transfer a dependency to a different source.
            require(old and new and source_identity(a) == source_identity(b))
        require((old or new) and (old == new or (old is None and new == b"100644") or new is None))
        require(len(a) + len(b) < 20000)
        for tag, start, end, first, last in SequenceMatcher(None, a, b).get_opcodes():
            if tag == "equal":
                continue
            for sign, lines, lo, hi in (("-", a, start, end), ("+", b, first, last)):
                for i in range(lo, hi):
                    require(not sensitive(path, lines[i]))
                    rows.append([path, i+1, sign + lines[i]])
    require(rows)
    return sorted(files), rows
