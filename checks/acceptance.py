"""Local six-host verification. Never load a candidate script or emit trust data."""
import ast
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"runtime"))
from queue_local import HOSTS, MANIFEST, require

REFERENCE = MANIFEST["source"]["commit"]
LEGACY_POLICY = "569d6e94904f0bbe82923f4ae97991db2fbb5a03"
PINS = json.loads((ROOT/"runtime/pilot.json").read_text())
EXPECTED = {h: mode for project in HOSTS.values() for h, mode in project.items()}


def run(*args, timeout=30):
    return subprocess.run(args, check=True, timeout=timeout, capture_output=True, text=True,
                          stdin=subprocess.DEVNULL).stdout.strip()


def git(root, *args):
    return run("git", "--no-replace-objects", "--no-optional-locks", "-C", root, *args)


def expression(source):
    # Extract only the pinned literal. No Python from the legacy tree runs here.
    spec = REFERENCE + ":scripts/autonomy.py"
    require(git(source, "rev-parse", spec) == LEGACY_POLICY)
    tree = ast.parse(git(source, "show", spec))
    node, = [s.value for s in tree.body if isinstance(s, ast.Assign) and
             any(isinstance(x, ast.Name) and x.id == "TRUST" for x in s.targets)]
    require(isinstance(node, ast.Constant) and isinstance(node.value, str))
    return node.value


def pinned(root, rev):
    require(root.name in HOSTS and git(root, "rev-parse", "HEAD") == rev)
    require(not git(root, "status", "--porcelain", "--untracked-files=normal"))


def evaluate(root, rev, expr):
    ref = "git+" + root.resolve().as_uri() + "?rev=" + rev + "&allRefs=1#nixosConfigurations"
    return json.loads(run("nix", "eval", "--offline", "--no-update-lock-file", "--no-write-lock-file",
                          "--option", "allow-import-from-derivation", "false", "--option", "accept-flake-config",
                          "false", "--json", ref, "--apply", expr, timeout=600))


def compare(before, after):
    require(before.keys() == after.keys() == EXPECTED.keys())
    rows = {}
    for host, mode in EXPECTED.items():
        old, new = before[host], after[host]
        require(re.fullmatch("[a-f0-9]{64}", old["trust"]) and old["trust"] == new["trust"])
        for row in (old, new):
            for key, suffix in (("path", ""), ("drv", r"\.drv")):
                require(re.fullmatch(r"/nix/store/[0-9a-z]{32}-nixos-system-[a-zA-Z0-9.+_-]+" + suffix, row[key]))
        identical = old["drv"] == new["drv"]
        require(identical == (old["path"] == new["path"]))
        require(identical or mode in {"boot", "switch"})
        rows[host] = dict(mode=mode, trustEqual=True, identical=identical)
    return rows


def artifact(row, mode):
    out = Path(row["path"])
    require(run("nix-store", "-q", "--outputs", row["drv"]) == str(out))
    run("nix-store", "--verify-path", str(out), timeout=120)
    require(all((out/name).is_file() for name in ("activate", "bin/switch-to-configuration")))
    units = out/"etc/systemd/system"
    for name in ("comin.service", "comin-acceptance.service", "comin-acceptance.timer"):
        require((units/name).is_file() == (mode in {"boot", "switch"}))


def main(source, projects):
    require(PINS.keys() == HOSTS.keys())
    expr = expression(source)
    legacy, split = evaluate(source, REFERENCE, expr), {}
    for name, rev in PINS.items():
        root = projects/name
        pinned(root, rev)
        data = evaluate(root, rev, expr)
        require(data.keys() == HOSTS[name].keys() and not data.keys() & split.keys())
        split.update(data)
    rows = compare(legacy, split)
    for host, row in rows.items():
        artifact(split[host], row["mode"])
        row["outputVerified"] = True
    for name, rev in PINS.items():
        pinned(projects/name, rev)
    print(json.dumps(dict(mode="local-only", source=REFERENCE, projects=PINS, hosts=rows,
                          productionWrites=False), sort_keys=True))


if __name__ == "__main__":
    try:
        main(*(Path(p).resolve(strict=True) for p in sys.argv[1:]))
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        raise SystemExit("Unverified source, privilege boundary or output. Stop handover.") from None
