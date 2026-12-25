"""Read two local projects without using a production credential, ledger, model or remote runner."""
import argparse
from datetime import datetime
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.request

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import queue_local as queue
import security


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def public_api(path):
    """Only fixed upstream public GETs. Neither user tokens nor repository names are forwarded."""
    if not re.fullmatch(
        r"repos/(?:NixOS/(?:nixpkgs|nix)/(?:security-advisories(?:/GHSA-[a-z0-9-]+|\?state=published&per_page=100&sort=updated&direction=desc)"
        r"|commits/nixos-\d\d\.\d\d|compare/[a-f0-9]{40}\.\.\.[a-f0-9]{40}\?per_page=1|pulls/[0-9]+)"
        r"|hyprwm/Hyprland/releases/latest)", path):
        raise ValueError("unexpected endpoint")
    client = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request("https://api.github.com/" + path, headers={"User-Agent": "Local-Nix-Observer"})
    with client.open(req, timeout=15) as source:
        buf = source.read(4*1024*1024+1)
    if len(buf) > 4*1024*1024:
        raise ValueError("public API response too large")
    return json.loads(buf)


def command(root, *args):
    return subprocess.run(args, cwd=root, check=True, capture_output=True, stdin=subprocess.DEVNULL,
                          timeout=300, text=True).stdout.strip()


def profile(root, commit):
    result = json.loads(command(root, "nix", "eval", "--offline", "--no-update-lock-file",
                                "--option", "allow-import-from-derivation", "false",
                                "--json", "git+" + root.resolve().as_uri() +
                                "?rev=" + commit + "&allRefs=1#nixosConfigurations", "--apply", """
      hosts: let
        enabled = pred: builtins.filter (h: pred hosts.${h}.config.services) (builtins.attrNames hosts);
      in {
        hosts = builtins.attrNames hosts;
        hyprland = if hosts ? desktop then hosts.desktop.config.programs.hyprland.package.version else null;
        enabled = {
          redis = enabled (s: builtins.any (x: x.enable or false) (builtins.attrValues (s.redis.servers or {})));
          nginx = enabled (s: s.nginx.enable or false);
          writefreely = enabled (s: s.writefreely.enable or false);
          discourse = enabled (s: s.discourse.enable or false);
          openssh = enabled (s: s.openssh.enable or false);
          postgresql = enabled (s: s.postgresql.enable or false);
        };
      }"""))
    hosts = set(queue.HOSTS[root.name])
    queue.require(set(result["hosts"]) == hosts and set(result["enabled"]) == security.MODULES)
    queue.require(all(set(values) <= hosts for values in result["enabled"].values()))
    return result


def atomic(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
        json.dump(data, f, sort_keys=True, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def inspect_project(root, state, api, now, pinned=None):
    git = ["git", "--no-replace-objects", "--no-optional-locks"]
    commit = command(root, *git, "rev-parse", "HEAD")
    queue.require(queue.SHA.fullmatch(commit))
    if pinned is not None and commit != pinned:
        return {"project": root.name, "status": "unverified_revision", "productionWrites": False}
    tracked = command(root, *git, "ls-files", "-z").split("\0")
    paths = [p for p in tracked if p]
    clean = not command(root, *git, "status", "--porcelain")
    if not clean:
        return {"project": root.name, "status": "pending_local_changes", "productionWrites": False}
    local = profile(root, commit)
    _, pin = security.pin(root)
    statefile = state/(root.name + ".json")
    prior = json.loads(statefile.read_text()) if statefile.exists() else {}
    history = prior.get("history", {})
    records = {}
    missing = []
    day = now.date().isoformat()
    if api:
        for source in security.SOURCES:
            try:
                records[source] = security.advisories(source, now, local, api, root, history.get(source, {}))
            except security.ERRORS:
                missing.append(source)
    else:
        missing.extend(security.SOURCES)
    security_summary = security.update({"security": records}, history, {}, day, commit, local["hosts"])
    proposals = []
    if local.get("hyprland") and api:
        try:
            row = api("repos/hyprwm/Hyprland/releases/latest")
            if row["draft"] or row["prerelease"]:
                raise ValueError("unexpected prerelease")
            tag = row["tag_name"]
            if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
                raise ValueError("unexpected release")
            if tuple(map(int,tag[1:].split("."))) > tuple(map(int,local["hyprland"].split("."))):
                proposals.append({"type": "review-hyprland", "release": tag})
        except security.ERRORS:
            missing.append("hyprland")
    facts = {"tracked": len(paths), "nix": sum(p.endswith(".nix") for p in paths),
             "tests": sum(Path(p).name.startswith("test_") for p in paths)}
    observations = prior.get("days", {})
    observations[day] = dict(facts, revision=commit, clean=clean, pin=pin)
    queue.require(command(root, *git, "rev-parse", "HEAD") == commit)
    if not clean or command(root, *git, "status", "--porcelain"):
        raise ValueError("Uncommitted project changes")
    atomic(statefile, dict(days=observations, history=history, suggestions=proposals, incomplete=missing))
    return {"project": root.name, "hosts": len(local["hosts"]), **facts, "advisories": security_summary,
            "incomplete": missing, "localSuggestions": len(proposals), "productionWrites": False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--projects", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--upstream", action="store_true")
    parser.add_argument("--pinned", action="store_true")
    args = parser.parse_args()
    pins = json.loads(Path(__file__).with_name("pilot.json").read_text()) if args.pinned else {}
    os.umask(0o077)
    args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = args.state.stat()
    queue.require(not args.state.is_symlink() and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0)
    with (args.state/"lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        memo = {}
        def cached(path):
            if path not in memo:
                memo[path] = public_api(path)
            return memo[path]
        now = datetime.now(queue.ZONE)
        for project in queue.HOSTS:
            result = inspect_project(args.projects / project, args.state, cached if args.upstream else None, now,
                                     pins[project] if args.pinned else None)
            print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
