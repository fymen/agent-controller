"""In-memory rehearsal of routine checks. No live rules, credentials, files or API calls."""
from base64 import b64encode
from collections import defaultdict
from datetime import datetime, timedelta
import hashlib
import re

from queue_local import BOUNDS, HOSTS, PROJECTS, SHA, ZONE, require
import security


WORK = "nixos-workstations"
PACKAGE = "douyin-data-review"
SOURCE = "packages/" + PACKAGE + ".nix"
URL = ("https://github.com/ZhangYukwiver/DouyinDataReview/releases/download/"
       "v$VERSION/DouyinDataReview-$VERSION-x86_64.AppImage")
DNS, ROUTING = "config/honk/dns.dae", "config/honk/routing.dae"
VERSION = r"(?:0|[1-9][0-9]*)"
STABLE = re.compile(r"v(" + VERSION + r"\." + VERSION + r"\." + VERSION + r")")
RULE = re.compile(r"(domain|qname|ip|dip|geoip|pname|sport|dport|l4proto|upstream)\(([^()]+)\)")


SHARED = {
    "agenix": "ryantm/agenix", "comin": "nlewo/comin", "home-manager": "nix-community/home-manager",
    "nixpkgs": "NixOS/nixpkgs",
}
TRACKED = {
    "nixos-servers": SHARED,
    WORK: {**SHARED, "agent-skills-nix": "Kyure-A/agent-skills-nix", "emacs-overlay": "nix-community/emacs-overlay",
           "hypruse": "IlyasKhallouki/hypruse", "nix-skills": "olafkfreund/nix-skills", "stylix": "danth/stylix"},
}


def public_inputs(project, lock, heads):
    """Only compare known public roots. An upstream difference says nothing about compatibility."""
    require(project in TRACKED and set(heads) == set(TRACKED[project]))
    nodes = lock["nodes"]
    refs = nodes[lock["root"]]["inputs"]
    result = {}
    for name, repo in TRACKED[project].items():
        node = nodes[refs[name]]
        origin, pin, latest = node["original"], node["locked"], heads[name]
        ref = "nixos-26.11" if name == "nixpkgs" else "HEAD"
        require(origin.get("ref", "HEAD") == ref and latest["source"] == repo and latest["ref"] == ref)
        for part in (origin, pin):
            require(part["type"] == "github" and part["owner"] + "/" + part["repo"] == repo)
        require(SHA.fullmatch(pin["rev"]) and SHA.fullmatch(latest["sha"]))
        result[name] = "current" if pin["rev"] == latest["sha"] else "different"
    return result


def sri(data):
    return "sha256-" + b64encode(hashlib.sha256(data).digest()).decode("ascii")


def weekly(row):
    """Only the pinned package, a stable patch, and an exact version/hash delta."""
    public_inputs(WORK, row["lock"], row["heads"])
    old, new, release = row["before"][SOURCE], row["after"][SOURCE], row["release"]
    require(release["draft"] is False and release["prerelease"] is False)
    current, = re.findall(r'^  version = "([0-9]+\.[0-9]+\.[0-9]+)";$', old, re.M)
    tag = STABLE.fullmatch(release["tag_name"])
    require(tag and STABLE.fullmatch("v" + current))
    latest = tag[1]
    prior = tuple(map(int, current.split(".")))
    after = tuple(map(int, latest.split(".")))
    require(prior[0] and prior[:2] == after[:2] and prior < after)
    url = URL.replace("$VERSION", latest)
    asset, = (a for a in release["assets"] if a["name"] == url.rsplit("/", 1)[1])
    data = row["payload"]
    require(type(data) is bytes and type(asset["size"]) is int
            and 0 < len(data) == asset["size"] <= 256 * 1024**2
            and asset["browser_download_url"] == url
            and asset["digest"] == "sha256:" + hashlib.sha256(data).hexdigest())
    template = URL.replace("$VERSION", "${version}")
    require(old.count(f'url = "{template}";') == 1 and sri(data) not in old)
    original = f'  version = "{current}";'
    require(old.count(original) == 1)
    expected = old.replace(original, f'  version = "{latest}";')
    expected, count = re.subn(r'^    hash = "sha256-[A-Za-z0-9+/]{43}=";$',
                              f'    hash = "{sri(data)}";', expected, flags=re.M)
    require(count == 1 and expected == new)
    wrapper = rf"[a-z0-9]{{32}}-({PACKAGE}-{re.escape(latest)}(-[a-z0-9-]+)?|{re.escape(asset['name'])})\.drv"
    require(isinstance(row["builds"], list) and all(re.fullmatch(wrapper, d) for d in row["builds"]))


def parse(line):
    if line.startswith("fallback: "):
        return set(), line.removeprefix("fallback: ")
    conditions, arrow, target = line.partition(" -> ")
    require(arrow and target)
    args = set()
    for clause in conditions.split(" && "):
        match = RULE.fullmatch(clause)
        require(match)
        for value in match[2].split(","):
            value = value.strip(" ")
            require(value and value.isascii() and value.isprintable())
            args.add((match[1], value))
    return args, target


def policy(block, section):
    """Strict fixture subset. The workstation still verifies full Honk syntax locally."""
    require(block.startswith(section + " {\n") and block.endswith("}\n"))
    require(block.count("@nodeDomains@") == 1 and block.count("@relayIPs@") <= int(section == "routing"))
    require("# doona:" not in block and "\r" not in block and "\0" not in block)
    args, targets, protected, fixed = set(), set(), [], []
    ordinary = False
    for raw in block.split("\n"):
        line = raw.lstrip(" ")
        if not line:
            continue
        if line.startswith("#") or "{" in line or "}" in line:
            fixed.append(raw)
            continue
        require(line.isascii() and line.isprintable() and "#" not in line and "//" not in line)
        params, target = parse(line)
        if target == "direct(must)":
            require(not ordinary)
            protected.append(line)
        else:
            ordinary = True
        if "@" in line:
            fixed.append(raw)
        args.update(params)
        targets.add(target)
    return args, targets, protected, fixed


def honk(row):
    """Never move identifiers between files or predicates, including fallbacks."""
    require(row["after"] == row["resampled"] and row["snapshotCheck"] is True)
    for path, section in ((DNS, "dns"), (ROUTING, "routing")):
        old, new = (policy(row[side][path], section) for side in ("before", "after"))
        require(new[0] <= old[0] and new[1] <= old[1] and new[2:] == old[2:])


class RoutineBook:
    """One non-Issue draft per Beijing day. Deliberately no transfer to a real ledger."""
    def __init__(self):
        self.days = set()
        self.weeks = set()

    def preview(self, row, now):
        result = dict(status="blocked", execute=False, productionWrites=False)
        try:
            require(now.utcoffset() is not None)
            date = now.astimezone(ZONE).date()
            week = date.strftime("%G-w%V")
            kind = row["kind"]
            require(kind in {"weekly", "honk"} and row["repo"] == PROJECTS[WORK])
            branch = "weekly-" + week if kind == "weekly" else "daily-honk-" + date.isoformat()
            require(row["branch"] == "codex/" + branch and row["base"] == row["master"]
                    and SHA.fullmatch(row["base"]) and SHA.fullmatch(row["head"])
                    and row["parents"] == [row["base"]] and row["head"] != row["base"])
            require(row["checks"] == [row["repo"], row["base"], row["head"]])
            require(all(row[key] is True for key in ("clean", "scan", "cost", "ci", "regularFiles")))
            require(row["unavailable"] == [] and row["issueWaiting"] is False)
            require(type(row["created"]) is int and 0 <= row["created"] < BOUNDS["draftsPerDay"])
            require(type(row["pending"]) is int and 0 <= row["pending"] < BOUNDS["pendingDrafts"])
            require(date not in self.days and row["usedToday"] is False)
            paths = {SOURCE} if kind == "weekly" else {DNS, ROUTING}
            require(set(row["before"]) == set(row["after"]) == paths)
            require(row["before"] != row["after"] and row["hostChanges"] == [])
            require(isinstance(row["openPRs"], list) and len(row["openPRs"]) < 100)
            for pr in row["openPRs"]:
                require(not pr["ref"].startswith("codex/weekly-" if kind == "weekly" else "codex/daily-honk-"))
                require(isinstance(pr["files"], list) and len(pr["files"]) < 100)
                require(all(f["filename"] not in paths and f.get("previous_filename") not in paths
                            for f in pr["files"]))
            if kind == "weekly":
                require(week not in self.weeks and row["usedWeek"] is False)
                weekly(row)
                self.weeks.add(week)
            else:
                honk(row)
            self.days.add(date)
            result["status"] = "draft_only_simulation"
        except (KeyError, ValueError, AttributeError, TypeError, OverflowError):
            pass
        return result


LESSONS = {
    "retry": "复查已有尝试和交付回执。",
    "blocked": "先确认阻塞条件是否解除。",
    "tests": "保留回归断言并复现最小失败用例。",
    "cost": "对比基线和候选构建计划。",
    "regression": "按相同边界回放修改前后的行为。",
    "scope": "核对需求版本和主机范围。",
    "stale": "重新核对主线和检查来源。",
    "delivery": "核实原始需求和验收回执。",
    "outcome": "对照基线复核指标退化。",
}


def knowledge(events):
    """Deduplicate by repository and task. Never interpolate input text into a draft."""
    samples = defaultdict(set)
    for item in events:
        topic = item["topic"]
        if topic not in LESSONS or item["repo"] not in {PROJECTS[p] for p in HOSTS}:
            continue
        if type(item["number"]) is not int or item["number"] <= 0:
            continue
        if topic == "delivery" and item.get("verified") is not True:
            continue
        samples[topic].add((item["repo"], item["number"]))
    counts = {k: len(samples[k]) for k in LESSONS if samples[k]}
    drafts = {}
    for name, n in counts.items():
        note = f"已观察到 {n} 项独立样本。{LESSONS[name]}请复核成功与失败用例。"
        if n >= 2 and name != "delivery":
            drafts["agents-" + name] = note
            drafts["adr-" + name] = note
        if n >= 3:
            drafts["skill-" + name] = note
    return dict(counts=counts, advice=[LESSONS[k] for k in list(counts)[:4]], drafts=drafts, execute=False)


def watch(now, first_day, state):
    """Catch-up preview only. An ambiguous or failed write is never retried."""
    require(now.utcoffset() is not None)
    now = now.astimezone(ZONE)
    alerts = []
    for flag in ("paused", "halt", "pending", "incomplete"):
        if state.get(flag) is not False:
            alerts.append(flag)
    if state.get("daily") not in {"absent", "finished", "started"}:
        alerts.append("daily")
    if state.get("daily") == "started":
        start = state.get("started")
        if (not isinstance(start, datetime) or start.utcoffset() is None or
                not timedelta(0) <= now - start <= timedelta(hours=4)):
            alerts.append("daily")
    due = now.date() >= first_day and 10 <= now.hour < 23 and state.get("daily") == "absent"
    return dict(alerts=alerts, catchUp=due and not alerts, execute=False)


def fixture(kind, now):
    """Synthetic package bytes and minimal, already redacted policies."""
    date = now.astimezone(ZONE).date()
    repo, base, head = PROJECTS[WORK], "a"*40, "b"*40
    row = dict(kind=kind, repo=repo, base=base, master=base, head=head, parents=[base], checks=[repo, base, head],
               usedToday=False, usedWeek=False, issueWaiting=False, unavailable=[], hostChanges=[], openPRs=[],
               clean=True, scan=True, cost=True, ci=True, regularFiles=True, pending=0, created=0)
    if kind == "weekly":
        nodes = {"root": {"inputs": {name: name for name in TRACKED[WORK]}}}
        heads = {}
        for name, repo in TRACKED[WORK].items():
            owner, upstream = repo.split("/")
            ref = "nixos-26.11" if name == "nixpkgs" else "HEAD"
            part = dict(owner=owner, repo=upstream, type="github")
            nodes[name] = dict(original=dict(part, ref=ref), locked=dict(part, rev=base))
            heads[name] = dict(source=repo, ref=ref, sha=base)
        row.update(lock=dict(root="root", nodes=nodes), heads=heads)
        url = URL.replace("$VERSION", "1.1.1")
        payload = b"synthetic release"
        asset = dict(name=url.rsplit("/", 1)[1], size=len(payload), browser_download_url=url,
                     digest="sha256:" + hashlib.sha256(payload).hexdigest())
        template = URL.replace("$VERSION", "${version}")
        old = f'  version = "1.1.0";\n    url = "{template}";\n    hash = "{sri(b"prior")}";\n'
        new = old.replace("1.1.0", "1.1.1").replace(sri(b"prior"), sri(payload))
        row.update(branch=date.strftime("codex/weekly-%G-w%V"), before={SOURCE: old}, after={SOURCE: new},
                   payload=payload, builds=[], release=dict(tag_name="v1.1.1", prerelease=False,
                                                          draft=False, assets=[asset]))
    else:
        require(kind == "honk")
        dns = "dns {\n  qname(@nodeDomains@) -> direct\n  fallback: direct\n}\n"
        rules = ("routing {\n  dip(@relayIPs@) -> direct(must)\n  domain(@nodeDomains@) -> direct(must)\n"
                 "  pname(browser, editor) -> proxy\n  fallback: direct\n}\n")
        changed = rules.replace("browser, editor", "editor")
        row.update(branch="codex/daily-honk-" + date.isoformat(), before={DNS: dns, ROUTING: rules},
                   after={DNS: dns, ROUTING: changed}, resampled={DNS: dns, ROUTING: changed}, snapshotCheck=True)
    return row


def exercise():
    now = datetime(2026, 12, 26, 10, tzinfo=ZONE)
    book = RoutineBook()
    patch, rules = (fixture(kind, now) for kind in ("weekly", "honk"))
    require(book.preview(dict(patch, payload=b"wrong"), now)["status"] == "blocked")
    weekly_result = book.preview(patch, now)
    require(book.preview(rules, now)["status"] == "blocked")
    later = now + timedelta(days=1)
    honk_result = book.preview(fixture("honk", later), later)
    require(weekly_result["status"] == honk_result["status"] == "draft_only_simulation")
    notes = knowledge([dict(repo=PROJECTS[WORK], topic="tests", number=i) for i in (1, 1, 2, 3)])
    require(len(notes["drafts"]) == 3)
    state = dict(daily="absent", paused=False, halt=False, pending=False, incomplete=False)
    require(watch(now, now.date(), state)["catchUp"])
    stopped = watch(now, now.date(), dict(state, halt=True))
    require(not stopped["catchUp"])
    history = {}
    def sample(fix):
        advisory = dict(severity="high", enabledHosts=["desktop"], fix=fix)
        report = {"security": {"nixpkgs": {"GHSA-aaaa-bbbb-cccc": advisory}}}
        return security.update(report, history, {}, now.date().isoformat(), patch["base"], HOSTS[WORK])
    require(sample("not-in-pin")["counts"]["P1"] == 1 and sample("not-in-pin")["changes"] == 0)
    fixed = sample("in-pin")
    require(fixed["counts"]["P3"] == 1 and fixed["changes"] == 1)
    return dict(weekly=weekly_result["status"], honk=honk_result["status"], watch=stopped["alerts"],
                knowledge=len(notes["drafts"]), security="P1-to-P3", execute=False, productionWrites=False)
