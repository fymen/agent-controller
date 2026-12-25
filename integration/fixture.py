"""Deterministic Codex protocol peer for the local Symphony acceptance test."""
import json
import os
from pathlib import Path
import sys


def send(data):
    print(json.dumps(data), flush=True)


project, number, task = sys.argv[1:]
identifier = f"GH-{int(number)}"

for line in sys.stdin:
    req = json.loads(line)
    if "id" not in req:
        continue
    params = req.get("params", {})
    if req["method"] == "initialize":
        result = {"userAgent": "fixture"}
    elif req["method"] == "thread/start":
        if params["sandbox"] != "read-only" or "SYMPHONY_READER" in os.environ:
            raise SystemExit("unsafe thread")
        result = {"thread": {"id": "test-thread"}}
    elif req["method"] == "turn/start":
        prompt = params["input"][0]["text"]
        root = Path(os.environ["SYMPHONY_WORKSPACE"])
        if (params["sandboxPolicy"]["type"] != "readOnly"
                or params["sandboxPolicy"].get("networkAccess") is not False
                or Path.cwd() != root / identifier
                or f"Repository fymen/{project}. Task {identifier}." not in prompt
                or "fixture-only" not in prompt or "task=" + task not in prompt):
            raise SystemExit("unexpected request")
        with (root / "received").open("x") as record:
            json.dump(dict(project=project, number=int(number), task=task,
                           file="docs/fixture.org", text=f"Local validation for {identifier}.\n"), record)
        result = {"turn": {"id": "test-turn"}}
    else:
        raise SystemExit("unexpected method")
    send({"id": req["id"], "result": result})
    if req["method"] == "turn/start":
        send({"method": "turn/completed", "params": {"turn": {"id": "test-turn", "status": "completed"}}})
