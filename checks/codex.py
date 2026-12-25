"""Probe the installed CLI without a login, a model turn, or a real workspace."""
import json
import os
import subprocess
import tempfile

with tempfile.TemporaryDirectory(prefix="app-server-check-") as folder:
    env = {"HOME": folder, "CODEX_HOME": folder, "PATH": os.environ["PATH"], "LANG": "C.UTF-8"}
    request = {"id": 1, "method": "initialize", "params": {
        "clientInfo": {"name": "symphony_compat", "title": "Symphony", "version": "0.0.3"}}}
    messages = [request, {"method": "initialized", "params": {}}]
    result = subprocess.run(["codex", "app-server", "--listen", "stdio://"], cwd=folder, env=env,
                            input="".join(json.dumps(item) + "\n" for item in messages),
                            text=True, capture_output=True, timeout=15, check=True)
    reply, = [row for row in map(json.loads, result.stdout.splitlines()) if row.get("id") == 1]
    if reply["result"]["codexHome"] != folder or not reply["result"]["userAgent"].startswith("symphony_compat/"):
        raise SystemExit("unexpected app-server handshake")
    print("Codex initialize / initialized passed without a thread or model call")
