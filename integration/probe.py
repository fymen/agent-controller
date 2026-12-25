"""Exercise the pinned release against an isolated GitHub fixture, without user credentials."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import os
from pathlib import Path
import shutil
import signal
import shlex
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
PROJECTS = ("nixos-servers", "nixos-workstations")
ACK = "--i-understand-that-this-will-be-running-without-the-usual-guardrails"


def probe(project, root, *, number=7, task="0"*64, recheck=None):
    """Only a synthetic digest and numeric ID enter the loopback request."""
    if type(number) is not int or not 0 < number < 10**10 or not re.fullmatch("[a-f0-9]{64}", task):
        raise ValueError("Invalid task identity")
    if recheck:
        recheck()
    identifier = f"GH-{number}"
    if project not in PROJECTS:
        raise ValueError("Invalid repository")
    root.mkdir(mode=0o700)
    workspace = root / "work"
    workspace.mkdir()
    received = workspace / "received"
    failures, reads = [], []

    class Issues(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            base = "/repos/fymen/" + project + "/issues"
            path = urlparse(self.path).path
            if path not in (base, base + "/" + str(number)) or self.headers.get("Authorization") != "Bearer local-fixture":
                failures.append("path or authentication")
                return self.send_error(403)
            reads.append(path)
            item = {"number": number, "title": "fixture-only", "state": "open", "body": "task=" + task,
                    "labels": [{"name": "symphony:admitted"}]}
            pending = dict(item, number=number+1, labels=[])
            pr = dict(item, number=number+2, pull_request={})
            if received.exists():
                item["state"] = "closed"
            payload = item if path != base else [pending, pr, item]
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def denied(self):
            failures.append("write")
            self.send_error(403)

        do_POST = do_PUT = do_DELETE = do_PATCH = denied

    cert, key = root / "test.crt", root / "test.key"
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=15)

    ca, cakey, req = root / "ca.crt", root / "ca.key", root / "leaf.csr"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=LocalFixtureCA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", cakey, "-out", ca)
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", key, "-out", req)
    openssl("x509", "-req", "-in", req, "-CA", ca, "-CAkey", cakey, "-days", "1",
            "-copy_extensions", "copy", "-out", cert)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    api = ThreadingHTTPServer(("127.0.0.1", 0), Issues)
    api.socket = tls.wrap_socket(api.socket, server_side=True)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    cfg = root / "WORKFLOW.md"
    command = shlex.join([sys.executable, "-IB", str(ROOT / "fixture.py"), project, str(number), task])
    cfg.write_text((ROOT / "WORKFLOW.md").read_text()
                   .replace("PROJECT", project).replace("RUNNER", json.dumps(command))
                   .replace("LOCAL_URL", f"https://localhost:{api.server_port}"))
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "LANG": "C.UTF-8",
           "SHELL": shutil.which("bash"), "SYMPHONY_READER": "local-fixture",
           "SYMPHONY_WORKSPACE": str(workspace),
           "ERL_FLAGS": f"""+S 2 -public_key cacerts_path '"{ca}"'"""}
    with (root / "probe.log").open("w") as log:
        proc = subprocess.Popen(["symphony", ACK, str(cfg)], env=env, cwd=root,
                                stdout=log, stderr=log, start_new_session=True)
        try:
            deadline = time.monotonic() + 24
            while proc.poll() is None and time.monotonic() < deadline:
                if received.exists() and len(reads) >= 2 and (root / "log/symphony.log.1").is_file() and (
                        f"Completed agent run for issue_id={number} ".encode() in (root / "log/symphony.log.1").read_bytes()):
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError("no confirmed Symphony completion")
            if (failures or proc.poll() is not None or not received.exists() or len(reads) < 2
                    or not (workspace / identifier).is_dir()
                    or any((workspace / n).exists() for n in (f"GH-{number+1}", f"GH-{number+2}"))):
                raise RuntimeError(f"Symphony fixture failed (reads={len(reads)}, errors={failures})")
            reply = json.loads(received.read_text())
            expected = dict(project=project, number=number, task=task, file="docs/fixture.org",
                            text=f"Local validation for {identifier}.\n")
            if reply != expected:
                raise RuntimeError("unbound fixture response")
            if recheck:
                recheck()
            print(f"{project} GitHub adapter + label gate + isolated {identifier} + protocol passed", flush=True)
            return reply
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=4)
            api.shutdown()
            api.server_close()


if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) == 2 else "both"
    with tempfile.TemporaryDirectory(prefix="symphony-probe-") as folder:
        for project in PROJECTS if name == "both" else [name]:
            probe(project, Path(folder) / project)
