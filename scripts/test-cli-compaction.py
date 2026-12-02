#!/usr/bin/env python3
"""Exercise real CLI compaction, journal retirement and catalog publication.

All service data, generated test keys and state live in one temporary directory.
Capability links and Recovery Keys are captured, never printed in the report.
"""
from pathlib import Path
import json
import http.client
import http.server
import os
import re
import signal
import socket
import subprocess
import tempfile
import time
import threading
import urllib.request


ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    subprocess.run(["cargo", "build", "--locked", "-p", "fubix-cli", "-p", "fubix-server"], cwd=ROOT, check=True)
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target.is_absolute():
        target = ROOT / target
    with tempfile.TemporaryDirectory(prefix="fubix-cli-compaction-") as temporary:
        scratch = Path(temporary).resolve()
        with socket.socket() as endpoint:
            endpoint.bind(("127.0.0.1", 0))
            port = endpoint.getsockname()[1]
        backend = f"http://127.0.0.1:{port}"
        state = {"fail_next": False, "purge_requests": 0}

        class FaultProxy(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_arguments):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                upstream = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                try:
                    upstream.request("POST", self.path, body, {"Content-Type": "application/octet-stream"})
                    response = upstream.getresponse()
                    payload = response.read()
                    status = response.status
                    if self.path == "/v10/object/purge":
                        state["purge_requests"] += 1
                        if state["fail_next"]:
                            state["fail_next"] = False
                            status, payload = 503, b""
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                finally:
                    upstream.close()

        proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FaultProxy)
        proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        proxy_thread.start()
        origin = f"http://127.0.0.1:{proxy.server_port}"
        config = scratch / "server.toml"
        config.write_text(
            f'listen = "127.0.0.1:{port}"\n'
            f'[storage]\npath = {json.dumps(str(scratch / "server"))}\nshards = 2\n'
            '[admission]\nrequire_admission = true\nproof_of_work_difficulty = 2\nchallenge_window_secs = 600\n'
            f'[shell]\ndirectory = {json.dumps(str(ROOT / "web"))}\n', encoding="utf-8")
        report = {}
        with (scratch / "server.log").open("w+") as log:
            server = subprocess.Popen([target / "debug/fubixd", "--config", config, "run"], cwd=ROOT,
                                      stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                for _ in range(100):
                    if server.poll() is not None:
                        raise RuntimeError("isolated CLI service exited before readiness")
                    try:
                        with urllib.request.urlopen(backend, timeout=1) as response:
                            if response.status == 200:
                                break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("isolated CLI service did not become ready")
                for profile in ("local-only", "recoverable"):
                    directory = scratch / profile
                    directory.mkdir(mode=0o700)
                    prefix = [str(target / "debug/fubix"), "--origin", origin, "--plain",
                              "--key-file", str(directory / "key"), "--state", str(directory / "state.redb")]
                    if profile == "local-only":
                        prefix.append("--local-only")

                    def cli(*arguments: str, accepted: bool = True) -> str:
                        result = subprocess.run([*prefix, *arguments], cwd=ROOT, capture_output=True,
                                                text=True, timeout=60, stdin=subprocess.DEVNULL)
                        if (result.returncode == 0) != accepted:
                            # Do not echo arguments or output containing generated capabilities.
                            raise AssertionError(f"{profile}: {arguments[0]} returned {result.returncode}, expected success={accepted}")
                        return result.stdout

                    cli("init", "--unsafe-plaintext")
                    content = directory / "content.txt"
                    content.write_text("original\n", encoding="utf-8")
                    created = cli("new", str(content))
                    link = re.search(re.escape(origin) + r"/#v10/\S+", created).group(0)
                    content.write_text("retained document\n", encoding="utf-8")
                    cli("edit", link, str(content))
                    def normalize_ages(text: str) -> str:
                        return re.sub(r"\b\d+[smhd]\d*[smh]?\s+ago\b", "<age> ago", text)

                    before = normalize_ages(cli("history", link))
                    cli("purge", link, accepted=False)
                    assert normalize_ages(cli("history", link)) == before, "unconfirmed compaction changed history"
                    state["fail_next"] = True
                    cli("purge", link, "--yes", accepted=False)
                    after_loss = state["purge_requests"]
                    cli("purge", link, "--yes")
                    assert state["purge_requests"] - after_loss == 2, "CLI recovery started a second compaction instead of replaying and confirming its pending command"
                    assert cli("open", link, "--file", "content.txt") == content.read_text(), "compaction changed document bytes"
                    history = cli("history", link)
                    assert len(re.findall(r"^\*\s+[0-9a-f]{10}\b", history, re.MULTILINE)) == 1
                    assert len(re.findall(r"^\s*[ *]\s+[0-9a-f]{10}\b", history, re.MULTILINE)) == 1
                    content.write_text("edited after compaction\n", encoding="utf-8")
                    cli("edit", link, str(content))
                    cli("purge", link, "--yes")
                    assert cli("open", link, "--file", "content.txt") == content.read_text()
                    cli("remove", link, "--yes")
                    cli("open", link, accepted=False)
                    report[profile] = {"confirmation": True, "content_preserved": True,
                                       "single_snapshot": True, "committed_reply_loss": True, "edit_and_repeat": True, "delete_after_compaction": True}
            finally:
                proxy.shutdown()
                proxy.server_close()
                proxy_thread.join(timeout=5)
                if server.poll() is None:
                    os.killpg(server.pid, signal.SIGTERM)
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        os.killpg(server.pid, signal.SIGKILL)
                        server.wait()
        print(json.dumps(report, indent=2, sort_keys=True))
        print("CLI compaction and publication: PASS")


if __name__ == "__main__":
    main()
