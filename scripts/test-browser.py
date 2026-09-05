#!/usr/bin/env python3
"""Run the real browser regression with isolated service state and profile."""

from pathlib import Path
import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.request


ROOT = Path(__file__).resolve().parent.parent


def stop_group(process: subprocess.Popen) -> None:
    # The browser driver can fail before it closes Chromium; reap its group too.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def main() -> None:
    chrome = os.environ.get("FUBIX_CHROME") or next(
        (path for name in ("google-chrome", "chromium", "chromium-browser")
         if (path := shutil.which(name))),
        None,
    )
    if not chrome:
        raise SystemExit("Set FUBIX_CHROME to a Chromium executable")
    subprocess.run(["cargo", "build", "--locked", "-p", "fubix-server"], cwd=ROOT, check=True)
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target.is_absolute():
        target = ROOT / target
    with tempfile.TemporaryDirectory(prefix="fubix-browser-") as temporary:
        scratch = Path(temporary)
        with socket.socket() as service_socket, socket.socket() as cdp_socket:
            service_socket.bind(("127.0.0.1", 0))
            cdp_socket.bind(("127.0.0.1", 0))
            service_port = service_socket.getsockname()[1]
            cdp_port = cdp_socket.getsockname()[1]
        origin = f"http://127.0.0.1:{service_port}"
        config = scratch / "server.toml"
        config.write_text(
            f'listen = "127.0.0.1:{service_port}"\n'
            f'[storage]\npath = {json.dumps(str(scratch / "data"))}\nshards = 2\n'
            f'[shell]\ndirectory = {json.dumps(str(ROOT / "web"))}\n',
            encoding="utf-8",
        )
        with (scratch / "server.log").open("w+") as log:
            server = subprocess.Popen(
                [target / "debug/fubixd", "--config", config, "run"],
                cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
            )
            try:
                for _ in range(100):
                    if server.poll() is not None:
                        raise RuntimeError("test service exited before readiness")
                    try:
                        with urllib.request.urlopen(origin, timeout=1) as response:
                            if response.status == 200:
                                break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("test service did not become ready")
                environment = dict(os.environ, FUBIX_CHROME=chrome,
                                   FUBIX_CDP_PORT=str(cdp_port),
                                   FUBIX_CHROME_PROFILE=str(scratch / "profile"))
                driver = subprocess.Popen(
                    ["node", ROOT / "scripts/browser-test.mjs", origin],
                    cwd=ROOT, env=environment, start_new_session=True,
                )
                try:
                    status = driver.wait(timeout=180)
                    if status:
                        raise RuntimeError(f"browser regression exited with status {status}")
                finally:
                    stop_group(driver)
            except Exception:
                log.seek(0)
                print(log.read())
                raise
            finally:
                stop_group(server)


if __name__ == "__main__":
    main()
