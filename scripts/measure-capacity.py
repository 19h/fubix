#!/usr/bin/env python3
"""Measure a disposable, loopback-only service using real native client operations."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import math
import os
from pathlib import Path
import platform
import socket
import subprocess
import tempfile
import time
from urllib.request import urlopen


def positive(value):
    count = int(value)
    if count < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path, help="directory containing fubix and fubixd")
    parser.add_argument("--clients", type=positive, default=4)
    parser.add_argument("--drops", type=positive, default=16)
    parser.add_argument("--bytes", type=positive, default=4096, help="random bytes per document")
    parser.add_argument("--work-dir", type=Path, help="parent on the storage device under test")
    args = parser.parse_args()
    binaries = args.binaries.resolve()
    template = (Path(__file__).resolve().parents[1] / "deploy/fubixd.prod.toml.example").read_text()
    with tempfile.TemporaryDirectory(dir=args.work_dir) as temporary, ExitStack() as cleanup:
        work = Path(temporary).resolve()
        with socket.socket() as service, socket.socket() as ops:
            service.bind(("127.0.0.1", 0))
            ops.bind(("127.0.0.1", 0))
            app_addr = f"127.0.0.1:{service.getsockname()[1]}"
            ops_addr = f"127.0.0.1:{ops.getsockname()[1]}"
        config = template.replace("127.0.0.1:8788", app_addr).replace("127.0.0.1:9091", ops_addr)
        config = config.replace('"/var/lib/fubix/data"', json.dumps(str(work / "data")))
        config = config.replace('directory = "/usr/share/fubix/web"', '')
        path = work / "config.toml"
        path.write_text(config)
        server = subprocess.Popen([binaries / "fubixd", "--config", path, "run"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def stop():
            if server.poll() is None:
                server.terminate()
            try:
                server.wait(timeout=20)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
        cleanup.callback(stop)
        for _ in range(300):
            if server.poll() is not None:
                raise RuntimeError("benchmark service failed to start")
            try:
                with urlopen(f"http://{ops_addr}/readyz", timeout=1) as response:
                    if response.status == 200:
                        break
            except OSError:
                time.sleep(0.1)
        else:
            raise TimeoutError("service failed readiness")
        def cycle(index):
            device = work / f"device-{index}"
            device.mkdir(mode=0o700)
            document = device / "payload.bin"
            samples = {}
            def cli(operation, *flags):
                started = time.monotonic()
                cmd = [binaries / "fubix", "--origin", f"http://{app_addr}", "--config", path_client,
                       "--local-only", "--state", device / "state", "--key-file", device / "key",
                       "--json", operation, *flags]
                result = subprocess.run(cmd, capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
                if result.returncode:
                    raise RuntimeError(f"{operation} exited with code {result.returncode}")
                samples[operation] = 1000 * (time.monotonic() - started)
                return result.stdout
            path_client = device / "client.toml"
            path_client.touch()
            cli("init", "--unsafe-plaintext")
            document.write_bytes(os.urandom(args.bytes))
            link = json.loads(cli("new", document))["link"]
            document.write_bytes(os.urandom(args.bytes))
            cli("edit", link, document)
            cli("open", link, "--output", device / "download")
            if document.read_bytes() != (device / "download").read_bytes():
                raise RuntimeError("download differs from committed edit")
            cli("remove", link, "--yes")
            del samples["init"]
            return samples
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=args.clients) as pool:
            samples = list(pool.map(cycle, range(args.drops)))
        elapsed = time.monotonic() - started
        with urlopen(f"http://{ops_addr}/metrics", timeout=5) as response:
            metrics = {line.split()[0]: int(line.split()[1]) for line in response.read().decode().splitlines()
                       if line.startswith(("fubix_store_disk_bytes ", "fubix_store_live_bytes ",
                                           "fubix_api_storage_full_total "))}
        def quantiles(op):
            values = sorted(row[op] for row in samples)
            return {f"p{q}": round(values[math.ceil(q / 100 * len(values)) - 1], 2) for q in (50, 95, 99)}
        shutdown = time.monotonic()
        stop()
        shutdown_ms = round(1000 * (time.monotonic() - shutdown), 2)
        print(json.dumps({"shutdown_ms": shutdown_ms, "system": platform.system(), "machine": platform.machine(),
                          "clients": args.clients, "drops": args.drops, "payload_bytes": args.bytes,
                          "elapsed_secs": round(elapsed, 2), "post_delete_metrics": metrics,
                          "cli_wall_ms": {op: quantiles(op) for op in samples[0]}}, indent=2))


if __name__ == "__main__":
    main()
