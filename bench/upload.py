"""Linux HTTP upload benchmark. Use the same database and files for both builds."""
import argparse
import concurrent.futures
import http.client
import json
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def request(address, path, body=None):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(180)
        sock.connect(str(address))
        if body is None:
            head = f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        else:
            head = (f"POST {path} HTTP/1.1\r\nHost: localhost\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n")
        sock.sendall(head.encode())
        if body is not None:
            sock.sendall(body)
        response = http.client.HTTPResponse(sock)
        response.begin()
        payload = response.read()
        if response.status != 200:
            raise RuntimeError((response.status, payload))
        return json.loads(payload)


def cpu_ms(pid):
    return sum(int(p.read_text().split()[0])
               for p in Path(f"/proc/{pid}/task").glob("*/schedstat")) / 1e6


def trial(binary, args, data, warm):
    with tempfile.TemporaryDirectory(dir=args.spill_parent) as tmp:
        address = Path(tmp, "http.sock")
        server = subprocess.Popen([binary.resolve(), "serve", "--db", args.db, "--http-socket",
                                   address, "--tmpdir", tmp, "--threads", str(args.clients)],
                                  stderr=subprocess.DEVNULL)
        try:
            for _ in range(500):
                if server.poll() is not None:
                    raise RuntimeError(f"server exited with {server.returncode}")
                try:
                    request(address, "/health")
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(.01)
            else:
                raise TimeoutError("server did not become ready")
            path = "/scan?policy=strict" if warm else "/scan"
            if warm:
                request(address, path, data)
            start_cpu = cpu_ms(server.pid)
            start = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(args.clients) as pool:
                replies = list(pool.map(lambda _: request(address, path, data), range(args.clients)))
            wall = (time.monotonic() - start) * 1000
            cpu = cpu_ms(server.pid) - start_cpu
            status = Path(f"/proc/{server.pid}/status").read_text().splitlines()
            peak = int(next(s for s in status if s.startswith("VmHWM:")).split()[1]) / 1024
            reports = [{k: v for k, v in r.items() if k not in ("scan_ms", "cached")} for r in replies]
            assert all(r == reports[0] for r in reports)
            return cpu, wall, peak, sum(r["cached"] for r in replies), reports[0]
        finally:
            server.kill()
            server.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("db", type=Path)
    parser.add_argument("files", type=Path, nargs="+")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--compare", type=Path, help="second binary; alternate build order each run")
    parser.add_argument("--clients", type=int, default=1)
    parser.add_argument("--spill-parent", default="/var/tmp")
    args = parser.parse_args()
    if min(args.runs, args.clients) < 1:
        parser.error("--runs and --clients must be positive")
    builds = [("before", args.binary), ("after", args.compare)] if args.compare else [("single", args.binary)]
    for file in args.files:
        data = file.read_bytes()
        for warm in [False, True]:
            samples = {label: [] for label, _ in builds}
            expected = None
            for run in range(args.runs):
                for label, binary in (reversed(builds) if run % 2 else builds):
                    cpu, wall, peak, hits, report = trial(binary, args, data, warm)
                    if expected is not None and report != expected:
                        raise ValueError(f"scan report changed for {file}: {report} vs {expected}")
                    expected = report
                    samples[label].append(dict(cpu_ms=round(cpu, 3), wall_ms=round(wall, 3),
                                               peak_mib=round(peak, 3), hits=hits))
            for label, rows in samples.items():
                medians = {k: round(statistics.median(r[k] for r in rows), 2) for k in rows[0]}
                print(json.dumps(dict(build=label, file=file.name, warm_strict=warm, clients=args.clients,
                                      runs=args.runs, **medians, samples=rows, report=expected)), flush=True)
