"""Measure both builds with the official database in fresh 64 MiB cgroup v2 containers."""
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, sys.argv[1])
from upload import request

work, output = map(Path, sys.argv[2:])
rows = []

def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()

def trial(build, payloads):
    with tempfile.TemporaryDirectory(dir=work) as spool:
        os.chmod(spool, 0o777)
        cid = docker("run", "-d", "--network=none", "--memory=64m", "--memory-swap=64m", "--cpus=2",
                     "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                     "-v", f"{work/build}:/usr/local/bin/scour:ro", "-v", f"{work/'official.scdb'}:/db/sigs.scdb:ro",
                     "-v", f"{spool}:/spool", "scour:latest", "serve", "--db=/db/sigs.scdb",
                     "--http-socket=/spool/api.sock", "--socket-mode=0666", "--tmpdir=/spool", "--threads=2",
                     "--cache-size=0", "--sandbox=strict", "--image-work-memory=40M")
        try:
            pid = docker("inspect","-f","{{.State.Pid}}",cid)
            cgroup = Path("/sys/fs/cgroup") / Path(f"/proc/{pid}/cgroup").read_text().strip().split("::")[-1].lstrip("/")
            sock = Path(spool,"api.sock")
            for _ in range(1000):
                try:
                    request(sock,"/health")
                    break
                except (FileNotFoundError,ConnectionRefusedError):
                    time.sleep(.01)
            barrier = threading.Barrier(len(payloads))
            def scan(body):
                barrier.wait()
                return request(sock,"/scan",body)
            with concurrent.futures.ThreadPoolExecutor(len(payloads)) as pool:
                replies = list(pool.map(scan,payloads))
            return dict(peak_mib=int((cgroup/"memory.peak").read_text())/1048576,
                        events=dict(line.split() for line in (cgroup/"memory.events").read_text().splitlines()),
                        reports=[{k:v for k,v in r.items() if k not in ("cached","scan_ms")} for r in replies])
        except Exception as exc:
            state = json.loads(docker("inspect","-f","{{json .State}}",cid))
            if not state["OOMKilled"]:
                print(docker("logs",cid),file=sys.stderr)
                raise
            return dict(oom_killed=True,error=str(exc))
        finally:
            docker("rm","-f",cid)

for name, clients in [("gray.jpg",1),("clean.eml",1),("clean.eml",2)]:
    data = (work/name).read_bytes()
    payloads = [data] if clients == 1 else [data,data.replace(b"proof-A",b"proof-B",1)]
    expected = None
    for i in range(3):
        for build in (("after","before") if i%2 else ("before","after")):
            row = trial(build,payloads)
            if "reports" in row:
                if expected is not None: assert row["reports"] == expected
                expected = row["reports"]
            rows.append(dict(build=build,file=name,clients=clients,trial=i+1,**row))
            output.write_text(json.dumps(rows,indent=2)+"\n")
            print(name,clients,build,row.get("peak_mib"),row.get("oom_killed",False),flush=True)
