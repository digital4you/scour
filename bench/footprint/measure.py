"""Measure the before and after scanners. Pass the upload helper directory, scratch directory, and output JSON."""
import concurrent.futures
import hashlib
import json
import os
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path
import random
import statistics
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, sys.argv[1])
from upload import request, cpu_ms

work, output = map(Path, sys.argv[2:])
before, after = (work / n for n in ("before", "after"))
def sha(data):
    return hashlib.sha256(data).hexdigest()

def make_mail(parts):
    msg = EmailMessage(policy=SMTP)
    msg["From"] = "bench@example.test"
    msg["Subject"] = "proof-A"
    for i, part in enumerate(parts, 1):
        msg.add_attachment(part, maintype="application", subtype="octet-stream", filename=f"file-{i}.bin")
    msg.set_boundary("scour-bench-mail")
    return msg.as_bytes()

def trial(binary, db, payloads, path):
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        address = Path(tmp, "scan.sock")
        server = subprocess.Popen([binary, "serve", "--db", db, "--http-socket", address, "--tmpdir", tmp,
                                   "--cache-size", "0", "--threads", str(len(payloads))], stderr=subprocess.DEVNULL)
        try:
            for _ in range(1000):
                if server.poll() is not None:
                    raise RuntimeError("daemon exited")
                try:
                    request(address, "/health")
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(.01)
            barrier = threading.Barrier(len(payloads))
            def scan(payload):
                barrier.wait()
                return request(address, path, payload)
            cpu0, wall0 = cpu_ms(server.pid), time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(len(payloads)) as pool:
                replies = list(pool.map(scan, payloads))
            wall, cpu = (time.monotonic() - wall0) * 1000, cpu_ms(server.pid) - cpu0
            status = Path(f"/proc/{server.pid}/status").read_text().splitlines()
            peak = int(next(s.split()[1] for s in status if s.startswith("VmHWM:"))) / 1024
            return dict(peak_mib=peak, cpu_ms=cpu, wall_ms=wall), [
                {k:v for k,v in reply.items() if k not in ("cached","scan_ms")} for reply in replies]
        finally:
            server.kill()
            server.wait()

def main():
    images = {}
    for name, size, gradient in [("gray.jpg", "4000x3000", "gray10-gray90"),
                                 ("color.jpg", "4000x3000", "#286a7f-#f2dabb"),
                                 ("odd-gray.png", "319x97", "black-white")]:
        p = work / name
        subprocess.run(["convert", "-limit", "thread", "1", "-size", size, "gradient:" + gradient,
                        "-depth", "8", "-quality", "90", p], check=True)
        images[name] = p.read_bytes()
    hashes = {}
    for build in ("before", "after"):
        lines = subprocess.check_output([work / ("hash-" + build), *(work / k for k in images)], text=True)
        hashes[build] = {Path(line.split(" ", 1)[1]).name: line.split()[0] for line in lines.splitlines()}
    assert hashes["before"] == hashes["after"]
    parts = [random.Random(i).randbytes(1 << 20) for i in range(8)]
    positive = random.Random(100).randbytes(1 << 20)
    clean = make_mail(parts)
    positive_mail = make_mail([positive, *parts[1:7], positive])
    (work / "clean.eml").write_bytes(clean)
    (work / "two-hits.eml").write_bytes(positive_mail)
    ldb, hsb, db = (work / n for n in ("fixture.ldb", "fixture.hsb", "fixture.scdb"))
    ldb.write_text("".join(f"Bench.Image{i};Engine:150-255,Target:5;0;fuzzy_img#{h}#0\n"
                           for i,h in enumerate(dict.fromkeys(hashes["before"].values()))))
    hsb.write_text(f"{sha(positive)}:{len(positive)}:Bench.MailMarker\n")
    subprocess.run([before, "compile", "-o", db, ldb, hsb], check=True)
    named = {"gray.jpg":images["gray.jpg"], "color.jpg":images["color.jpg"], "clean.eml":clean,
             "two-hits.eml":positive_mail}
    results = dict(toolchain=subprocess.check_output(["rustc","-V"],text=True).strip(),
                   kernel=os.uname().release, hashes=hashes,
                   sha256={**{n:sha(d) for n,d in named.items()}, **{p.name:sha(p.read_bytes()) for p in (before,after,db)}},
                   rows=[])
    cases = [("gray.jpg",1,"/scan"),("color.jpg",1,"/scan"),("clean.eml",1,"/scan"),("clean.eml",2,"/scan"),
             ("two-hits.eml",1,"/scan"),("two-hits.eml",1,"/scan?allmatch=1")]
    for name, clients, path in cases:
        payloads = [named[name]]
        if clients == 2:
            payloads.append(clean.replace(b"proof-A",b"proof-B",1))
        samples = {"before":[],"after":[]}
        expected = None
        for i in range(7):
            for label in (("after","before") if i % 2 else ("before","after")):
                row, reports = trial(work / label, db, payloads, path)
                if expected is None: expected = reports
                assert expected == reports, (name,label,expected,reports)
                for r in reports:
                    if name.endswith(".jpg"):
                        assert r["matches"] and all(s.startswith("Bench.Image") for s in r["matches"])
                    elif name == "two-hits.eml":
                        assert r["matches"] == ["Bench.MailMarker"]
                    else:
                        assert r["clean"] and r["detected_type"] == "mail"
                samples[label].append(row)
        medians = {k:{m:statistics.median(r[m] for r in rows) for m in rows[0]} for k,rows in samples.items()}
        results["rows"].append(dict(file=name,clients=clients,path=path,samples=samples,medians=medians,reports=expected))
        output.write_text(json.dumps(results,indent=2)+"\n")
        print(name,clients,path,medians,flush=True)
    row, reports = trial(after, db, [positive_mail], "/scan?attachment_details=1")
    assert [(r["part"],r["filename"],r["matches"]) for r in reports[0]["flagged_attachments"]] == [
        ("1","file-1.bin",["Bench.MailMarker"]),("8","file-8.bin",["Bench.MailMarker"])]
    results["attachment_report"] = reports[0]
    output.write_text(json.dumps(results,indent=2)+"\n")

def extra_checks():
    results = json.loads(output.read_text())
    db = work / "fixture.scdb"
    positive = (work / "two-hits.eml").read_bytes()
    modes = {"default": "/scan", "details": "/scan?attachment_details=1"}
    rows = {k:[] for k in modes}
    for i in range(7):
        for mode in (reversed(modes) if i % 2 else modes):
            row, reports = trial(after, db, [positive], modes[mode])
            if mode == "details":
                assert reports[0] == results["attachment_report"]
            rows[mode].append(row)
    results["first_vs_detailed"] = rows
    # Alternate the color control on one logical CPU to check the variable CPU timings.
    affinity = os.sched_getaffinity(0)
    core = min(affinity)
    control = (work / "color.jpg").read_bytes()
    rows = {"before":[],"after":[]}
    try:
        os.sched_setaffinity(0, {core})
        for i in range(7):
            for build in (reversed(rows) if i % 2 else rows):
                row, _ = trial(work / build, db, [control], "/scan")
                rows[build].append(row)
    finally:
        os.sched_setaffinity(0, affinity)
    results["pinned_color"] = {"cpu":core,"samples":rows}
    output.write_text(json.dumps(results,indent=2)+"\n")

if __name__ == "__main__":
    main()
    extra_checks()
