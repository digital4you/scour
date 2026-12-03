"""Compare image hashes and verify the HTTP contract through the desktop endpoint agent."""
import binascii
import contextlib
import hashlib
import http.client
import json
from pathlib import Path
import random
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

work, agent, output = map(Path,sys.argv[1:])

def png(seed):
    rng = random.Random(seed)
    w, h = 183+seed, 77+seed
    data = b"".join(b"\0"+rng.randbytes(w) for _ in range(h))
    def chunk(kind, buf):
        return struct.pack(">I",len(buf))+kind+buf+struct.pack(">I",binascii.crc32(kind+buf))
    return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",w,h,8,0,0,0,0))+
            chunk(b"IDAT",zlib.compress(data))+chunk(b"IEND",b""))

def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def req(port,path,data=None):
    c = http.client.HTTPConnection("127.0.0.1",port,timeout=60)
    try:
        c.request("POST" if data is not None else "GET",path,body=data)
        r = c.getresponse()
        obj = json.loads(r.read())
        assert 200 <= r.status < 300, (r.status,obj)
        return obj
    finally:
        c.close()

@contextlib.contextmanager
def service(args,port,health):
    p = subprocess.Popen(args,stderr=subprocess.DEVNULL)
    try:
        for _ in range(500):
            assert p.poll() is None,args
            try:
                req(port,health)
                break
            except ConnectionRefusedError: time.sleep(.02)
        else: raise TimeoutError(health)
        yield
    finally:
        p.kill()
        p.wait()

with tempfile.TemporaryDirectory(dir=work) as t:
    tmp = Path(t)
    images = []
    for i in range(12):
        source, jpg = tmp/f"gray-{i}.png", tmp/f"gray-{i}.jpg"
        source.write_bytes(png(i))
        subprocess.run(["convert",source,jpg],check=True)
        images.extend((source,jpg))
    hashes = {}
    for build in ("before","after"):
        lines = subprocess.check_output([work/f"hash-{build}",*images],text=True)
        hashes[build] = {Path(s.split(" ",1)[1]).name:s.split()[0] for s in lines.splitlines()}
    assert hashes["after"] == hashes["before"]
    payload = (work/"two-hits.eml").read_bytes()
    contracts = {}
    desktop = {}
    for build in ("before","after"):
        worker_port = port()
        with service([work/build,"serve","--db",work/"fixture.scdb","--tmpdir",tmp,"--http",f"127.0.0.1:{worker_port}"],worker_port,"/health"):
            contracts[build] = {}
            for route in ("/scan","/scan?policy=strict","/scan?allmatch=1","/scan?attachment_details=0"):
                r = req(worker_port,route,payload)
                assert "flagged_attachments" not in r and r["matches"] == ["Bench.MailMarker"]
                contracts[build][route] = {k:v for k,v in r.items() if k!="scan_ms"}
            if build == "after":
                details = req(worker_port,"/scan?attachment_details=1&policy=strict",payload)
                assert [f["part"] for f in details["flagged_attachments"]] == ["1","8"] and not details["cached"]
                assert req(worker_port,"/scan",payload)["cached"]
            control = port()
            with service([agent,"agent","--scanner-url",f"http://127.0.0.1:{worker_port}","--listen",f"127.0.0.1:{control}",
                          "--no-quarantine","--quarantine-dir",tmp/"vault","--feeds-dir",tmp/"feeds"],control,"/agent/status"):
                resp = req(control,"/agent/scan-path",json.dumps({"path":str(work/"two-hits.eml"),"quarantine":False}).encode())
                for _ in range(500):
                    st = req(control,"/agent/status")
                    if st["threats_detected"] == 1 and st["files_scanned"] == 1: break
                    time.sleep(.02)
                else: raise AssertionError(st)
                desktop[build] = {k:st[k] for k in ("files_scanned","threats_detected","quarantine_count")}
    assert contracts["before"] == contracts["after"] and desktop["before"] == desktop["after"]
    output.write_text(json.dumps(dict(hashes=hashes,contracts=contracts,agent=desktop,
                                      agent_sha256=hashlib.sha256(agent.read_bytes()).hexdigest()),indent=2)+"\n")
    print("Verified",len(images),"grayscale hashes, four API routes, cache isolation, and the desktop agent scan.")
