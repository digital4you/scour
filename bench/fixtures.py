"""Generate benign footprint benchmark inputs once, then reuse them for both binaries."""
import argparse
import random
import shutil
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for generated fixtures")
    parser.add_argument("--html", type=Path, default=Path("/usr/share/doc/nodejs/api/all.html"))
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir()
    shutil.copyfile(args.html, output / "manual.html")
    subprocess.run(["convert", "-limit", "thread", "1", "-size", "4000x3000",
                    "gradient:#286a7f-#f2dabb", "-quality", "90", "camera.jpg"], cwd=output, check=True)
    members = []
    with (output / "upload.bin").open("wb") as upload:
        for n in range(8):
            member = output / f"data-{n}.bin"
            member.write_bytes(random.Random(n).randbytes(256 * 1024) * 8)
            members.append(member)
        for _ in range(3):
            for member in members:
                with member.open("rb") as src:
                    shutil.copyfileobj(src, upload)
    subprocess.run(["cmake", "-E", "tar", "cf", "members.7z", "--format=7zip", "--",
                    *(p.name for p in members)], cwd=output, check=True)
    (output / "image.ldb").write_text("Test.Phish.Logo;Engine:150-255,Target:5;0;fuzzy_img#b34cb2b3494cb2b3#0\n")
    for name, target in [("image", 5), ("text", 7)]:
        (output / f"{name}.ndb").write_text(f"Bench.Marker:{target}:*:{b'upload-review-fixture'.hex()}\n")


if __name__ == "__main__":
    main()
