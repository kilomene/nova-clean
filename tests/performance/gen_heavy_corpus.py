#!/usr/bin/env python3
"""Generate the 'heavy' Phase 2 benchmark corpus (harmless fixtures only).

    python3 tests/performance/gen_heavy_corpus.py <output-dir>

Fixtures:
  * deflate-bomb.zip   - 200 MB of zeros, DEFLATE-compressed (~200 KB).
                         A real decompression-ratio bomb: the scanner must
                         bound it and must NOT return a clean verdict.
  * eicar-deflate.zip  - the EICAR test string in a DEFLATE entry.
  * scripts.tar.gz     - a tar.gz carrying the synthetic BETA script marker.
  * many-entries.zip   - 6000 tiny stored entries (past the 4096 entry cap):
                         the overflow must be reported, verdict partial.
  * big-clean.bin      - 32 MB of seeded pseudo-random data (clean).
  * big-alpha.bin      - 32 MB of seeded pseudo-random data with the
                         synthetic ALPHA marker at the end (content scan).

Everything is synthetic or the public EICAR test string. No real malware.
"""
import io
import os
import random
import sys
import tarfile
import zipfile

ALPHA = b"NOVACLEAN-SYNTHETIC-TEST-TROJAN-ALPHA-4D2F9A1C"
BETA = b"NOVACLEAN-SYNTHETIC-TEST-WORM-BETA-81C3E5D7"
EICAR = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def main() -> int:
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)

    with zipfile.ZipFile(os.path.join(out, "deflate-bomb.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("zeros.bin", b"\x00" * (200 * 1024 * 1024))

    with zipfile.ZipFile(os.path.join(out, "eicar-deflate.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("eicar.com", EICAR)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        script = b"# synthetic worm test script (harmless)\n# marker: " + BETA + b"\nWrite-Host 'test'\n"
        info = tarfile.TarInfo("beta-script.ps1")
        info.size = len(script)
        t.addfile(info, io.BytesIO(script))
    with open(os.path.join(out, "scripts.tar.gz"), "wb") as f:
        import gzip
        f.write(gzip.compress(buf.getvalue()))

    with zipfile.ZipFile(os.path.join(out, "many-entries.zip"), "w", zipfile.ZIP_STORED) as z:
        for i in range(6000):
            z.writestr(f"entry-{i}.txt", b"x")

    rng = random.Random(20261129)
    chunk = bytes(rng.getrandbits(8) for _ in range(1024 * 1024))
    with open(os.path.join(out, "big-clean.bin"), "wb") as f:
        for _ in range(32):
            f.write(chunk)
    with open(os.path.join(out, "big-alpha.bin"), "wb") as f:
        for _ in range(32):
            f.write(chunk)
        f.write(ALPHA)

    print("heavy corpus written to", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
