#!/usr/bin/env python3
"""Rebuild the run directories of this entry exactly as the runner wrote them.

    python3 unpack.py ENTRY_DIR OUT_DIR

Every `<name>.xz` listed in PACKED.tsv is unpacked to its original name; `slow_pc.jsonl.xz` becomes `slow_pc.jsonl.gz` again
as one gzip member per line (`gzip.compress(line + "\\n")`, which is how the daemon wrote it). The sha256 of every rebuilt file is
compared with `original_sha256` in PACKED.tsv, and the content's with `content_sha256`; any difference stops the program.
All other files of the run directories are copied as they are. Python 3.12 or newer, standard library only.
"""
import gzip
import hashlib
import lzma
import os
import shutil
import sys


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main(entry, out):
    rows = [ln.rstrip("\n").split("\t") for ln in open(os.path.join(entry, "PACKED.tsv"), encoding="utf-8")][1:]
    packed = {r[4]: r for r in rows}
    roots = sorted(d for d in os.listdir(entry) if d.startswith("p4b_runs") and os.path.isdir(os.path.join(entry, d)))
    done = 0
    for root in roots:
        for d, _, files in os.walk(os.path.join(entry, root)):
            target = os.path.join(out, os.path.relpath(d, entry))
            os.makedirs(target, exist_ok=True)
            for f in files:
                src = os.path.join(d, f)
                rel = os.path.relpath(src, entry)
                if rel not in packed:
                    shutil.copy2(src, os.path.join(target, f))
                    continue
                orig_rel, orig_size, orig_sha, content_sha, _, _ = packed[rel]
                with lzma.open(src, "rb") as fh:
                    content = fh.read()
                if sha(content) != content_sha:
                    sys.exit(f"content differs: {rel}")
                if orig_rel.endswith(".gz"):
                    data = b"".join(gzip.compress(ln + b"\n") for ln in content.split(b"\n")[:-1])
                else:
                    data = content
                if sha(data) != orig_sha or len(data) != int(orig_size):
                    sys.exit(f"original differs: {orig_rel}")
                with open(os.path.join(out, orig_rel), "wb") as fh:
                    fh.write(data)
                done += 1
    print(f"{done} packed files rebuilt and compared with PACKED.tsv")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
