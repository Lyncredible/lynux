#!/usr/bin/env python3
"""Write a cpio newc archive from a directory (hard links share data).

Usage: mkcpio.py SRC_DIR OUT.cpio [SKIP_REGEX]
Paths (relative to SRC_DIR) that match SKIP_REGEX from the start are left out.
Ownership is forced to root.
"""
import os, re, stat, sys


def hdr(ino, mode, nlink, mtime, size, rdev, namesize):
    f = [ino, mode, 0, 0, nlink, mtime, size, 0, 0, os.major(rdev), os.minor(rdev), namesize, 0]
    return b"070701" + b"".join(b"%08X" % v for v in f)


def pad(n):
    return b"\0" * ((4 - n % 4) % 4)


def main(src, out, skip=None):
    seen = {}
    with open(out, "wb") as o:
        def emit(name, st, data, ino, nlink):
            nb = name.encode() + b"\0"
            h = hdr(ino, st.st_mode, nlink, int(st.st_mtime), len(data), st.st_rdev, len(nb))
            o.write(h + nb + pad(110 + len(nb)))
            o.write(data + pad(len(data)))

        n = 0
        for dirpath, dirnames, filenames in os.walk(src):
            dirnames.sort()
            rel = os.path.relpath(dirpath, src)
            entries = [] if rel == "." else [rel]
            entries += [os.path.normpath(os.path.join(rel, f)) for f in sorted(filenames)]
            entries += [os.path.normpath(os.path.join(rel, d)) for d in dirnames
                        if os.path.islink(os.path.join(dirpath, d))]
            if skip:
                entries = [e for e in entries if not re.match(skip, e)]
            for e in entries:
                p = os.path.join(src, e)
                st = os.lstat(p)
                n += 1
                if stat.S_ISLNK(st.st_mode):
                    data = os.readlink(p).encode()
                elif stat.S_ISREG(st.st_mode):
                    key = (st.st_dev, st.st_ino)
                    if st.st_nlink > 1 and key in seen:
                        emit(e, st, b"", seen[key], 2)
                        continue
                    seen[key] = n
                    with open(p, "rb") as f:
                        data = f.read()
                else:
                    data = b""
                emit(e, st, data, n, 2 if st.st_nlink > 1 and stat.S_ISREG(st.st_mode) else 1)
        o.write(hdr(0, 0, 1, 0, 0, 0, 11) + b"TRAILER!!!\0" + pad(110 + 11))


if __name__ == "__main__":
    main(*sys.argv[1:4])
