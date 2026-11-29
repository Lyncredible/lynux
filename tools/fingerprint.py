#!/usr/bin/env python3
"""Print a hash of paths: file contents, modes and symlink targets (no link following)."""
import hashlib, os, stat, sys

h = hashlib.sha256()


def add(p):
    st = os.lstat(p)
    h.update(("%s %o\n" % (p, st.st_mode)).encode())
    if stat.S_ISLNK(st.st_mode):
        h.update(os.readlink(p).encode() + b"\n")
    elif stat.S_ISREG(st.st_mode):
        with open(p, "rb") as f:
            h.update(f.read())


for arg in sys.argv[1:]:
    if os.path.isdir(arg) and not os.path.islink(arg):
        for d, dirs, files in os.walk(arg):
            dirs.sort()
            add(d)
            for n in sorted(files + [x for x in dirs if os.path.islink(os.path.join(d, x))]):
                add(os.path.join(d, n))
    else:
        add(arg)
print(h.hexdigest())
