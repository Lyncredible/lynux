#!/usr/bin/env python3
"""Build a root filesystem from the host's distro binaries.

Usage: mkrootfs.py MANIFEST OUT_DIR [OVERLAY_DIR...]

MANIFEST lines (comments with #):
  /usr/bin/zsh          a file (symlinks and ELF dependencies follow)
  cmd:ls                resolved via PATH
  tree:/usr/share/zsh   a whole directory tree
  ?...                  optional entry (skipped if missing)
"""
import os, shutil, stat, subprocess, sys

out = None
done = set()
inodes = {}  # (dev, ino) of host file -> first copy (preserve hard links)


def dest(p):
    return os.path.join(out, p.lstrip("/"))


def is_elf(p):
    try:
        with open(p, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def deps(p):
    try:
        r = subprocess.run(["ldd", p], capture_output=True, text=True, timeout=30)
    except Exception:
        return []
    res = []
    for line in r.stdout.splitlines():
        line = line.strip()
        if "=>" in line:
            t = line.split("=>")[1].strip().split(" ")[0]
            if t.startswith("/"):
                res.append(t)
        elif line.startswith("/"):
            res.append(line.split(" ")[0])
    return res


def add_parents(p):
    """Make sure every parent directory exists, copying symlinked parents as symlinks."""
    parts = p.strip("/").split("/")
    cur = ""
    for i, c in enumerate(parts[:-1]):
        cur += "/" + c
        if os.path.islink(cur):
            add(cur)
            rest = "/".join(parts[i + 1:])
            return add_parents(os.path.join(os.path.realpath(cur), rest))
        os.makedirs(dest(cur), exist_ok=True)


def add(p):
    p = os.path.normpath(p)
    if p in done:
        return
    done.add(p)
    if not os.path.lexists(p):
        raise FileNotFoundError(p)
    add_parents(p)
    d = dest(p)
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        t = os.readlink(p)
        if not os.path.lexists(d):
            os.symlink(t, d)
        target = t if t.startswith("/") else os.path.join(os.path.dirname(p), t)
        if os.path.lexists(target):
            add(target)
        return
    if stat.S_ISDIR(st.st_mode):
        os.makedirs(d, exist_ok=True)
        return
    if not stat.S_ISREG(st.st_mode):
        return
    real = os.path.realpath(p)
    rst = os.stat(real)
    key = (rst.st_dev, rst.st_ino)
    if not os.path.exists(d):
        if key in inodes:
            os.link(inodes[key], d)
            return
        shutil.copy2(real, d)
        inodes[key] = d
    if is_elf(real):
        for dep in deps(real):
            add(dep)


def add_tree(root):
    add(root)
    for dirpath, dirnames, filenames in os.walk(root):
        for n in dirnames + filenames:
            add(os.path.join(dirpath, n))


def main():
    global out
    manifest, out = sys.argv[1], sys.argv[2]
    overlays = sys.argv[3:]
    if os.path.exists(out):
        shutil.rmtree(out)
    os.makedirs(out)
    for line in open(manifest):
        line = line.split("#")[0].strip()
        if not line:
            continue
        optional = line.startswith("?")
        line = line.lstrip("?")
        try:
            if line.startswith("cmd:"):
                p = shutil.which(line[4:])
                if not p:
                    raise FileNotFoundError(line)
                add(p)
            elif line.startswith("tree:"):
                add_tree(line[5:])
            else:
                add(line)
        except FileNotFoundError as e:
            if not optional:
                sys.exit("missing: %s" % e)
    for ov in overlays:
        for dirpath, dirnames, filenames in os.walk(ov):
            rel = os.path.relpath(dirpath, ov)
            os.makedirs(os.path.join(out, rel), exist_ok=True)
            for f in filenames:
                s, d = os.path.join(dirpath, f), os.path.join(out, rel, f)
                if os.path.lexists(d):
                    os.unlink(d)
                shutil.copy2(s, d, follow_symlinks=False)


if __name__ == "__main__":
    main()
