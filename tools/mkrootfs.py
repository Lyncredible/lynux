#!/usr/bin/env python3
"""Build a root filesystem from the host's distro binaries.

Usage: mkrootfs.py MANIFEST OUT_DIR [OVERLAY_DIR...]

MANIFEST lines (comments with #):
  /usr/bin/zsh          a file (symlinks and ELF dependencies follow)
  cmd:ls                resolved via the system PATH
  tree:/usr/share/zsh   a whole directory tree
  ?...                  optional entry (skipped if missing)
  include:other.txt     another manifest (relative to this one)
  glob:/usr/include/*.h shell-style pattern
$PYVER / $GCCVER expand to the host's python3 (e.g. 3.12) and gcc major versions.
"""
import glob, os, shutil, stat, subprocess, sys

# cmd: entries come from the distro, never from wrappers or tools on the
# caller's own PATH (home directories, Homebrew, rbenv shims).
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

out = None
done = set()
inodes = {}  # (dev, ino) of host file -> first copy (preserve hard links)


def dest(p):
    """Output path for host path `p`; refuses anything escaping the output tree."""
    d = os.path.join(out, p.lstrip("/"))
    parent = os.path.realpath(os.path.dirname(d))
    root = os.path.realpath(out)
    if parent != root and not parent.startswith(root + os.sep):
        sys.exit("refusing to write outside %s: %s" % (out, d))
    return d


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


def directory_mode(path, mode):
    mode = stat.S_IMODE(mode)
    # Some build hosts allow a shared group to install zsh completions.
    # Guest system completions are root-managed and must pass compaudit.
    if path == "/usr/share/zsh" or path.startswith("/usr/share/zsh/"):
        mode &= ~0o022
    return mode


def add(p):
    p = os.path.normpath(p)
    if p in done:
        return
    done.add(p)
    if not os.path.lexists(p):
        raise FileNotFoundError(p)
    parent = os.path.dirname(p)
    rparent = os.path.realpath(parent)
    if rparent != parent:
        # Record each symlinked ancestor as a symlink in the image, then place
        # the entry under its real parent so writes never go through a link.
        cur = ""
        for c in parent.strip("/").split("/"):
            cur += "/" + c
            if os.path.islink(cur):
                add(cur)
        return add(os.path.join(rparent, os.path.basename(p)))
    os.makedirs(os.path.dirname(dest(os.path.join(parent, "x"))), exist_ok=True)
    d = dest(p)
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode):
        t = os.readlink(p)
        if not os.path.lexists(d):
            os.symlink(t, d)
        target = t if t.startswith("/") else os.path.join(parent, t)
        if os.path.lexists(target):
            add(target)
        return
    if stat.S_ISDIR(st.st_mode):
        os.makedirs(d, exist_ok=True)
        # makedirs would leave the umask's mode on the directory; carry the
        # source's instead, or system trees land group-writable in the image
        # (zsh's compaudit then strips them from fpath, breaking completions).
        os.chmod(d, directory_mode(p, st.st_mode))
        return
    if not stat.S_ISREG(st.st_mode):
        return
    rst = os.stat(p)
    key = (rst.st_dev, rst.st_ino)
    if not os.path.exists(d):
        if key in inodes:
            os.link(inodes[key], d)
            return
        shutil.copy2(p, d)
        inodes[key] = d
    if is_elf(p):
        for dep in deps(p):
            add(dep)


def add_tree(root):
    add(root)
    for dirpath, dirnames, filenames in os.walk(root):
        for n in dirnames + filenames:
            add(os.path.join(dirpath, n))


def host_vars():
    v = {}
    for k, cmd in (("PYVER", ["python3", "-c", "import sys; print('%d.%d' % sys.version_info[:2])"]),
                   ("GCCVER", ["gcc", "-dumpversion"])):
        try:
            v[k] = subprocess.run(cmd, capture_output=True, text=True).stdout.strip().split(".")[0] \
                if k == "GCCVER" else subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
        except OSError:
            pass
    return v


VARS = None


def load(manifest):
    global VARS
    if VARS is None:
        VARS = host_vars()
    for line in open(manifest):
        line = line.split("#")[0].strip()
        for k, val in VARS.items():
            line = line.replace("$" + k, val)
        if not line:
            continue
        if line.startswith("include:"):
            load(os.path.join(os.path.dirname(manifest), line[8:]))
            continue
        optional = line.startswith("?")
        line = line.lstrip("?")
        try:
            if line.startswith("cmd:"):
                p = shutil.which(line[4:], path=SYSTEM_PATH)
                if not p:
                    raise FileNotFoundError(line)
                add(p)
            elif line.startswith("tree:"):
                add_tree(line[5:])
            elif line.startswith("glob:"):
                hits = glob.glob(line[5:])
                if not hits:
                    raise FileNotFoundError(line)
                for h in sorted(hits):
                    add(h)
            else:
                add(line)
        except (FileNotFoundError, PermissionError) as e:  # sudo may be unreadable
            if not optional:
                sys.exit("missing: %s" % e)


def main():
    global out
    os.umask(0o022)  # deterministic implicit parents and image root
    manifest, out = sys.argv[1], sys.argv[2]
    overlays = sys.argv[3:]
    if os.path.exists(out):
        shutil.rmtree(out)
    os.makedirs(out)
    load(manifest)
    for ov in overlays:
        for dirpath, dirnames, filenames in os.walk(ov):
            rel = os.path.relpath(dirpath, ov)
            d = dest(os.path.join("/", rel))
            if os.path.islink(d):
                sys.exit("refusing to overlay a symlink: %s" % d)
            # Git does not track directory modes. Keep manifest modes and
            # use the image default for new directories, independent of checkout.
            os.makedirs(d, exist_ok=True)
            if rel == "root":
                os.chmod(d, 0o700)
            for f in filenames:
                s, d = os.path.join(dirpath, f), dest(os.path.join("/", rel, f))
                if os.path.lexists(d):
                    os.unlink(d)
                shutil.copy2(s, d, follow_symlinks=False)
                if os.path.islink(d):
                    continue
                # Git keeps only 644 and 755, but a checkout applies the
                # builder's umask; use git's mode. The password hashes are 600.
                if os.path.join(rel, f) in ("etc/shadow", "etc/gshadow"):
                    os.chmod(d, 0o600)
                else:
                    os.chmod(d, 0o755 if os.stat(d).st_mode & 0o100 else 0o644)


if __name__ == "__main__":
    main()
