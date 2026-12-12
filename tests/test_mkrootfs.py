#!/usr/bin/env python3
"""mkrootfs must never write through symlinks into the host."""
import os, stat, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

with tempfile.TemporaryDirectory() as t:
    host = os.path.join(t, "host")
    real = os.path.join(host, "real")
    os.makedirs(real)
    open(os.path.join(real, "file"), "w").write("x")
    os.symlink(real, os.path.join(host, "abs"))      # absolute parent link
    os.symlink("real", os.path.join(host, "rel"))    # relative parent link
    os.chmod(real, 0o750)
    before = sorted(os.listdir(real))
    man = os.path.join(t, "manifest")
    open(man, "w").write("%s/abs/file\n%s/rel/file\n" % (host, host))
    ov = os.path.join(t, "ov")
    os.makedirs(os.path.join(ov, host.lstrip("/"), "abs"))
    open(os.path.join(ov, host.lstrip("/"), "abs", "ovfile"), "w").write("o")
    out = os.path.join(t, "out")
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/mkrootfs.py"), man, out, ov],
                       capture_output=True, text=True)
    assert stat.S_IMODE(os.stat(real).st_mode) == 0o750
    assert sorted(os.listdir(real)) == before, "host tree modified: %s" % os.listdir(real)
    o = os.path.join(out, host.lstrip("/"))
    assert os.readlink(os.path.join(o, "abs")) == real
    assert os.readlink(os.path.join(o, "rel")) == "real"
    assert os.path.isfile(os.path.join(o, "real", "file")) and not os.path.islink(os.path.join(o, "real"))
    # Overlay into a path under an absolute image symlink is refused.
    assert r.returncode != 0 and "refusing" in r.stderr, r.stderr

# The extra-rootfs cache key changes with file modes and symlink targets.
def fp(*paths):
    return subprocess.run([sys.executable, os.path.join(ROOT, "tools/fingerprint.py")] + list(paths),
                          capture_output=True, text=True, check=True).stdout


with tempfile.TemporaryDirectory() as t:
    d = os.path.join(t, "ov")
    os.makedirs(d)
    f = os.path.join(d, "f")
    open(f, "w").write("x")
    os.symlink("a", os.path.join(d, "l"))
    k0 = fp(d)
    os.chmod(f, 0o600)
    k1 = fp(d)
    os.unlink(os.path.join(d, "l"))
    os.symlink("b", os.path.join(d, "l"))
    k2 = fp(d)
    assert len({k0, k1, k2}) == 3, "fingerprint ignores mode or link target"

# Source directory modes carry into the image, whatever the builder's umask
# is: group-writable system trees make zsh's compaudit strip them from fpath.
with tempfile.TemporaryDirectory() as t:
    host = os.path.join(t, "host")
    top = os.path.join(host, "tree")
    sub = os.path.join(top, "sub")
    os.makedirs(sub)
    os.chmod(top, 0o750)
    os.chmod(sub, 0o1777)
    open(os.path.join(sub, "f"), "w").write("x")
    man = os.path.join(t, "manifest")
    open(man, "w").write("tree:%s/tree\n" % host)
    out = os.path.join(t, "out")
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/mkrootfs.py"), man, out],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    o = os.path.join(out, host.lstrip("/"), "tree")
    assert stat.S_IMODE(os.stat(o).st_mode) == 0o750, oct(os.stat(o).st_mode)
    assert stat.S_IMODE(os.stat(os.path.join(o, "sub")).st_mode) == 0o1777, \
        oct(os.stat(os.path.join(o, "sub")).st_mode)
# Shared builders may have group-writable system completion directories.
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True
from mkrootfs import directory_mode

assert directory_mode("/usr/share/zsh", 0o775) == 0o755
assert directory_mode("/usr/share/zsh/vendor-completions", 0o777) == 0o755
assert directory_mode("/usr/share/zsh-other", 0o775) == 0o775

# Neither the checkout's modes nor the invoking umask control guest defaults.
with tempfile.TemporaryDirectory() as t:
    ov = os.path.join(t, "overlay")
    man = os.path.join(t, "manifest")
    open(man, "w").write("/etc/hosts\n")
    out = os.path.join(t, "out")
    for path in ["", "root", "etc", "new"]:
        d = os.path.join(ov, path)
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o777)
    for mask in [0o002, 0o077]:
        subprocess.run([sys.executable, os.path.join(ROOT, "tools/mkrootfs.py"), man, out, ov],
                       umask=mask, check=True)
        for path in ["", "root", "etc", "new"]:
            expected = 0o700 if path == "root" else 0o755
            assert stat.S_IMODE(os.stat(os.path.join(out, path)).st_mode) == expected
print("mkrootfs ok")
