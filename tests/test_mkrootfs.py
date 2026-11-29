#!/usr/bin/env python3
"""mkrootfs must never write through symlinks into the host."""
import os, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

with tempfile.TemporaryDirectory() as t:
    host = os.path.join(t, "host")
    real = os.path.join(host, "real")
    os.makedirs(real)
    open(os.path.join(real, "file"), "w").write("x")
    os.symlink(real, os.path.join(host, "abs"))      # absolute parent link
    os.symlink("real", os.path.join(host, "rel"))    # relative parent link
    before = sorted(os.listdir(real))
    man = os.path.join(t, "manifest")
    open(man, "w").write("%s/abs/file\n%s/rel/file\n" % (host, host))
    ov = os.path.join(t, "ov")
    os.makedirs(os.path.join(ov, host.lstrip("/"), "abs"))
    open(os.path.join(ov, host.lstrip("/"), "abs", "ovfile"), "w").write("o")
    out = os.path.join(t, "out")
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/mkrootfs.py"), man, out, ov],
                       capture_output=True, text=True)
    assert sorted(os.listdir(real)) == before, "host tree modified: %s" % os.listdir(real)
    o = os.path.join(out, host.lstrip("/"))
    assert os.readlink(os.path.join(o, "abs")) == real
    assert os.readlink(os.path.join(o, "rel")) == "real"
    assert os.path.isfile(os.path.join(o, "real", "file")) and not os.path.islink(os.path.join(o, "real"))
    # Overlay into a path under an absolute image symlink is refused.
    assert r.returncode != 0 and "refusing" in r.stderr, r.stderr
print("mkrootfs ok")
