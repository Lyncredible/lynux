#!/usr/bin/env python3
"""Lynux integration tests: boot the kernel in QEMU and check serial output.

Usage: tests/run.py [-k PATTERN] [-v]
"""
import argparse, os, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNEL = os.path.join(ROOT, "target/x86_64-unknown-none/release/lynux")
QEMU = os.path.join(ROOT, "tools/qemu.sh")
QEMU_PASS = 33  # isa-debug-exit (0x10 << 1) | 1

# name -> dict(cmdline, initrd, expect, timeout)
TESTS = {}


def test(name, cmdline, expect=(), initrd="", timeout=60, needs=None):
    TESTS[name] = dict(cmdline=cmdline, expect=list(expect), initrd=initrd,
                       timeout=timeout, needs=needs)


test("boot", "test=boot", ["TEST PASS boot"])
test("mm", "test=mm", ["TEST PASS mm"])
test("irq", "test=irq", ["TEST PASS irq"])

# Extra suites register themselves here.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import suites  # noqa: F401
    suites.register(test)
except ImportError:
    pass


def run_one(name, t, verbose):
    initrd = t["initrd"]
    if initrd and not os.path.isabs(initrd):
        initrd = os.path.join(ROOT, initrd)
    if t["needs"] and not os.path.exists(t["needs"] if os.path.isabs(t["needs"]) else os.path.join(ROOT, t["needs"])):
        return None, "skipped (missing %s)" % t["needs"]
    start = time.time()
    try:
        p = subprocess.run([QEMU, KERNEL, initrd, t["cmdline"]], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=t["timeout"])
        out, code = p.stdout.decode("utf-8", "replace"), p.returncode
    except subprocess.TimeoutExpired as e:
        out, code = (e.stdout or b"").decode("utf-8", "replace"), "timeout"
    dt = time.time() - start
    missing = [e for e in t["expect"] if e not in out]
    ok = code == QEMU_PASS and not missing and "KERNEL PANIC" not in out
    if verbose or not ok:
        sys.stdout.write(out[-6000:] + "\n")
    msg = "%.1fs exit=%s" % (dt, code)
    if missing:
        msg += " missing=%r" % missing
    return ok, msg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-k", default="")
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args()
    failed = 0
    for name, t in TESTS.items():
        if a.k not in name:
            continue
        ok, msg = run_one(name, t, a.v)
        status = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
        print("[%s] %s: %s" % (status, name, msg), flush=True)
        failed += ok is False
    print("%d failed" % failed)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
