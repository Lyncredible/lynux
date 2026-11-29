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


def test(name, cmdline, expect=(), initrd="", timeout=60, needs=None, script=None,
         fixture=None, live=False):
    """`script`: list of (wait_for, send) pairs for interactive tests; the
    console output must contain `wait_for` (after the previous match) before
    `send` is typed. `fixture="https"` starts the local HTTPS server and passes
    its URL as $FIXTURE. `live` tests reach the Internet and run only with
    LYNUX_LIVE=1."""
    TESTS[name] = dict(cmdline=cmdline, expect=list(expect), initrd=initrd,
                       timeout=timeout, needs=needs, script=script, fixture=fixture, live=live)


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
    if t["live"] and os.environ.get("LYNUX_LIVE") != "1":
        return None, "skipped (live; set LYNUX_LIVE=1)"
    cmdline, server = t["cmdline"], None
    if t["fixture"] == "https":
        f = os.path.join(ROOT, "build/fixture")
        server = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests/fixture_https.py"),
                                   os.path.join(f, "www"), os.path.join(f, "server.pem"),
                                   os.path.join(f, "server.key")], stdout=subprocess.PIPE)
        port = server.stdout.readline().decode().strip()
        kv = "env.FIXTURE=https://10.0.2.2:%s" % port
        head, sep, rest = cmdline.partition(" -- ")  # kernel args go before init's "--"
        cmdline = "%s %s%s%s" % (head, kv, sep, rest)
    start = time.time()
    try:
        out, code = run_qemu([QEMU, KERNEL, initrd, cmdline], t["timeout"], t["script"] or [])
    finally:
        if server:
            server.kill()
            server.wait()
    dt = time.time() - start
    missing = [e for e in t["expect"] if e not in out]
    ok = code == QEMU_PASS and not missing and "KERNEL PANIC" not in out
    if verbose or not ok:
        sys.stdout.write(out[-6000:] + "\n")
    msg = "%.1fs exit=%s" % (dt, code)
    if missing:
        msg += " missing=%r" % missing
    return ok, msg


def run_qemu(cmd, timeout, script):
    """Run QEMU, feeding `script` interactively. Returns (output, exit code)."""
    import threading
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    buf = bytearray()
    cond = threading.Condition()

    def reader():
        while True:
            b = p.stdout.read1(65536)
            if not b:
                break
            with cond:
                buf.extend(b)
                cond.notify_all()
        with cond:
            cond.notify_all()

    th = threading.Thread(target=reader, daemon=True)
    th.start()
    deadline = time.time() + timeout
    pos = 0
    code = None
    try:
        for want, send in script:
            w = want.encode()
            with cond:
                while True:
                    i = buf.find(w, pos)
                    if i >= 0:
                        pos = i + len(w)
                        break
                    left = deadline - time.time()
                    if left <= 0 or p.poll() is not None:
                        raise TimeoutError(want)
                    cond.wait(min(left, 0.5))
            time.sleep(0.05)
            p.stdin.write(send.encode())
            p.stdin.flush()
        code = p.wait(timeout=max(1, deadline - time.time()))
    except (TimeoutError, subprocess.TimeoutExpired, BrokenPipeError):
        p.kill()
        p.wait()
        code = "timeout"
    th.join(5)
    return buf.decode("utf-8", "replace"), code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-k", default="")
    ap.add_argument("-v", action="store_true")
    ap.add_argument("--live", action="store_true", help="run only live (Internet) tests")
    a = ap.parse_args()
    if a.live:
        os.environ["LYNUX_LIVE"] = "1"
    failed = 0
    for name, t in TESTS.items():
        if a.k not in name or (a.live and not t["live"]):
            continue
        ok, msg = run_one(name, t, a.v)
        status = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
        print("[%s] %s: %s" % (status, name, msg), flush=True)
        failed += ok is False
    print("%d failed" % failed)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
