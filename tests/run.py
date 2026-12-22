#!/usr/bin/env python3
"""Lynux integration tests: boot the kernel in QEMU and check serial output.

Usage: tests/run.py [-k PATTERN] [-v]
"""
import argparse, os, subprocess, sys, time
import suites

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNEL = os.path.join(ROOT, "target/x86_64-unknown-none/release/lynux")
QEMU = os.path.join(ROOT, "tools/qemu.sh")
QEMU_PASS = 33  # isa-debug-exit (0x10 << 1) | 1

# name -> dict(cmdline, initrd, expect, timeout)
TESTS = {}


def test(name, cmdline, expect=(), initrd="", timeout=60, needs=None, script=None,
         fixture=None, live=False, disks=(), boots=1, mem=None, cpus=None):
    """`script`: list of (wait_for, send) pairs for interactive tests; the
    console output must contain `wait_for` (after the previous match) before
    `send` is typed: on the serial console, or for ("keys", text) on the
    PS/2 keyboard (through QMP; "<ctrl-c>", "<alt-f2>", "<up>"... are keys). `fixture="https"` starts the local HTTPS server and passes
    its URL as $FIXTURE; `fixture="anthropic"` the mock Messages API
    (tests/fixture_anthropic.py) as $ANTHROPIC_MOCK. `live` tests reach the Internet and run only with
    LYNUX_LIVE=1.

    `disks`: list of (size_mib, prepare, check) for virtio-blk disks vda, vdb...
    A fresh image is created per run; `prepare` (host shell command, image path
    as $IMG, or None) runs before boot and `check` after the last boot (non-zero
    exit fails the test). `boots`: boot count; each boot must pass (persistence),
    with $LYNUX_BOOT (1, 2, ...) passed as env.BOOT. `mem`: QEMU memory size
    (default 2G). `cpus`: QEMU CPU count (default: $LYNUX_SMP, else 2)."""
    if name in TESTS:
        raise ValueError("duplicate test name: %s" % name)
    TESTS[name] = dict(cmdline=cmdline, expect=list(expect), initrd=initrd,
                       timeout=timeout, needs=needs, script=script, fixture=fixture, live=live,
                       disks=list(disks), boots=boots, mem=mem, cpus=cpus)


test("boot", "test=boot", ["TEST PASS boot"])
test("mm", "test=mm", ["TEST PASS mm"])
test("irq", "test=irq", ["TEST PASS irq"])

suites.register(test)


def run_one(name, t, verbose):
    if t["live"] and os.environ.get("LYNUX_LIVE") != "1":
        return None, "skipped (live; set LYNUX_LIVE=1)"
    initrd = t["initrd"]
    if initrd and not os.path.isabs(initrd):
        initrd = os.path.join(ROOT, initrd)
    # Host utilities are optional. Missing build artifacts are test failures.
    needs = t["needs"]
    if needs and not os.path.exists(os.path.join(ROOT, needs)):
        if os.path.isabs(needs):
            return None, "skipped (missing %s)" % needs
        return False, "missing %s (run tests/build.sh)" % needs
    if initrd and not os.path.isfile(initrd):
        return False, "missing %s (run tests/build.sh)" % initrd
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
    elif t["fixture"] == "anthropic":
        server = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests/fixture_anthropic.py"), "0"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        port = server.stdout.readline().decode().strip()
        kv = "env.ANTHROPIC_MOCK=http://10.0.2.2:%s" % port
        head, sep, rest = cmdline.partition(" -- ")
        cmdline = "%s %s%s%s" % (head, kv, sep, rest)
    extra, imgs = [], []
    for i, (size, prep, _) in enumerate(t["disks"]):
        img = os.path.join(ROOT, "build/disk-%s-%d.img" % (name, i))
        if os.path.exists(img):
            os.unlink(img)
        with open(img, "wb") as f:
            f.truncate(size << 20)
        if prep:
            r = subprocess.run(prep, shell=True, env=dict(os.environ, IMG=img), capture_output=True, text=True)
            if r.returncode:
                return False, "disk prepare failed: %s" % (r.stdout + r.stderr)[-2000:]
        imgs.append(img)
        extra += ["-drive", "file=%s,if=none,id=d%d,format=raw" % (img, i),
                  "-device", "virtio-blk-pci,drive=d%d,disable-modern=on" % i]
    start = time.time()
    out, ok = "", True
    try:
        for boot in range(1, t["boots"] + 1):
            cl = cmdline
            if t["boots"] > 1:
                head, sep, rest = cl.partition(" -- ")
                cl = "%s env.BOOT=%d%s%s" % (head, boot, sep, rest)
            env = dict(os.environ)
            if t["mem"]:
                env["LYNUX_MEM"] = t["mem"]
            if t["cpus"]:
                env["LYNUX_SMP"] = str(t["cpus"])
            o, code = run_qemu([QEMU, KERNEL, initrd, cl] + extra, t["timeout"], t["script"] or [], env,
                               name)
            out += o
            if code != QEMU_PASS or "KERNEL PANIC" in o:
                ok = False
                break
    finally:
        if server:
            server.kill()
            server.wait()
    dt = time.time() - start
    missing = [e for e in t["expect"] if e not in out]
    ok = ok and not missing
    for (size, _, check), img in zip(t["disks"], imgs):
        if ok and check:
            r = subprocess.run(check, shell=True, env=dict(os.environ, IMG=img), capture_output=True, text=True)
            if r.returncode:
                ok = False
                out += "\ndisk check failed:\n" + (r.stdout + r.stderr)[-3000:]
    if verbose or not ok:
        sys.stdout.write(out[-int(os.environ.get("LYNUX_TAIL", "6000")):] + "\n")
    msg = "%.1fs exit=%s" % (dt, code)
    if missing:
        msg += " missing=%r" % missing
    return ok, msg


class Qmp:
    """QEMU's QMP socket, to type on the emulated keyboard."""
    SHIFTED = {'!': '1', '@': '2', '#': '3', '$': '4', '%': '5', '^': '6', '&': '7', '*': '8',
               '(': '9', ')': '0', '_': 'minus', '+': 'equal', '{': 'bracket_left',
               '}': 'bracket_right', ':': 'semicolon', '"': 'apostrophe', '~': 'grave_accent',
               '|': 'backslash', '<': 'comma', '>': 'dot', '?': 'slash'}
    PLAIN = {' ': 'spc', '\n': 'ret', '\t': 'tab', '-': 'minus', '=': 'equal', '[': 'bracket_left',
             ']': 'bracket_right', ';': 'semicolon', "'": 'apostrophe', '`': 'grave_accent',
             '\\': 'backslash', ',': 'comma', '.': 'dot', '/': 'slash'}

    def __init__(self, path):
        import json
        import socket
        self.json = json
        for _ in range(100):
            try:
                self.s = socket.socket(socket.AF_UNIX)
                self.s.connect(path)
                break
            except OSError:
                time.sleep(0.05)
        self.f = self.s.makefile("rwb")
        self.f.readline()  # greeting
        self.cmd("qmp_capabilities")

    def cmd(self, name, **args):
        self.f.write(self.json.dumps({"execute": name, "arguments": args}).encode() + b"\n")
        self.f.flush()
        while True:
            r = self.json.loads(self.f.readline())
            if "return" in r or "error" in r:
                return r

    def keys(self, text):
        import re
        for tok in re.findall(r"<[a-z0-9_-]+>|.", text, re.S):
            if len(tok) > 1:
                names = tok[1:-1].split("-")
            elif tok in self.SHIFTED:
                names = ["shift", self.SHIFTED[tok]]
            elif tok.isupper():
                names = ["shift", tok.lower()]
            else:
                names = [self.PLAIN.get(tok, tok)]
            self.cmd("send-key", keys=[{"type": "qcode", "data": n} for n in names], **{"hold-time": 10})
            time.sleep(0.02)


def run_qemu(cmd, timeout, script, env=None, name="qemu"):
    """Run QEMU, feeding `script` interactively. Returns (output, exit code)."""
    import threading
    qmp_path = None
    if any(isinstance(s, tuple) for _, s in script):
        qmp_path = os.path.join(ROOT, "build/qmp-%s.sock" % name)
        if os.path.exists(qmp_path):
            os.unlink(qmp_path)
        cmd = cmd + ["-qmp", "unix:%s,server=on,wait=off" % qmp_path]
    qmp = None
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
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
            if isinstance(send, tuple):
                qmp = qmp or Qmp(qmp_path)
                qmp.keys(send[1])
                continue
            p.stdin.write(send.encode())
            p.stdin.flush()
        code = p.wait(timeout=max(1, deadline - time.time()))
    except (TimeoutError, subprocess.TimeoutExpired, BrokenPipeError):
        p.kill()
        p.wait()
        code = "timeout"
    th.join(5)
    return buf.decode("utf-8", "replace"), code


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("-k", default="")
    ap.add_argument("-v", action="store_true")
    ap.add_argument("--live", action="store_true", help="run only live (Internet) tests")
    a = ap.parse_args(argv)
    if a.live:
        os.environ["LYNUX_LIVE"] = "1"
    # The symbol table, for a kernel built by plain cargo (idempotent).
    script = os.path.join(ROOT, "tools/kallsyms.py")
    if os.path.exists(KERNEL) and os.path.exists(script):
        subprocess.run([sys.executable, script, KERNEL], check=True)
    passed = failed = skipped = 0
    for name, t in TESTS.items():
        if a.k not in name or (a.live and not t["live"]):
            continue
        ok, msg = run_one(name, t, a.v)
        status = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
        print("[%s] %s: %s" % (status, name, msg), flush=True)
        passed += ok is True
        failed += ok is False
        skipped += ok is None
    if not (passed or failed):
        ap.error("no tests ran (%d skipped, filter %r)" % (skipped, a.k))
    print("%d passed, %d skipped, %d failed" % (passed, skipped, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
