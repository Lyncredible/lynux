#!/usr/bin/env python3
"""Lynux integration tests: boot the kernel in QEMU and check serial output.

Usage: tests/run.py [-k PATTERN[,PATTERN...]] [--changed [BASE]] [-j JOBS] [-v]
"""
import argparse, concurrent.futures, json, os, re, shutil, subprocess, sys, tempfile, time
import suites

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
from mkcpio import main as mkcpio

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNEL = os.path.join(ROOT, "target/x86_64-unknown-none/release/lynux")
QEMU = os.path.join(ROOT, "tools/qemu.sh")
QEMU_PASS = 33  # isa-debug-exit (0x10 << 1) | 1

# Tests that need the machine to themselves: they measure time or CPU use, or
# take gigabytes. The others run in parallel.
ALONE = {"execwin", "sigpick", "sigloss", "sigwaits", "cpuexact", "fatalsig", "stopall", "stoptrace", "stopdet", "stopmore", "unixqueue", "uringfull", "quickack", "finack", "cork", "highmem", "proctools", "acct", "vt", "clockfreq", "tpacket", "cgroup",
         "cgroup-tools", "tcprto", "tcpsysctl", "tcptail", "tcptw",
         "neighload", "keepcnt", "uringcancel", "cutrace", "cutexit", "cutrace-ext4", "fallfull"}

# Tests whose `expect` lists only some of the output, or parts of lines, or whose
# output has kernel messages between (addrconf).
LOOSE = set("""
    klog-ring kstack prockeys unotify fibtrie fibaddr badargs cputimers threadsoom oom exitstop
    pivot clock fsgsbase unixqueue ldt perf fdinfo procthread procent prctl vmaflags
    vmaname corefilter setmm fcaps unixperm acl tmpfile addrconf seals procmem
    staticpie procraw uprobe stackgrow archprctl landlock https-live zsh-interactive zsh-plugins
    account-tools fs-tools sysctl sys-tools proc-tools proc-files ramfs proc-net sysnet dotfiles
    avx cgroup-tools loopback ns-tools tools vt gdb iptools tcpdump mountcli server
    server-claude unix-py account-tty
""".split())

# --changed: a kernel path (prefix) -> the tests (name patterns) it runs. Any
# other kernel change runs everything.
AREAS = {
    "kernel/src/net/": "down,local,gone,group,addr,neigh,nohost,tostx,rule,iptools,net,sock,tcp,udp,ip,raw,packet,unix,ping,icmp,cmsg,recv,opt,route,fib,rst,sshd,uring",
    "third_party/smoltcp/": "neigh,nohost,tostx,iptools,net,sock,tcp,udp,ip,recv,rst,sshd",
    "kernel/src/syscall/net.rs": "net,sock,tcp,udp,unix,cmsg,recv,opt,sshd",
    "kernel/src/fs/procfs": "proc,sysctl,stat,tools",
    "kernel/src/fs/ext2.rs": "ext",
    "kernel/src/fs/": "fs,ext,stat,mount,mnt,atime,exec,inode,file,perm,xattr,notify,proc",
    "kernel/src/tty.rs": "tty,pty,vt,console,zsh,sshd",
    "kernel/src/pty.rs": "tty,pty,sshd",
    "kernel/src/vt.rs": "tty,vt,console",
    "kernel/src/task/signal.rs": "sig,stop,sleep,ptrace,gdb,pidns,cputimers",
    "kernel/src/io_uring.rs": "uring",
    "kernel/src/bpf/": "bpf,filter",
    "kernel/src/perf/": "perf",
}
SMOKE = "boot,mm,irq,vfs,basic,dynamic,workloads"
TIMES = os.path.join(ROOT, "build/test-times.json")

# name -> dict(cmdline, initrd, expect, timeout)
TESTS = {}


def test(name, cmdline, expect=(), initrd="", timeout=60, needs=None, script=None,
         fixture=None, live=False, disks=(), boots=1, mem=None, cpus=None,
         any_order=False):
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
    (default 2G). `cpus`: QEMU CPU count (default: $LYNUX_SMP, else 2).
    `any_order`: the `expect` lines may come in any order. Unless the test is in
    LOOSE, the output has them as whole lines, with none but blank ones between."""
    if name in TESTS:
        raise ValueError("duplicate test name: %s" % name)
    TESTS[name] = dict(cmdline=cmdline, expect=list(expect), initrd=initrd,
                       timeout=timeout, needs=needs, script=script, fixture=fixture, live=live,
                       disks=list(disks), boots=boots, mem=mem, cpus=cpus, any_order=any_order)


test("boot", "test=boot", ["TEST PASS boot"])
test("mm", "test=mm", ["TEST PASS mm"])
test("irq", "test=irq", ["TEST PASS irq"])

BUILTIN = set(TESTS)
suites.register(test)
assert LOOSE <= set(TESTS), LOOSE - set(TESTS)


def programs(t):
    """The test programs `t` may run: those its command line, typed input and
    their sources name. And whether they use the distro's files."""
    text = "%s %r" % (t["cmdline"], t["script"])
    found, distro = set(), not re.match(r"init=/tests/\w+( |$)", t["cmdline"]) or bool(t["script"])
    while True:
        new = set(re.findall(r"/tests/([\w.-]+)", text)) - found
        if not new:
            return found, distro
        found |= new
        text = ""
        for n in new:
            for src in ("tests/user/%s.c" % n, "tests/scripts/%s" % n):
                if os.path.exists(os.path.join(ROOT, src)):
                    with open(os.path.join(ROOT, src)) as f:
                        text += f.read()
        distro |= bool(re.search(r'"/(bin|usr|etc|lib|sbin|root|home)|system\(|popen|"sh"|// cflags', text))


def slim_initrd(name, t, initrd):
    """An image with only the test programs `t` uses: the full one holds all
    of them, 200 MB that each boot would load and unpack."""
    base = initrd[:-len(".cpio")]
    progs, distro = programs(t)
    sys_ = base + "-sys.cpio"
    if not distro and os.path.exists(base + "-bare.cpio"):
        sys_ = base + "-bare.cpio"
    have = [p for p in progs if os.path.isfile(os.path.join(base, "tests", p)) and "." not in p]
    if not os.path.exists(sys_) or not progs:
        return initrd
    out = os.path.join(ROOT, "build/initrd-%s.cpio" % name)
    # The programs last: their directory is in the first archive.
    mkcpio(base, out + ".t", r"(?!tests/(%s)$)" % "|".join(map(re.escape, have or ["-"])))
    with open(out, "wb") as o:
        for p in (sys_, out + ".t"):
            with open(p, "rb") as f:
                shutil.copyfileobj(f, o, 1 << 20)
    os.unlink(out + ".t")
    return out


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
    if t.get("exact_image"):
        return boot_test(name, t, verbose, initrd)
    slim = initrd and slim_initrd(name, t, initrd)
    if slim != initrd:
        try:
            return boot_test(name, t, verbose, slim)
        finally:
            os.unlink(slim)
    return boot_test(name, t, verbose, initrd)


def differs(expect, out):
    """None if `out` has the lines `expect` from its first to its last and
    nothing between but blank ones, else the first difference."""
    out = [l.rstrip() for l in out.replace("\r", "").split("\n") if l.strip()]
    expect = [l.rstrip() for l in expect if l.strip()]
    if not expect:
        return None
    if expect[0] not in out:
        return "no line %r" % expect[0]
    got = out[out.index(expect[0]):]
    for i, e in enumerate(expect):
        if i >= len(got) or got[i] != e:
            return "line %d is %r, not %r" % (i, got[i] if i < len(got) else None, e)
    return None


def boot_test(name, t, verbose, initrd):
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
        extra += ["-drive", "file=%s,if=none,id=d%d,format=raw,cache=unsafe" % (img, i),
                  "-device", "virtio-blk-pci,drive=d%d,disable-modern=on" % i]
    start = time.time()
    out, said, ok = "", "", True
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
            o, s, code = run_qemu([QEMU, KERNEL, initrd, cl] + extra, t["timeout"], t["script"] or [], env,
                                  name)
            out += o
            said += s
            if code != QEMU_PASS or "KERNEL PANIC" in o:
                ok = False
                break
    finally:
        if server:
            server.kill()
            server.wait()
    dt = time.time() - start
    missing = [e for e in t["expect"] if e not in out]
    # In order: a line that another case prints too doesn't count for this one.
    late, at = None, 0
    for i, e in enumerate([] if missing or t["any_order"] else t["expect"]):
        found = out.find(e, at)
        if found < 0:
            late = (i, e)
            break
        at = found + len(e)
    ok = ok and not missing and not late
    diff = name not in LOOSE and not missing and not late and differs(t["expect"], out)
    ok = ok and not diff
    for (size, _, check), img in zip(t["disks"], imgs):
        if ok and check:
            r = subprocess.run(check, shell=True, env=dict(os.environ, IMG=img), capture_output=True, text=True)
            if r.returncode:
                ok = False
                out += "\ndisk check failed:\n" + (r.stdout + r.stderr)[-3000:]
    msg = "%.1fs exit=%s" % (dt, code)
    if missing:
        msg += " missing=%r" % missing
    if late:
        msg += " not in order from line %d on: %r" % late
    if diff:
        msg += " " + diff
    if verbose or not ok:
        # Printed with the result, as tests run in parallel.
        msg += "\n" + out[-int(os.environ.get("LYNUX_TAIL", "6000")):] + said[-1000:]
    return ok, msg


def changed_patterns(base):
    """The name patterns for what differs from `base` (None: everything)."""
    git = lambda *a: subprocess.run(["git", *a], cwd=ROOT, check=True, capture_output=True, text=True).stdout
    fork = git("merge-base", base, "HEAD").strip()
    files = git("diff", "--name-only", "--no-renames", fork).split()
    files += git("ls-files", "-o", "--exclude-standard").split()
    pats = set(SMOKE.split(","))
    for f in files:
        m = re.fullmatch(r"tests/(?:user/(\w+)\.c|scripts/(.+))", f)
        if m:
            pats |= {n for n, t in TESTS.items() if (m[1] or m[2]) in programs(t)[0]}
        elif f == "tests/suites.py":
            old, now = {}, TESTS.copy()
            mod = {}
            exec(git("show", "%s:%s" % (fork, f)), mod)
            TESTS.clear()
            try:
                mod["register"](test)
                old = TESTS.copy()
            finally:
                TESTS.clear()
                TESTS.update(now)
            pats |= {n for n, t in now.items() if n in old and old[n] != t or n not in old and n not in BUILTIN}
        elif f.endswith(".md") or f == "tests/test_runner.py":
            continue
        else:
            area = max((a for a in AREAS if f.startswith(a)), key=len, default=None)
            if not area:
                return None
            pats |= set(AREAS[area].split(","))
    return sorted(pats)


def default_jobs():
    """As many VMs (2 CPUs, up to 2 GiB each, mostly idle) as fit."""
    if os.environ.get("LYNUX_JOBS"):
        return int(os.environ["LYNUX_JOBS"])
    try:
        with open("/proc/meminfo") as f:
            free = int(re.search(r"MemAvailable:\s*(\d+)", f.read())[1]) >> 20
    except (OSError, TypeError):
        free = 4
    return max(1, min(os.cpu_count() or 1, free))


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
    """Run QEMU, feeding `script` interactively. Returns (output, QEMU's own
    messages, exit code)."""
    import threading
    qmp_path = None
    if any(isinstance(s, tuple) for _, s in script):
        qmp_path = os.path.join(ROOT, "build/qmp-%s.sock" % name)
        if os.path.exists(qmp_path):
            os.unlink(qmp_path)
        cmd = cmd + ["-qmp", "unix:%s,server=on,wait=off" % qmp_path]
    qmp = None
    # QEMU's own messages apart: one could split a line of the output.
    said = tempfile.TemporaryFile()
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=said, env=env)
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
    said.seek(0)
    return buf.decode("utf-8", "replace"), said.read().decode("utf-8", "replace"), code


def main(argv=None):
    ap = argparse.ArgumentParser()
    sel = ap.add_mutually_exclusive_group()
    sel.add_argument("-k", default="", help="only names containing one of these (comma-separated)")
    sel.add_argument("--image", nargs=2, metavar=("TEST", "INITRD"),
                     help="boot one named test with this exact initramfs (no slimming)")
    sel.add_argument("--changed", nargs="?", const="origin/main", metavar="BASE",
                    help="only the tests for what differs from BASE (origin/main)")
    ap.add_argument("-j", type=int, default=default_jobs(), help="VMs at once (default: %(default)s)")
    ap.add_argument("-v", action="store_true")
    ap.add_argument("--live", action="store_true", help="run only live (Internet) tests")
    a = ap.parse_args(argv)
    if a.live:
        os.environ["LYNUX_LIVE"] = "1"
    # The symbol table, for a kernel built by plain cargo (idempotent).
    script = os.path.join(ROOT, "tools/kallsyms.py")
    if os.path.exists(KERNEL) and os.path.exists(script):
        subprocess.run([sys.executable, script, KERNEL], check=True)
    pats = a.k.split(",")
    if a.changed:
        pats = changed_patterns(a.changed) or [""]
    if a.image:
        name, image = a.image
        if name not in TESTS or not image:
            ap.error("--image requires an existing test name and an initramfs path")
        todo = [name]
    else:
        todo = [n for n, t in TESTS.items() if any(p in n for p in pats) and (t["live"] or not a.live)]
    try:
        with open(TIMES) as f:
            times = json.load(f)
    except (OSError, ValueError):
        times = {}
    # Longest first, so that none is left running alone at the end.
    par = [n for n in todo if n not in ALONE]
    par.sort(key=lambda n: -times.get(n, TESTS[n]["timeout"] / 10))
    passed = failed = skipped = 0
    bad = []

    def report(name, start, res):
        nonlocal passed, failed, skipped
        ok, msg = res
        status = "SKIP" if ok is None else ("PASS" if ok else "FAIL")
        print("[%s] %s: %s" % (status, name, msg), flush=True)
        passed += ok is True
        failed += ok is False
        skipped += ok is None
        if ok is False:
            bad.append(name)
        if ok:
            times[name] = round(time.time() - start, 1)

    def timed(name):
        start = time.time()
        t = TESTS[name]
        if a.image:
            needs = None if t["needs"] == t["initrd"] else t["needs"]
            t = dict(t, initrd=a.image[1], needs=needs, exact_image=True)
        if a.j > 1 and name not in ALONE:
            t = dict(t, timeout=3 * t["timeout"])  # sharing the CPUs
        return name, start, run_one(name, t, a.v)

    with concurrent.futures.ThreadPoolExecutor(max(1, a.j)) as ex:
        for f in concurrent.futures.as_completed([ex.submit(timed, n) for n in par]):
            report(*f.result())
    for n in todo:
        if n in ALONE:
            report(*timed(n))
    if os.path.isdir(os.path.dirname(TIMES)):
        with open(TIMES, "w") as f:
            json.dump(times, f)
    if not (passed or failed):
        ap.error("no tests ran (%d skipped, filter %r)" % (skipped, a.k))
    if bad:
        print("failed: " + " ".join(bad))
    print("%d passed, %d skipped, %d failed" % (passed, skipped, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
