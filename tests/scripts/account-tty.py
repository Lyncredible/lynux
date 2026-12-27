"""See account-tty.sh."""
import os, pty, re, select, signal, subprocess, time

def ids(uid):
    if uid:
        os.initgroups("carol" if uid == 2101 else "dave", 2100)
        os.setgid(2100)
        os.setuid(uid)

def talk(uid, argv, *steps, wait=30):
    """Run argv on a new terminal; for each (prompt, answer) type the answer."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            ids(uid)
            os.execvp(argv[0], argv)
        finally:
            os._exit(99)
    out, seen, end = b"", 0, time.time() + wait
    steps = list(steps)
    while time.time() < end:
        if not select.select([fd], [], [], 0.2)[0]:
            continue
        try:
            d = os.read(fd, 4096)
        except OSError:
            # Hung up; login opens it again.
            if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                break
            time.sleep(0.02)
            continue
        if not d:
            break
        out += d
        while steps and (m := re.search(steps[0][0].encode(), out[seen:])):
            seen += m.end()
            time.sleep(0.05)
            os.write(fd, steps.pop(0)[1].encode())
    else:
        os.kill(pid, signal.SIGKILL)
    os.close(fd)
    st = os.waitpid(pid, 0)[1]
    rc = os.waitstatus_to_exitcode(st)
    text = [l.strip() for l in out.decode(errors="replace").replace("\r", "\n").split("\n")]
    return rc, " | ".join(l for l in text if l)

def say(name, r):
    print("ABI %s: rc=%s %s" % (name, r[0], re.sub("PID [0-9]+", "PID n", re.sub("[.][0-9]+ file", ".n file", r[1]))), flush=True)

def sh(cmd):
    p = subprocess.run(cmd, shell=True, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    return p.returncode, " | ".join((p.stdout + p.stderr).split("\n")).strip(" |")

def hash_of(u):
    return [l.split(":")[1] for l in open("/etc/shadow") if l.startswith(u + ":")][0]

os.makedirs("/home", exist_ok=True)
sh("groupadd -g 2100 team; useradd -m -u 2101 -g team -s /bin/sh carol; useradd -m -u 2102 -g team -s /bin/sh dave")
sh("echo 'carol:First-pass1' | chpasswd; echo 'dave:Dave-pass12' | chpasswd")

# passwd
was = hash_of("carol")
say("passwd wrong", talk(2101, ["passwd"], ("assword: ", "nope\n")))
say("passwd mismatch", talk(2101, ["passwd"], ("Current password: ", "First-pass1\n"), ("New password: ", "Second-pass2\n"), ("new password: ", "Other-pass3\n"), ("New password: ", "\x04"), ("password: ", "\x04")))
print("ABI unchanged", hash_of("carol") == was, flush=True)
say("passwd", talk(2101, ["passwd"], ("Current password: ", "First-pass1\n"), ("New password: ", "Second-pass2\n"), ("new password: ", "Second-pass2\n")))
print("ABI changed", hash_of("carol") != was, flush=True)
say("passwd ^C", talk(2101, ["passwd"], ("Current password: ", "\x03"), wait=4))
say("passwd of root's", talk(2101, ["passwd", "root"]))
say("passwd by root", talk(0, ["passwd", "dave"], ("New password: ", "Dave-pass34\n"), ("new password: ", "Dave-pass34\n")))

# su, sg, newgrp, login, sudo
cmd = "id -un; tty | cut -c1-9; stty -a | grep -o -- '-*echo '"
say("su", talk(2101, ["su", "dave", "-c", cmd], ("assword: ", "Dave-pass34\n")))
say("su wrong", talk(2101, ["su", "dave", "-c", "id"], ("assword: ", "x\n")))
say("su nobody known", talk(2101, ["su", "nosuch", "-c", "id"], ("assword: ", "x\n")))
say("su to a locked one", talk(2101, ["su", "root", "-c", "id"], ("assword: ", "x\n")))
say("su killed", talk(0, ["su", "dave", "-c", "kill -9 $$"]))
say("su exit status", talk(0, ["su", "dave", "-c", "exit 7"]))
say("su --pty", talk(0, ["su", "--pty", "dave", "-c", "id -un; tty | cut -c1-9"]))
say("runuser", talk(0, ["runuser", "-u", "dave", "--", "id", "-un"]))
say("runuser as a user", talk(2101, ["runuser", "-u", "dave", "--", "id", "-un"]))
sh("groupadd -g 2103 vault; echo 'vault:Vault-pass5' | chgpasswd")
say("sg", talk(2101, ["sg", "vault", "-c", "id -gn"], ("assword: ", "Vault-pass5\n")))
say("sg wrong", talk(2101, ["sg", "vault", "-c", "id -gn"], ("assword: ", "x\n")))
say("sg none", talk(2101, ["sg", "nosuch", "-c", "id -gn"]))
sh("usermod -s /usr/sbin/nologin dave")
say("su with nologin", talk(0, ["su", "dave"]))
sh("usermod -s /nonexistent dave")
say("su without a shell", talk(0, ["su", "dave"]))
sh("usermod -s /bin/sh dave")

# sudo
say("sudo", talk(2101, ["sudo", "-u", "dave", "id", "-un"], ("assword: ", "Second-pass2\n")))
say("sudo again", talk(2101, ["sudo", "-u", "dave", "id", "-un"], ("assword: ", "Second-pass2\n")))
say("sudo wrong", talk(2101, ["sudo", "-k", "-u", "dave", "id", "-un"], ("assword: ", "x\n"), ("assword: ", "x\n"), ("assword: ", "x\n")))
say("sudo NOPASSWD", talk(2101, ["sudo", "id", "-u"]))
say("sudo not allowed", talk(2102, ["sudo", "id", "-u"], ("assword: ", "Dave-pass34\n")))
say("sudo -n", talk(2102, ["sudo", "-n", "id", "-u"]))
say("sudo -l", talk(2101, ["sudo", "-l"], ("assword: ", "Second-pass2\n")))

# login
say("login", talk(0, ["login"], ("login: ", "carol\n"), ("assword: ", "Second-pass2\n"), ("[$] ", "id -un; tty | cut -c1-9; stat -c '%U %a' $(tty); echo $HOME $TERM; exit 4\n")))
say("login wrong", talk(0, ["login", "carol"], ("assword: ", "x\n"), ("login: ", "\x03"), wait=12))
say("login -f", talk(0, ["login", "-f", "carol"], ("[$] ", "ps -o comm= -p $PPID; exit\n")))
say("login as a user", talk(2101, ["login"]))

# expiry
sh("chage -E 2020-01-01 dave")
say("su expired", talk(2101, ["su", "dave", "-c", "id"], ("assword: ", "Dave-pass34\n")))
sh("chage -E -1 -d 0 dave")
say("su must change", talk(2101, ["su", "dave", "-c", "id -un"], ("assword: ", "Dave-pass34\n"), ("urrent password: ", "Dave-pass34\n"), ("ew password: ", "Dave-pass56\n"), ("ew password: ", "Dave-pass56\n")))
say("chage -l", talk(2102, ["chage", "-l", "carol"]))
say("expiry", talk(2102, ["expiry", "-c"]))
sh("chage -d 0 dave")
say("expiry due", talk(2102, ["expiry", "-c"]))
sh("passwd -l dave")
say("su locked", talk(2101, ["su", "dave", "-c", "id"], ("assword: ", "Dave-pass56\n")))
sh("passwd -u dave; chage -d 2026-01-01 dave")

# held locks (another live process's, then a dead one's)
holder = subprocess.Popen(["sleep", "60"])
for f in ("passwd", "group"):
    open("/etc/%s.lock" % f, "w").write(str(holder.pid))
say("useradd, passwd locked", talk(0, ["useradd", "erin"]))
os.unlink("/etc/passwd.lock")
say("groupadd, group locked", talk(0, ["groupadd", "erins"]))
holder.kill(), holder.wait()
say("groupadd, a stale lock", talk(0, ["groupadd", "erins"]))
print("ABI locks left", sorted(f for f in os.listdir("/etc") if f.endswith(".lock")), flush=True)

# vipw
open("/tmp/ed", "w").write("#!/bin/sh\nsed -i 's/^carol:\\(.*\\):\\/bin\\/sh$/carol:\\1:\\/bin\\/bash/' \"$1\"\n")
open("/tmp/bad", "w").write("#!/bin/sh\nexit 3\n")
os.chmod("/tmp/ed", 0o755), os.chmod("/tmp/bad", 0o755)
os.environ["VISUAL"] = "/tmp/ed"
say("vipw", talk(0, ["vipw", "-q"]))
say("carol's", sh("grep ^carol: /etc/passwd; stat -c '%a %u %g' /etc/passwd"))
os.environ["VISUAL"] = "/tmp/bad"
say("vipw, the editor fails", talk(0, ["vipw", "-q"]))
os.environ["VISUAL"] = "/bin/true"
say("vigr, unchanged", talk(0, ["vigr", "-q"]))
say("vipw as a user", talk(2101, ["vipw", "-q"]))

# files that can't be written
subprocess.run("cp -a /etc /tmp/etc2 && mount --bind /tmp/etc2 /etc && mount -o remount,bind,ro /etc", shell=True, check=True)
for c in ("useradd erin", "usermod -c x carol", "passwd -d carol", "groupadd x", "chfn -r 1 carol", "chsh -s /bin/sh carol", "chage -M 5 carol"):
    say("read-only /etc: " + c, sh(c))
subprocess.run("umount /etc && mkdir /tmp/small && mount -t tmpfs -o size=1200k,mode=755 none /tmp/small && cp -a /etc/[a-eg-z]* /tmp/small/ && mount --bind /tmp/small /etc", shell=True, check=True)
before = open("/etc/passwd").read(), open("/etc/shadow").read()
fill = os.open("/etc/fill", os.O_WRONLY | os.O_CREAT)
try:
    while True:
        os.write(fill, b"x" * 4096)
except OSError as e:
    print("ABI filled", e.errno, flush=True)
os.close(fill)
for c in ("useradd erin", "usermod -c x carol", "passwd -d carol", "groupadd x", "chsh -s /bin/sh carol"):
    say("full /etc: " + c, sh(c))
print("ABI intact", before == (open("/etc/passwd").read(), open("/etc/shadow").read()), sorted(f for f in os.listdir("/etc") if re.search("lock|[+-]$|[.][0-9]", f)), flush=True)
subprocess.run("umount /etc", shell=True, check=True)
say("pwck", sh("pwck -r; grpck -r"))
print("TEST PASS account-tty", flush=True)
