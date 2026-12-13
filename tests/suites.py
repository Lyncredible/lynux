"""Test suites needing generated artifacts (built by tests/build.sh)."""

import shutil


def register(test):
    test("vfs", "test=vfs", ["TEST PASS vfs"], initrd="build/vfs.cpio")
    test("icmp-validate", "test=icmp", ["TEST PASS icmp"])
    test("klog-ring", "test=klog", ["TEST PASS klog"])
    test("hello", "init=/bin/hello", ["TEST PASS hello"], initrd="build/user.cpio")
    test("basic", "init=/bin/basic", ["TEST PASS basic"], initrd="build/user.cpio")
    test("dynamic", "init=/bin/sh -- /tests/dyn.sh", ["TEST PASS dynamic"], initrd="build/rootfs-base.cpio")
    test("proc", "init=/bin/sh -- /tests/proc.sh", ["TEST PASS proc"], initrd="build/rootfs-base.cpio")
    test("unix", "init=/tests/unix", ["TEST PASS unix"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio")
    test("pty", "init=/tests/pty", ["TEST PASS pty"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("xattrat", "init=/tests/xattrat", ["TEST PASS xattrat"], initrd="build/rootfs-base.cpio")
    test("xattr", "init=/tests/xattr -- /tmp", ["TEST PASS xattr"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio")
    test("timer", "init=/tests/timer", ["TEST PASS timer"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("epoll", "init=/tests/epoll", ["TEST PASS epoll"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("inotify", "init=/tests/inotify", ["TEST PASS inotify"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("procfd", "init=/tests/procfd", ["TEST PASS procfd"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("dirents", "init=/tests/dirents", ["TEST PASS dirents"], initrd="build/rootfs-base.cpio")
    test("perm", "init=/tests/perm", ["TEST PASS perm"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("ns", "init=/tests/ns", ["TEST PASS ns"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("userns", "init=/tests/userns", ["TEST PASS userns"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("pidns", "init=/tests/pidns", ["TEST PASS pidns"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("netns", "init=/tests/netns", ["TEST PASS netns"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("ping", "init=/tests/ping", ["TEST PASS ping"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("netlink", "init=/tests/netlink", ["TEST PASS netlink"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("procnet", "init=/tests/procnet", ["TEST PASS procnet"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("netstat", "init=/tests/netstat", ["TEST PASS netstat"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("tcpidle", "init=/tests/tcpidle", ["connected", "idle ok", "TEST PASS tcpidle"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=200)
    test("sysvipc", "init=/tests/sysvipc", ["shm ok", "sem ok", "msg ok", "TEST PASS sysvipc"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("timens", "init=/tests/timens", ["offsets ok", "child ok", "TEST PASS timens"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("klog", "init=/tests/klog", ["TEST PASS klog"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("oom", "init=/tests/oom", ["adj ok", "memcg ok", "populate ok", "global ok", "TEST PASS oom"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120)
    test("mountapi", "init=/tests/mountapi", ["fsmount ok", "setattr ok", "open_tree ok", "fspick ok", "held ok", "params ok", "detached ro ok", "pivot ro ok", "sb owner ok", "no leak ok", "TEST PASS mountapi"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("cgroup", "init=/tests/cgroup", ["membership ok", "pids ok", "limits ok", "cpu ok", "TEST PASS cgroup"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("timerfd", "init=/tests/timerfd", ["timerfd ok", "misc ok", "TEST PASS timerfd"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("siginfo", "init=/tests/siginfo", ["sender ok", "queue ok", "wait ok", "sigqueueinfo ok", "limit ok", "TEST PASS siginfo"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("coredump", "init=/tests/coredump", ["core ok", "limits ok", "TEST PASS coredump"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("xsave", "init=/tests/xsave", ["switch ok", "signal ok", "ptrace ok", "TEST PASS xsave"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    # RAM above 4 GiB (q35 with 8G: 2G low, 6G above 4G).
    test("highmem", "init=/tests/highmem -- 7000 4096", ["meminfo ok", "fill ok", "fork ok", "TEST PASS highmem"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120, mem="8G")
    test("altstack", "init=/tests/altstack", ["fits ok", "overflow ok", "TEST PASS altstack"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("sysfs-ro", "init=/tests/sysfs", ["TEST PASS sysfs-ro"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("ptrace", "init=/tests/ptrace", ["TEST PASS ptrace"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("execmt", "init=/tests/execmt", ["execmt ok", "TEST PASS execmt"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("pivot", "init=/tests/pivot", ["pivot ok", "dotdot ok", "move ok", "cwd ok", "TEST PASS pivot"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("clock", "init=/tests/clock", ["settime ok", "adjtimex ok", "steps ok", "rtc ok", "TEST PASS clock"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("mqueue", "init=/tests/mqueue", ["open ok", "order ok", "block ok", "notify ok", "fs ok", "ns ok", "TEST PASS mqueue"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("seccomp", "init=/tests/seccomp", ["validate ok", "actions ok", "modes ok", "TEST PASS seccomp"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("pipetee", "init=/tests/pipetee", ["TEST PASS pipetee"], initrd="build/rootfs-base.cpio")
    test("kcmp", "init=/tests/kcmp", ["self ok", "epoll ok", "tasks ok", "TEST PASS kcmp"], initrd="build/rootfs-base.cpio")
    test("exitmm", "init=/tests/exitmm", ["child ok", "traced ok", "TEST PASS exitmm"], initrd="build/rootfs-base.cpio")
    test("futex", "init=/tests/futex", ["args ok", "wakeop ok", "requeue ok", "restart ok", "TEST PASS futex"], initrd="build/rootfs-base.cpio")
    test("futex2", "init=/tests/futex2", ["wake ok", "wait ok", "waitv ok", "requeue ok", "TEST PASS futex2"], initrd="build/rootfs-base.cpio")
    test("futexpi", "init=/tests/futexpi", ["uncontended ok", "handoff ok", "owner death ok", "timeout ok", "requeue ok", "TEST PASS futexpi"], initrd="build/rootfs-base.cpio")
    test("splice", "init=/tests/splice", ["pipes ok", "files ok", "capacity ok", "sockets ok", "TEST PASS splice"], initrd="build/rootfs-base.cpio")
    test("vmsplice", "init=/tests/vmsplice", ["args ok", "data ok", "blocking ok", "TEST PASS vmsplice"], initrd="build/rootfs-base.cpio")
    test("miscsys", "init=/tests/miscsys", ["lsm ok", "cachestat ok", "mrelease ok", "TEST PASS miscsys"], initrd="build/rootfs-base.cpio")
    test("mempolicy", "init=/tests/mempolicy", ["get ok", "set ok", "mbind ok", "home_node ok", "TEST PASS mempolicy"], initrd="build/rootfs-base.cpio")
    test("mseal", "init=/tests/mseal", ["mseal ok", "mprotect ok", "TEST PASS mseal"], initrd="build/rootfs-base.cpio")
    test("procmaps", "init=/tests/procmaps", ["TEST PASS procmaps"], initrd="build/rootfs-base.cpio")
    test("procsmaps", "init=/tests/procsmaps", ["smaps ok", "rollup ok", "numa_maps ok", "TEST PASS procsmaps"], initrd="build/rootfs-base.cpio")
    test("vdso", "init=/tests/vdso", ["maps ok", "calls ok", "TEST PASS vdso"], initrd="build/rootfs-base.cpio")
    test("ioperm", "init=/tests/ioperm", ["args ok", "ioperm ok", "iopl ok", "TEST PASS ioperm"], initrd="build/rootfs-base.cpio")
    test("aio", "init=/tests/aio", ["setup ok", "rw ok", "poll ok", "pgetevents ok", "TEST PASS aio"], initrd="build/rootfs-base.cpio")
    test("mmsys", "init=/tests/mmsys", ["process_madvise ok", "memfd_secret ok", "remap_file_pages ok", "shadow_stack ok", "TEST PASS mmsys"], initrd="build/rootfs-base.cpio")
    test("fhandle", "init=/tests/fhandle", ["encode ok", "errors ok", "open ok", "stale ok", "TEST PASS fhandle"], initrd="build/rootfs-base.cpio")
    test("sysadmin", "init=/tests/sysadmin", ["root ok", "user ok", "proc ok", "TEST PASS sysadmin"], initrd="build/rootfs-base.cpio")
    test("rseq", "init=/tests/rseq", ["reg ok", "abort ok", "cpu ok", "TEST PASS rseq"], initrd="build/rootfs-base.cpio")
    test("fsnsquota", "init=/tests/fsnsquota", ["open_tree_attr ok", "file_attr ok", "listns ok", "quota ok", "TEST PASS fsnsquota"], initrd="build/rootfs-base.cpio")
    test("statmount", "init=/tests/statmount", ["listmount ok", "statmount ok", "TEST PASS statmount"], initrd="build/rootfs-base.cpio")
    test("uffd", "init=/tests/uffd", ["api ok", "faults ok", "sigbus ok", "TEST PASS uffd"], initrd="build/rootfs-base.cpio")
    test("keyrings", "init=/tests/keyrings", ["rings ok", "keys ok", "search ok", "lifecycle ok", "perm ok", "TEST PASS keyrings"], initrd="build/rootfs-base.cpio")
    test("fanotify", "init=/tests/fanotify", ["args ok", "inode ok", "mount ok", "validation ok", "TEST PASS fanotify"], initrd="build/rootfs-base.cpio")
    test("ldt", "init=/tests/ldt", ["write ok", "fork ok", "semantics ok", "gs ok", "thread ok", "stale ok", "fork gs ok", "TEST PASS ldt"], initrd="build/rootfs-base.cpio")
    test("copyrange", "init=/tests/copyrange", ["TEST PASS copyrange"], initrd="build/rootfs-base.cpio")
    test("fileadvice", "init=/tests/fileadvice", ["TEST PASS fileadvice"], initrd="build/rootfs-base.cpio")
    test("pseudofsync", "init=/tests/pseudofsync", ["TEST PASS pseudofsync"], initrd="build/rootfs-base.cpio")
    test("robust", "init=/tests/robust", ["TEST PASS robust"], initrd="build/rootfs-base.cpio")
    test("smp", "init=/tests/smp -- 4", ["cpus ok", "spread ok", "affinity ok", "contention ok", "shootdown ok", "forks ok", "remote affinity ok", "corerace ok", "pollwake ok", "unixpoll ok", "futexfifo ok", "TEST PASS smp"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120, cpus=4)
    # xAPIC (MMIO ICR) IPIs instead of x2APIC.
    test("smp-xapic", "nox2apic init=/tests/smp -- 4", ["TEST PASS smp"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120, cpus=4)
    test("smp2", "init=/tests/smp -- 2", ["TEST PASS smp"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120, cpus=2)
    test("debug", "init=/tests/debug", ["TEST PASS debug"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("perf", "init=/tests/perf", ["checks ok", "counting ok", "groups ok", "inherit ok", "cpu ok", "TEST PASS perf"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("fdinfo", "init=/tests/fdinfo", ["epoll eventfd target == fstat", "inotify watch == stat, name_to_handle_at", "pidfd Pid == child", "statx / mnt_id == mountinfo: 1", "TEST PASS fdinfo"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("procthread", "init=/tests/procthread", ["Tgid == Pid == getpid: 1", "statm: size 1 resident 1 shared 1 text 1 lib 0 data 1 dt 0", "thread stat: pid == tid 1 comm (worker) state S flags 4194368 wchan 1 exit_signal -1", "thread children has child: 1", "TEST PASS procthread"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("procent", "init=/tests/procent", ["sched header ok: 1", "notify: signal/tid.SELF", "/proc/self/personality (9): 00040000", "owner uid 1000 1000", "put /proc/1/timerslack_ns <- '9': -1 errno 1", "/proc/self/coredump_filter (9): 0000000a", "TEST PASS procent"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("prctl", "init=/tests/prctl", ["subreaper 1", "rdtsc segv code 0x80", "child rdtsc segv code 0x80", "mprotect rw->rx: 13", "no-inherit grandchild mdwe 0", "dispatched: ret 110 code 2 nr 110 selector 0", "child not dispatched: 1", "timer_create id 7: 0 id 7", "auxv AT_PAGESZ ok 1", "thread-parent pdeathsig exit 42", "orphan adopted by subreaper 1", "reaped 2 (orphan status 7: 1)", "TEST PASS prctl"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("vmaflags", "init=/tests/vmaflags", ["VmLck 12", "madvise wipeonfork shared 22", " +4-+5 rw-p rss 0 lck 0: rd wr mr mw me lo lf ac sd", " +d-+e rw-p rss 0 lck 0: rd wr mr mw me ac sd mg", "child wipe page 0 first 1", "child touching dontfork page: signal 11", "VmLck>0 1", "user mlock 2 pages 12", "user mlock rlimit 0 1", "mlockall user 1", "restored: +8-+10/rw-p", "mlock: +4-+8/rw-p +8-+9/rw-p +9-+a/rw-p +a-+10/rw-p +10-+14/r--p +14-+18/rw-s +18-+1c/rw-s", "TEST PASS vmaflags"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("vmaname", "init=/tests/vmaname", ["name 3-4 same 0", "file 9", "bad backslash 22", "len80 0", "len81 22", "partly unmapped 12", "bad ptr 14", "  +1-+4 rw-p [anon:foo]", "  +6-+7 rw-p [anon:]", "  +a-+c rw-s [anon_shmem:shm]", "  +1e-+20 rw-p [anon:foo]", "smaps: [anon:]", "TEST PASS vmaname"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("corefilter", "init=/tests/corefilter", ["filter 33 core 1: +0:2 +3:0 +5:1 +7:0 +9:0 +b:0 +d:1 +f:0 +11:0 +13:0", "filter 0 core 1: +0:0 +3:0 +5:0 +7:0 +9:0 +b:0 +d:0 +f:0 +11:0 +13:0", "filter 4 core 1: +0:0 +3:0 +5:0 +7:0 +9:1 +b:1 +d:1 +f:1 +11:0 +13:1", "filter 10 core 1: +0:0 +3:0 +5:0 +7:1 +9:0 +b:0 +d:0 +f:0 +11:1 +13:0", "filter 3f core 1: +0:2 +3:0 +5:1 +7:1 +9:1 +b:0 +d:1 +f:0 +11:0 +13:0", "filter 3f dontdump core 1: +0:0 +3:0 +5:1 +7:0 +9:1 +b:0 +d:1 +f:0 +11:0 +13:0", "TEST PASS corefilter"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("setmm", "init=/tests/setmm", ["cmdline hello|world|", "env_start 0 env_end 22", "brk below start 22", "auxv len 32", "map 0", "cmdline hello|", "exe_file same 16", "exe_file dir 13", "user arg_start 1", "user map 0", "get_auxv size 448", "cmdline title helloXworld!", "cmdline title env helloXworld!MORE|", "TEST PASS setmm"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("fcaps", "init=/tests/fcaps", ["set all 0 get 10", "clear locked 1", "sb-exec: Inh=0 Prm=1ffffffffff Eff=1ffffffffff Bnd=1ffffffffff Amb=0 uid=0 euid=0 sb=20", "user-amb: Inh=2000 Prm=2000 Eff=2000 Bnd=1ffffffffff Amb=2000 uid=1000 euid=1000 sb=0", "nofixup setuid: Inh=2000 Prm=1ffffffffff Eff=1ffffffffff Bnd=1ffffffffff Amb=2000 uid=1000 euid=1000 sb=44", "noroot: Inh=0 Prm=0 Eff=0 Bnd=1ffffffffff Amb=0 uid=0 euid=0 sb=1", "getxattr v3 20 magic 2000001", "user-fcap: Inh=0 Prm=2000 Eff=2000 Bnd=1ffffffffff Amb=0 uid=1000 euid=1000 sb=0", "user exec fcap missing: -1", "nnp-fcap: Inh=0 Prm=0 Eff=0 Bnd=1ffffffffff Amb=0 uid=1000 euid=1000 sb=0", "chown other 0 xattr -1", "user write mode 777", "user truncate nogx mode 2767", "TEST PASS fcaps"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("unixperm", "init=/tests/unixperm", ["socket mode 755", "umask socket mode 700", "connect 755 13", "connect closed dir 13", "sendto 755 13", "bind ro dir 13", "bind existing 98", "connect missing 2", "connect regular 13", "TEST PASS unixperm"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("acl", "init=/tests/acl", ["  /tmp/a/f access mode 640: 1:6:-1 2:4:1000 4:0:-1 10:4:-1 20:0:-1", "user 1000 read 0 write 13; 1001 read 13", "user 1000 read after mask --- 13", "no mask 22", "  /tmp/a/f access mode 644: err 61", "unsorted 22", "default on file 13", "bad version 95", "list 24 system.posix_acl_access", "non-owner set 1", "  /tmp/a/d/f access mode 660: 1:6:-1 2:5:1000 4:5:-1 10:6:-1 20:0:-1", "  /tmp/a/d/sub default mode 770: 1:7:-1 2:5:1000 4:5:-1 10:7:-1 20:0:-1", "  /tmp/a/d/h access mode 644: err 61", "TEST PASS acl"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("tmpfile", "init=/tests/tmpfile", ["tmp: mode 100644 nlink 0 uid 0 gid 0 size 0", "  link /tmp/t/#N (deleted)", "with creat 22", "after link2: mode 100644 nlink 2 uid 0 gid 0 size 5", "excl linkat 2", "user: mode 100640 nlink 0 uid 1000 gid 1000 size 0", "user linkat proc 0", "un mode 100640 uid 1000", "sgid dir: mode 102755 nlink 0 uid 0 gid 1234 size 0", "  link /tmp/t/del (deleted)", "TEST PASS tmpfile"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("procio", "init=/tests/procio", ["io has rchar 1", "io has wchar 1", "io has syscr 1", "io has syscw 1", "io has read_bytes 1", "io has write_bytes 1", "io has cancelled_write_bytes 1", "delta wchar 1156 syscw 9 syscr 3", "delta rchar minus io read 1", "io mode 400", "child syscall nr 230 words 9", "child wchan hrtimer_nanosleep", "child stack ok 1 first [<0>", "self syscall 0 0x3 0x", "self wchan 0", "syscall mode 400", "stack mode 400", "wchan mode 444", "stopped wchan do_signal_stop", "pipe wchan anon_pipe_read", "pipe syscall 0 ", "pause wchan __do_sys_pause", "wait wchan do_wait", "user io of 1: -13", "user syscall of 1: -13", "user wchan of 1: 1 0", "user stack self: -13", "TEST PASS procio"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("wchan", "init=/tests/wchan", ["futex wchan futex_do_wait nr 202 stack [<0>] futex_do_wait", "sigsuspend wchan sigsuspend.isra.0 nr 130 stack [<0>] sigsuspend.isra.0", "select wchan poll_schedule_timeout.constprop.0 nr 270 stack [<0>] poll_schedule_timeout.constprop.0", "poll wchan poll_schedule_timeout.constprop.0 nr 7 stack [<0>] poll_schedule_timeout.constprop.0", "epoll wchan ep_poll nr 232 stack [<0>] ep_poll", "sigwait wchan do_sigtimedwait.isra.0 nr 128 stack [<0>] do_sigtimedwait.isra.0", "unix stream read wchan unix_stream_read_generic nr 0 stack [<0>] unix_stream_read_generic", "unix dgram read wchan __skb_wait_for_more_packets nr 0 stack [<0>] __skb_wait_for_more_packets", "unix seqpacket recv wchan __skb_wait_for_more_packets nr 45 stack [<0>] __skb_wait_for_more_packets", "unix accept wchan __skb_wait_for_more_packets nr 43 stack [<0>] __skb_wait_for_more_packets", "tcp accept wchan inet_csk_accept nr 43 stack [<0>] inet_csk_accept", "udp recv wchan __skb_wait_for_more_packets nr 45 stack [<0>] __skb_wait_for_more_packets", "eventfd wchan do_wait_intr_irq nr 0 stack [<0>] do_wait_intr_irq", "inotify wchan wait_woken nr 0 stack [<0>] wait_woken", "signalfd wchan signalfd_dequeue nr 0 stack [<0>] signalfd_dequeue", "timerfd wchan do_wait_intr_irq nr 0 stack [<0>] do_wait_intr_irq", "msgrcv wchan do_msgrcv nr 70 stack [<0>] do_msgrcv", "semop wchan __do_semtimedop nr 220 stack [<0>] __do_semtimedop", "flock wchan locks_lock_inode_wait nr 73 stack [<0>] locks_lock_inode_wait", "posix lock wchan fcntl_setlk nr 72 stack [<0>] fcntl_setlk", "pipe write wchan anon_pipe_write nr 1 stack [<0>] anon_pipe_write", "fifo open wchan wait_for_partner nr 257 stack [<0>] wait_for_partner", "vfork parent wchan kernel_clone nr 58 stack [<0>] kernel_clone", "ptrace stop wchan ptrace_stop nr 234 stack [<0>] ptrace_stop", "tty read wchan wait_woken nr 0 stack [<0>] wait_woken", "busy wchan 0 nr running", " stack [<0>] irqentry_exit", "abs nanosleep wchan hrtimer_nanosleep nr 230 stack [<0>] hrtimer_nanosleep", "waitid wchan do_wait nr 247 stack [<0>] do_wait", "TEST PASS wchan"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("locks", "init=/tests/locks", ["flock bad op 22", "flock bad op2 22", "flock mand 0", "flock opath 9", "flock sh 0", "flock sh other ofd 0", "flock ex other ofd 11", "-- two shared", "  FLOCK ADVISORY READ self A 0 EOF", "flock convert ex blocked 0", "-- after failed convert", "  FLOCK ADVISORY WRITE self A 0 EOF", "unlock a2 0", "flock convert ex 0", "dup ofd ex again 0", "child same ofd 0", "child new ofd 11", "after close dup 11", "-- flock ex held", "  FLOCK ADVISORY WRITE self A 0 EOF", "-- with waiter", "  FLOCK ADVISORY WRITE self A 0 EOF", "  -> FLOCK ADVISORY READ other A 0 EOF", "still held after close one dup", "child blocked flock got 0", "posix with flock held 0", "bad type -22", "bad whence -22", "neg start -22", "neg len past 0 -22", "wr on rdonly -9", "rd on wronly -9", "unlck on wronly 0", "overflow -75", "rd 0-99 0", "wr 50-59 0", "rd 200 neg len 0", "wr cur 0", "wr end 0", "wr adj merge 0", "-- ranges", "  POSIX ADVISORY WRITE self A 990 EOF", "  POSIX ADVISORY WRITE self A 310 319", "  POSIX ADVISORY READ self A 200 209", "  POSIX ADVISORY READ self A 0 49", "  POSIX ADVISORY WRITE self A 50 59", "  POSIX ADVISORY READ self A 60 99", "child getlk wr 0: r 0 errno 0 type 0 whence 0 start 0 len 50 pidkind parent", "child getlk rd 0: r 0 errno 0 type 2 whence 0 start 0 len 1 pidkind 0", "child getlk rd 55: r 0 errno 0 type 1 whence 0 start 50 len 10 pidkind parent", "child getlk wr 100-199: r 0 errno 0 type 2 whence 0 start 100 len 100 pidkind 0", "child getlk wr all: r 0 errno 0 type 0 whence 0 start 0 len 50 pidkind parent", "child getlk unlck: r -1 errno 22 type 2 whence 0 start 0 len 0 pidkind 0", "child ofd getlk: r 0 errno 0 type 1 whence 0 start 310 len 10 pidkind parent", "child setlk conflict -11", "child setlk free 0", "-- child holds 120", "  POSIX ADVISORY WRITE self A 120 129", "  POSIX ADVISORY WRITE other A 990 EOF", "  POSIX ADVISORY WRITE other A 310 319", "  POSIX ADVISORY READ other A 200 209", "  POSIX ADVISORY READ other A 0 49", "  POSIX ADVISORY WRITE other A 50 59", "  POSIX ADVISORY READ other A 60 99", "-- child gone", "  POSIX ADVISORY WRITE self A 990 EOF", "  POSIX ADVISORY WRITE self A 310 319", "  POSIX ADVISORY READ self A 200 209", "  POSIX ADVISORY READ self A 0 49", "  POSIX ADVISORY WRITE self A 50 59", "  POSIX ADVISORY READ self A 60 99", "unlock middle 0", "-- punched", "  POSIX ADVISORY READ self A 0 19", "  POSIX ADVISORY WRITE self A 990 EOF", "  POSIX ADVISORY WRITE self A 310 319", "  POSIX ADVISORY READ self A 200 209", "  POSIX ADVISORY READ self A 30 49", "  POSIX ADVISORY WRITE self A 50 59", "  POSIX ADVISORY READ self A 60 99", "-- after close other fd", "ofd pid nonzero 22", "ofd wr 0", "ofd same ofd again 0", "ofd other ofd -11", "posix vs ofd same proc -11", "posix free range 0", "ofd getlk: r 0 errno 0 type 1 whence 0 start 0 len 5 pidkind -1", "posix getlk vs ofd: r 0 errno 0 type 1 whence 0 start 0 len 5 pidkind -1", "-- ofd", "  POSIX ADVISORY READ self B 100 100", "  OFDLCK ADVISORY READ -1 B 5 14", "  OFDLCK ADVISORY WRITE -1 B 0 4", "fdinfo o1 lock: OFDLCK ADVISORY  WRITE -1", "fdinfo o1 lock: OFDLCK ADVISORY  READ -1 ", "fdinfo a lock lines 0", "ofd after close 0", "-- before deadlock", "  POSIX ADVISORY WRITE other A 1 1", "  POSIX ADVISORY WRITE self A 0 0", "  -> POSIX ADVISORY WRITE other A 0 0", "  OFDLCK ADVISORY WRITE -1 B 0 9", "deadlock -35", "child waited r 0", "child intr -4", "TEST PASS locks"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("pipesz", "init=/tests/pipesz", ["default 65536", "set 0 4096", "set 1 4096", "set 4097 8192", "set 1M+1 2097152", "set 2^31+1 -22", "set 2^32+4096 4096", "get rd end 4096", "get file 9", "set file -9", "pipe-max-size: 1048576", "pipe-user-pages-soft: 16384", "pipe-user-pages-hard: 0", "1slot w1 -11 w4095 4095 w1 1", "size 0 fionread 4096", "full pollout 0", "r1 1 w1 -11", "shrink busy? set 4096 4096", "drain 4095", "w4097 4096", "drain 4096", "2slot w4096 4096 w4096 4096", "shrink to 4096 -16", "r4096 4096 shrink -16 get 8192", "fill 1000s: 64 writes 64000 bytes last -11", "fill 3000s: 16 writes 48000 bytes last -11", "fill 5000s: 11 writes 54096 bytes last -11", "read across bufs 20", "pipe2 O_DIRECT 0", "packet reads -11 2 3", "packet big 904 4096", "getfl odirect 1", "pipe2 bad flag 22", "pipe2 notification 0", "write pipe-max-size 5000: 4", "pipe-max-size: 8192", "write pipe-max-size 3000000000: -22", "pipe-max-size: 8192", "write pipe-max-size abc: -22", "user pipe under small max 8192", "write pipe-max-size 65536: -9", "write pipe-max-size 1048576: 7", "write pipe-user-pages-soft 16384: 5", "tee 4106", "tee again -11", "after tee w1 into dst -11", "splice 5 5", "merge after splice 1", "splice rest -1", "dst bytes 6", "notify pipe2 0", "notify getsz 65536", "notify setsz 16", "notify write 18", "notify read 11", "notify set_size ioctl 0", "notify set_size again 16", "notify getsz after 4096", "notify set_size on normal pipe 19", "notify filter null 0", "notify splice to it 18", "user set 2M -1", "user set 1M 1048576", "user set 64k 65536", "pipe 0 size 65536", "pipe 1023 size 8192", "user grow past soft -1", "TEST PASS pipesz"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("seals", "init=/tests/seals", ["name 249: 0", "plain: mode 100777 nlink 0 size 0 seals 0x1 link /memfd:plain (deleted)", "noexec: mode 100600 nlink 0 size 0 seals 0x24 link /memfd:noexec (deleted)", "grow write across eof: 2", "write seal with ro mapping: -1 EBUSY", "write seal with ro-fd mapping: 0", "mprotect rw: -1 EACCES", "future old mapping wrote: f", "future: mode 100777 nlink 0 size 8192 seals 0x18 link /memfd:future (deleted)", "sexec: mode 100777 nlink 0 size 0 seals 0x3e link /memfd:sexec (deleted)", "tmpfs get: 1", "pipe get: -1 EINVAL", "fa punch|zero: -1 EOPNOTSUPP", "fa efbig: -1 EFBIG", "after punch: 104 0 0 108 111", "after page punch: 104 0 0 0 0", "fa pipe: -1 ESPIPE", "fa chardev: -1 ENODEV", "ns2 exec: -1 EACCES", "memfd_noexec := 3: -1 EINVAL", "TEST PASS seals"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("sigio", "init=/tests/sigio", ["getown default: 0", "getsig default: 0", "getown_ex default: type 0 pid 0", "setown self: 0", "getown: self", "getown_ex: type 1 pid self", "setown -pgrp: 0", "getown pgrp: -pgrp", "getown_ex pgrp: type 2 pid self", "setown missing: -1 ESRCH", "setown int_min: -1 EINVAL", "getown after errors: -pgrp", "setown_ex bad type: -1 EINVAL", "setown_ex missing: -1 ESRCH", "setown_ex tid: 0", "getown tid: self", "getown_ex tid: type 0 pid self", "setown_ex fault: -1 EFAULT", "getown_ex fault: -1 EFAULT", "setown 0: 0", "getown cleared: 0", "getown_ex cleared: type 1 pid 0", "setsig 65: -1 EINVAL", "setsig -1: -1 EINVAL", "setsig 64: 0", "getsig: 64", "dup shares owner: self", "getfl async: 1", "no event yet: (0)", "pipe write: [SIGIO kernel] (1)", "pipe write rt: [RT code 1 band 0x41 fd set] (1)", "two more writes: [RT code 1 band 0x41 fd set] [RT code 1 band 0x41 fd set] (2)", "read (reader): (0)", "pipe full: [RT code 1 band 0x41 fd set] [RT code 1 band 0x41 fd set] (2)", "read frees space: [RT code 2 band 0x304 fd set] (1)", "read rest: [RT code 2 band 0x304 fd set] (1)", "read empty: -1 EAGAIN", "read eagain: [RT code 2 band 0x304 fd set] (1)", "write 0: 0", "zero write: (0)", "read 0: 0", "zero read: (0)", "writer closed: [RT code 1 band 0x41 fd set] (1)", "async cleared: (0)", "pgrp owner: [RT code 1 band 0x41 fd set] (1)", "socket send: [RT code 1 band 0x41 fd set] (1)", "socket recv: (0)", "socket shutdown: [RT code 1 band 0x41 fd set] (1)", "socket peer closed: [RT code 6 band 0x18 fd set] (1)", "dgram sends: [RT code 1 band 0x41 fd set] [RT code 1 band 0x41 fd set] (2)", "inotify create: [RT code 1 band 0x41 fd set] (1)", "ptmx open: 0", "pty slave write: [RT code 1 band 0x41 fd set] (1)", "pty partial line: [RT code 1 band 0x41 fd set] (1)", "pty line: [RT code 1 band 0x41 fd set] [RT code 1 band 0x41 fd set] (2)", "pty raw switch: (0)", "pty raw input: [RT code 1 band 0x41 fd set] (1)", "pty slave closed: (0)", "signalfd read: 128", "ssi code 1 band 0x41 fd match pid 0 uid 0 int 0", "udp datagram: [RT code 1 band 0x41 fd set] (1)", "tcp connection: [RT code 1 band 0x41 fd set] (1)", "tcp data: [RT code 1 band 0x41 fd set] (1)", "tcp peer closed: [RT code 1 band 0x41 fd set] [RT code 1 band 0x41 fd set] (2)", "regular setfl async: 0", "regular getfl async: 0", "regular write: (0)", "setown child: 0", "getown reaped child: 0", "created new: 1", "dupfd_query dup: 1", "created existing: 0", "dupfd_query other: 0", "dupfd_query bad: -1 EBADF", "dupfd_query self: 1", "setfl direct file: 0", "file flags: 0x4000", "setfl noatime file: 0", "file flags: 0x40c00", "setfl direct pipe: 0", "pipe flags: 0x4000", "setfl noatime pipe: 0", "pipe flags: 0x40000", "setfl direct socket: -1 EINVAL", "socket flags: 0", "get hint: 0", "hint: 0", "set hint 3: 0", "hint via other open: 3", "set hint 6: -1 EINVAL", "set hint fault: -1 EFAULT", "get hint fault: -1 EFAULT", "get file hint: -1 EINVAL", "set hint pipe: 0", "set hint not owner: -1 EPERM", "get hint not owner: 0", "setfl noatime not owner: -1 EPERM", "setfl append not owner: 0", "TEST PASS sigio"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("leases", "init=/tests/leases", ["getlease none: 2", "setlease bad: -1 EINVAL", "setlease pipe: -1 EINVAL", "getlease pipe: 2", "setlease dir: -1 EINVAL", "setlease opath: -1 EBADF", "rdlease on wronly: -1 EAGAIN", "wrlease on wronly with reader: -1 EAGAIN", "rdlease with writer: -1 EAGAIN", "rdlease on rdwr: -1 EAGAIN", "unlck no lease: -1 EAGAIN", "setlease rd: 0", "getlease rd: 0", "getown after lease: 1", "setlease rd again: 0", "wrlease upgrade: 0", "getlease after upgrade: 1", "downgrade: 0", "-- read lease", "  LEASE ACTIVE READ self 0 EOF", "  raw [1: LEASE  ACTIVE    READ PID DEV 0 EOF", "second reader no break: 1", "second lease: 0", "-- two leases", "  LEASE ACTIVE READ self 0 EOF", "  raw [1: LEASE  ACTIVE    READ PID DEV 0 EOF", "  LEASE ACTIVE READ self 0 EOF", "  raw [2: LEASE  ACTIVE    READ PID DEV 0 EOF", "dup getlease: 0", "-- after close one dup", "  LEASE ACTIVE READ self 0 EOF", "  raw [1: LEASE  ACTIVE    READ PID DEV 0 EOF", "  LEASE ACTIVE READ self 0 EOF", "  raw [2: LEASE  ACTIVE    READ PID DEV 0 EOF", "-- after close second", "  LEASE ACTIVE READ self 0 EOF", "  raw [1: LEASE  ACTIVE    READ PID DEV 0 EOF", "no signal yet: (0)", "child wr nonblock: -1 EAGAIN", "break signal: [SIGIO code 128 band 0 fd -] (1)", "getlease breaking: 2", "-- breaking", "  LEASE BREAKING UNLCK self 0 EOF", "  raw [1: LEASE  BREAKING  UNLCK PID DEV 0 EOF", "setlease rd while breaking: 0", "release: 0", "getlease released: 2", "-- released", "setlease rd 2: 0", "rt break signal: [RT code 3 band 0x441 fd match] (1)", "release 2: 0", "child blocking open: 1 waited 1", "setlease rd 3: 0", "child rd nonblock: 0", "reader no signal: (0)", "truncate signal: [SIGIO code 128 band 0 fd -] (1)", "release 3: 0", "child truncate: 0", "setlease wr: 0", "getlease wr: 1", "-- write lease", "  LEASE ACTIVE WRITE self 0 EOF", "  raw [1: LEASE  ACTIVE    WRITE PID DEV 0 EOF", "child rd vs wrlease: -1 EAGAIN", "wr break by reader: [SIGIO code 128 band 0 fd -] (1)", "getlease downgrade target: 0", "-- write lease breaking", "  LEASE BREAKING READ self 0 EOF", "  raw [1: LEASE  BREAKING  READ PID DEV 0 EOF", "downgrade 2: -1 EAGAIN", "getlease after downgrade: 0", "-- downgraded", "  LEASE BREAKING READ self 0 EOF", "  raw [1: LEASE  BREAKING  READ PID DEV 0 EOF", "release 4: 0", "/proc/sys/fs/lease-break-time: 1", "setlease wr 2: 0", "timeout break signal: [SIGIO code 128 band 0 fd -] (1)", "child open after timeout: 1 waited 1", "getlease after timeout: 0", "-- after timeout", "  LEASE ACTIVE READ self 0 EOF", "  raw [1: LEASE  ACTIVE    READ PID DEV 0 EOF", "/proc/sys/fs/lease-break-time: 2", "setlease wr 3: 0", "-- after close", "non-owner lease: -1 EACCES", "non-owner unlock: -1 EACCES", "non-owner dir lease: -1 EINVAL", "owner lease: 0", "/proc/sys/fs/leases-enable: 1", "leases disabled: -1 EINVAL", "getlease disabled: 2", "/proc/sys/fs/leases-enable: 1", "pipe unlock: -1 EINVAL", "pipe lease: -1 EINVAL", "/proc/sys/fs/dir-notify-enable: 1", "/proc/sys/fs/lease-break-time: 2", "/proc/sys/fs/leases-enable: -1 EINVAL", "lease-break-time read: -1", "/proc/sys/fs/lease-break-time: 2", "/proc/sys/fs/dir-notify-enable: 1", "notify on file: -1 ENOTDIR", "notify create: 0", "create a: [SIGIO code 128 band 0 fd -] (1)", "create b oneshot: (0)", "notify create multi: 0", "create c and e: [SIGIO code 128 band 0 fd -] (1)", "create in subdir: (0)", "unlink no delete mask: (0)", "notify all: 0", "modify: [SIGIO code 128 band 0 fd -] (1)", "access: [SIGIO code 128 band 0 fd -] (1)", "attrib: [SIGIO code 128 band 0 fd -] (1)", "close: (0)", "delete: [SIGIO code 128 band 0 fd -] (1)", "rename within: [SIGIO code 128 band 0 fd -] (1)", "rename out: [SIGIO code 128 band 0 fd -] (1)", "rename in: [SIGIO code 128 band 0 fd -] (1)", "chmod dir itself: [SIGIO code 128 band 0 fd -] (1)", "subdir create: (0)", "rt create: [RT code 3 band 0x441 fd match] (1)", "notify second fd delete: 0", "delete both fds: [SIGIO code 128 band 0 fd -] [RT code 3 band 0x441 fd match] (2)", "notify off: 0", "after off: (0)", "second fd still: [SIGIO code 128 band 0 fd -] (1)", "after close: (0)", "notify opath: -1 EBADF", "notify bad bits: 0", "/proc/sys/fs/dir-notify-enable: 1", "notify disabled: -1 EINVAL", "/proc/sys/fs/dir-notify-enable: 1", "TEST PASS leases"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=90)
    test("procmem", "init=/tests/procmem", ["open pagemap: 1", "read 4 bytes: -1 EINVAL", "pread odd offset: -1 EINVAL", "pread 0 bytes: 0", "pread past top: 0", "pread far: 0", "write pagemap: -1 EBADF", "pagemap mode 400", "clear_refs mode 200", "map_files mode 500", "anon untouched: present 0 swap 0 file 0 excl 0 sd 1 pfn 0", "anon read: present 1 swap 0 file 0 excl 0 sd 1 pfn 1", "anon written: present 1 swap 0 file 0 excl 1 sd 1 pfn 1", "prot none: present 0 swap 0 file 0 excl 0 sd 1 pfn 0", "unmapped: present 0 swap 0 file 0 excl 0 sd 0 pfn 0", "shared anon: present 1 swap 0 file 1 excl 1 sd 1 pfn 1", "file private read: present 1 swap 0 file 1 excl 1 sd 1 pfn 1", "file private written: present 1 swap 0 file 0 excl 1 sd 1 pfn 1", "file shared read: present 1 swap 0 file 1 excl 0 sd 1 pfn 1", "file private read again: present 1 swap 0 file 1 excl 0 sd 1 pfn 1", "anon written after fork: present 1 swap 0 file 0 excl 0 sd 1 pfn 1", "anon rewritten after fork: present 1 swap 0 file 0 excl 1 sd 1 pfn 1", "clear_refs 4: 1", "after clear anon written: present 1 swap 0 file 0 excl 1 sd 0 pfn 1", "after clear untouched: present 0 swap 0 file 0 excl 0 sd 0 pfn 0", "rewritten after clear: present 1 swap 0 file 0 excl 1 sd 1 pfn 1", "read after clear: present 1 swap 0 file 0 excl 0 sd 0 pfn 1", "new mapping: present 0 swap 0 file 0 excl 0 sd 1 pfn 0", "smaps sd: cleared 0 new 1", "brk grown: present 0 swap 0 file 0 excl 0 sd 1 pfn 0", "clear_refs 4: 1", "mremap moved: 1", "mremap kept page: present 1 swap 0 file 0 excl 1 sd 1 pfn 1", "mremap new part: present 0 swap 0 file 0 excl 0 sd 0 pfn 0", "smaps sd: mremapped 0", "clear_refs 1: 1", "clear_refs 2: 1", "clear_refs 3: 1", "clear_refs 0: -1 EINVAL", "clear_refs 6: -1 EINVAL", "clear_refs x: -1 EINVAL", "clear_refs 4", ": 2", "clear_refs 5: 1", "hwm reset: 1", "user open own pagemap undumpable: -1 EACCES", "user open own pagemap: 1", "user anon written: present 1 swap 0 file 0 excl 1 sd 1 pfn 0", "user open parent pagemap: -1 EACCES", "user clear_refs: 1", "map_files has shared file entry: type 10", "shared anon link: 1 /dev/zero...", "readlink: /t/x", "link mode 120600", "target size 8192", "read via link: xxx", "anon entry: -1 ENOENT", "wrong range: -1 ENOENT", "bad name: -1 ENOENT", "readlink deleted: /t/x (deleted)", "user readlink: 1", "user opendir own: 0", "user own entries > 2: 1", "user readlink own: 14", "user open own via link: -1 EPERM", "user readlink parent: -1 EACCES", "TEST PASS procmem"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("dirorder", "init=/tests/dirorder", ["proc root: net sys stat locks swaps mounts uptime vmstat cgroups cmdline cpuinfo loadavg meminfo modules sysvipc version filesystems self thread-self <pids>", "proc self: task fd map_files fdinfo ns net environ auxv status personality limits sched autogroup timens_offsets comm syscall cmdline stat statm maps numa_maps mem cwd root exe mounts mountinfo mountstats clear_refs smaps smaps_rollup pagemap attr wchan stack schedstat latency cgroup cpu_resctrl_groups oom_score oom_adj oom_score_adj loginuid sessionid coredump_filter io uid_map gid_map projid_map setgroups timers timerslack_ns patch_state arch_status ksm_merging_pages ksm_stat", "proc task: fd fdinfo ns net environ auxv status personality limits sched comm syscall cmdline stat statm maps children numa_maps mem cwd root exe mounts mountinfo clear_refs smaps smaps_rollup pagemap attr wchan stack schedstat latency cgroup cpu_resctrl_groups oom_score oom_adj oom_score_adj loginuid sessionid io uid_map gid_map projid_map setgroups patch_state arch_status ksm_merging_pages ksm_stat", "proc fd: . .. 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15", "proc ns: net uts ipc pid pid_for_children user mnt cgroup time time_for_children", "proc net: dev tcp udp snmp tcp6 udp6 unix route if_inet6 sockstat sockstat6", "proc sys kernel: acct cap_last_cap core_pattern core_uses_pid domainname hostname msgmax msgmnb msgmni ngroups_max osrelease ostype perf_cpu_time_max_percent perf_event_max_contexts_per_stack perf_event_max_sample_rate perf_event_max_stack perf_event_mlock_kb perf_event_paranoid pid_max random sem shm_rmid_forced shmall shmmax shmmni", "proc sys fs: dir-notify-enable lease-break-time leases-enable mqueue pipe-max-size pipe-user-pages-hard pipe-user-pages-soft protected_fifos protected_hardlinks protected_regular protected_symlinks", "sys: kernel power class devices dev fs bus firmware module", "sys class: net block", "sys cpu: possible offline present online kernel_max cpu0", "sys kernel:", "tmpfs: . .. dir m zz b a c", "tmpfs renamed: . .. b2 a2 dir m zz c", "tell: a2 again a2", "small: . .. m zz a c (0)", "rm: . .. m zz b a c rmdir 0", "fd: . .. 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15", "TEST PASS dirorder"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("acct", "init=/tests/acct", ["events ok", "TEST PASS acct"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("uprobe", "init=/tests/uprobe", ["uretprobe: sig 4 exit -1", "uprobe: -1 errno 71", "rseq_slice_yield: -1 errno 38", "set_thread_area: -1 errno 38", "TEST PASS uprobe"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("stackgrow", "init=/tests/stackgrow", ["after 1 MiB: grew 1, end same 1, size >= 1 MiB: 1", "read into deep stack buffer: 1", "guard mapping: 1", "MAP_GROWSDOWN grew one page: 1", "TEST PASS stackgrow"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("archprctl", "init=/tests/archprctl", ["cpuid traps 1 code 128", "child: GET_CPUID 0 traps 1", "after exec: GET_CPUID 1", "TEST PASS archprctl"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("landlock", "init=/tests/landlock", ["args ok", "rules ok", "enforce ok", "TEST PASS landlock"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("acct", "init=/tests/acct", ["TEST PASS acct"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("inet6", "init=/tests/inet6", ["TEST PASS inet6"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio")
    test("net", "init=/tests/net", ["TEST PASS net"], initrd="build/rootfs-base.cpio")
    test("https", "init=/bin/sh -- /tests/https.sh", ["TEST PASS https"], initrd="build/rootfs-base.cpio",
         fixture="https")
    test("https-live", "init=/bin/sh -- /tests/https-live.sh", ["TEST PASS https-live"],
         initrd="build/rootfs-base.cpio", timeout=120, live=True)
    test("tty", "init=/tests/tty", ["TEST PASS tty"], initrd="build/rootfs-base.cpio",
         script=[("ready-vtime", "ab"), ("ready-queued", "xy")])
    test("zsh-interactive", "init=/bin/zsh -- -i", ["hi 42", "root@lynux", "tty-2", "AUDIT-RC-0", "FPATH-INTACT"],
         initrd="build/rootfs-base.cpio", script=[
             ("# ", "echo hi $((6*7))\r"),
             ("hi 42", "print -P '%n@%m'\r"),
             ("root@lynux", "stty -a | grep -q icanon && tty && echo tty-$((1+1))\r"),
             ("tty-2", "sleep 10\r"),
             ("sleep 10", "\x03"),
             # The completion stack: group-writable system directories make
             # compaudit flag them and compinit strip them from fpath, so
             # compdump goes "missing" and dotfile flows die half-loaded.
             # On a non-zero RC the audit's own output is printed: runner
             # environments differ in what lands in fpath (e.g. systemd/curl
             # populate vendor-completions), and a silent timeout would hide
             # which directory compaudit actually flagged.
             ("# ", "autoload -Uz compaudit; out=$(compaudit 2>&1); r=$?; echo AUDIT-RC-$r; [ $r -eq 0 ] || { echo AUDIT-DETAIL; print -r -- \"$out\"; print -r -- \"FPATH-COUNT-$#fpath\"; }\r"),
             ("AUDIT-RC-0", "autoload -Uz compinit; compinit -d /tmp/.zd >/dev/null 2>&1; r=STRIPPED; [[ ${fpath[(r)/usr/share/zsh/functions/Completion]} == /usr/share/zsh/functions/Completion ]] && r=INTACT; echo FPATH-$r\r"),
             ("FPATH-INTACT", "exit 0\r"),
         ])
    # Hermetic version of the dotfiles flow (local HTTPS fixture, pinned inputs).
    test("zsh-plugins", "init=/bin/sh -- /tests/zsh-plugins.sh", ["setup done", "PLUGIN-LOADED", "git:main ?0", "git:main ?1", "Z-42"],
         initrd="build/rootfs-base.cpio", fixture="https", script=[
             ("PLUGIN-LOADED", "true\r"),
             ("git:main ?0", "touch ~/repo/new\r"),
             ("git:main ?1", "echo Z-$((40+2))\r"),
             ("Z-42", "exit\r"),
         ])
    # chsh (image side of the login-shell goal): binary + PAM stack + setuid bit.
    test("chsh", "init=/bin/sh -- /tests/chsh.sh", ["TEST PASS chsh"],
         initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("locktools", "init=/bin/sh -- /tests/locktools.sh", ["free ok", "held", "busy rc 1", "timeout rc 1", "FLOCK WRITE 0 0 0", "nested shared ok", "nested ex rc 1", "FLOCK WRITE", "0", "TEST PASS locktools"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("acltools", "init=/bin/sh -- /tests/acltools.sh", ["setfacl ok", "enforce ok", "default ok", "copy ok", "TEST PASS acltools"],
         initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("captools", "init=/bin/sh -- /tests/captools.sh", ["getcap ok", "file caps ok", "ambient ok", "securebits ok", "TEST PASS captools"],
         initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    # Stop condition (live): the user's dotfiles under zsh (antigen, oh-my-zsh, powerlevel10k + gitstatusd).
    test("dotfiles", "init=/bin/sh -- /tests/dotfiles.sh", ["install done", "DOTFILES-42", "master"],
         initrd="build/rootfs-base.cpio", timeout=400, live=True, script=[
             ("Installing romkatv/powerlevel10k", "cd ~/.dotfiles\r"),
             ("master", "(( $+functions[prompt_vcs] && GITSTATUS_DAEMON_PID_POWERLEVEL9K > 0 )) && echo DOTFILES-$((40+2))\r"),
             ("DOTFILES-42", "exit\r"),
         ])
    # Phase 2 workloads (extra rootfs).
    X = "build/rootfs-extra.cpio"
    test("workloads", "init=/bin/sh -- /tests/workloads.sh", ["TEST PASS workloads"], initrd=X, needs=X, timeout=120)
    test("avx", "init=/bin/sh -- /tests/avx.sh", ["vector ok", "TEST PASS avx"], initrd=X, needs=X, timeout=180)
    test("workloads", "init=/bin/sh -- /tests/workloads.sh", ["timerfd True", "TEST PASS workloads"], initrd=X, needs=X, timeout=120)
    test("cgroup-tools", "init=/bin/sh -- /tests/cgroup.sh", ["pids ok", "membership ok", "accounting ok", "TEST PASS cgroup-tools"], initrd=X, needs=X, timeout=120)

    test("loopback", "init=/bin/sh -- /tests/loopback.sh", ["py LO-OK", "served-ok", "py6 v6 ::1", "ping ok", "TEST PASS loopback"], initrd=X, needs=X, timeout=120)
    test("events", "init=/bin/sh -- /tests/events.sh", ["asyncio ok", "tail ok", "tar ok", "pidfd ok", "TEST PASS events"], initrd=X, needs=X, timeout=120)
    test("users", "init=/bin/sh -- /tests/users.sh", ["dac ok", "git ok", "cc ok", "python ok", "TEST PASS users"], initrd=X, needs=X, timeout=180)
    test("ns-tools", "init=/bin/sh -- /tests/ns.sh", ["unshare ok", "nsenter ok", "sched ok", "userns ok", "pidns ok", "netns ok", "ip ok", "timens ok", "TEST PASS ns-tools"], initrd=X, needs=X, timeout=120)
    test("tools", "init=/bin/sh -- /tests/tools.sh", ["files ok", "kernel ok", "procs ok", "net ok", "TEST PASS tools"], initrd=X, needs=X, timeout=120)
    # Virtual terminals on the VGA text screen, typed on the PS/2 keyboard.
    test("vt", "console=tty0 console=ttyS0 init=/bin/sh -- /tests/vt.sh",
         ["escapes ok", "vim ok", "typed ok", "ctrl-c ok", "switch ok", "TEST PASS vt"], initrd=X, needs=X, timeout=90,
         script=[("vt ready", ("keys", "echo kb$((6*7))\n")),
                 ("typed ok", ("keys", "sleep 31\n")),
                 ("sleeping", ("keys", "<ctrl-c>")),
                 ("interrupted", ("keys", "echo int$?\n")),
                 ("ctrl-c ok", ("keys", "<alt-f2>"))])
    test("sysfs", "init=/bin/sh -- /tests/sysfs.sh", ["cpu ok", "block ok", "net ok", "TEST PASS sysfs"], initrd=X, needs=X, timeout=120, disks=[(64, "mkfs.ext3 -q -F $IMG", None)])
    # Skipped where the host has no gdb to put in the rootfs.
    test("gdb", "init=/bin/sh -- /tests/gdb.sh", ["breakpoints ok", "stepping ok", "watchpoints ok", "threads ok", "attach ok", "core ok", "TEST PASS gdb"], initrd=X, needs="/usr/bin/gdb", timeout=300)
    test("sshd", "init=/bin/sh -- /tests/sshd.sh", ["ssh ok", "pty ok", "scp ok", "TEST PASS sshd"], initrd=X, needs="/usr/sbin/sshd", timeout=180)
    test("mountcli", "init=/bin/sh -- /tests/mountcli.sh", ["fsmount ok", "bind ok", "move ok", "remount ok", "TEST PASS mountcli"], initrd=X, needs=X, timeout=120)
    test("container", "init=/bin/sh -- /tests/container.sh", ["pivot_root ok", "move ok", "TEST PASS container"], initrd=X, needs=X, timeout=120)
    test("clocktools", "init=/bin/sh -- /tests/clock.sh", ["date ok", "hwclock ok", "python ok", "TEST PASS clocktools"], initrd=X, needs=X, timeout=120)
    test("ipc", "init=/bin/sh -- /tests/ipc.sh", ["ipcs ok", "ipcrm ok", "python shm ok", "mqueue ok", "TEST PASS ipc"], initrd=X, needs=X, timeout=120)
    # ext2/3 on virtio-blk; the host checks every image with e2fsck afterwards.
    B = "build/rootfs-base.cpio"
    FSCK = "e2fsck -fn $IMG"
    def ext(name, mode, prep, size=256, ty="ext3", check=FSCK, boots=1):
        test(name, "init=/bin/sh -- /tests/ext.sh %s %s" % (mode, ty), ["TEST PASS ext-" + mode],
             initrd=B, timeout=180, disks=[(size, prep, check)], boots=boots)
    XA = " && debugfs -R 'ea_get -V /xattr-keep user.keep' $IMG 2>/dev/null | grep -qx persisted"
    # The ACL ext.sh sets, as ext4_acl on disk (u:nobody:r on a 600 file).
    XA += (" && debugfs -R 'ea_list /persist/aclf' $IMG 2>/dev/null | grep -q"
           " '01 00 00 00 01 00 06 00 02 00 04 00 fe ff 00 00 04 00 00 00 10 00 04 00 20 00 00 00'")
    ext("ext3", "basic", "mkfs.ext3 -q -F $IMG", boots=2,
        check=FSCK + " && debugfs -R 'cat /persist/small' $IMG 2>/dev/null | grep -qx again" + XA)
    ext("ext2-1k", "basic", "mkfs.ext2 -q -F -b 1024 $IMG", ty="ext2", boots=2, check=FSCK + XA)
    POP = ("d=$(mktemp -d) && mkdir $d/bigdir && for i in $(seq 0 2999); do echo $i > $d/bigdir/f$i; done"
           " && seq 1 500000 > $d/big && cp /bin/ls $d/ls && (cd $d && md5sum big ls bigdir/f7 > sums)"
           " && echo acl > $d/aclf && chmod 600 $d/aclf && setfacl -m u:65534:r $d/aclf")
    HX = (" && echo hi > $d/hx.src && debugfs -w -R \"write $d/hx.src hx\" $IMG"
          " && debugfs -w -R 'ea_set /hx user.inode small' $IMG"
          " && python3 -c \"print('B'*300, end='')\" > $d/v && debugfs -w -R \"ea_set -f $d/v /hx user.blockattr\" $IMG"
          " && debugfs -w -R \"write $d/hx.src hx2\" $IMG && debugfs -w -R 'ea_set /hx2 user.inode2 small2' $IMG")
    ext("ext3-host", "host", POP + " && mkfs.ext3 -q -F -d $d $IMG" + HX + " && rm -rf $d",
        check=FSCK + " && [ $(debugfs -R 'ls /bigdir' $IMG 2>/dev/null | grep -o 'new[0-9]*' | wc -l) = 500 ]"
        " && debugfs -R 'ea_get -V /hx user.added' $IMG 2>/dev/null | grep -qx lynux"
        " && ! debugfs -R 'ea_get /hx user.inode' $IMG 2>/dev/null | grep -q small"
        " && [ $(debugfs -R 'ea_get -V /hx user.blockattr' $IMG 2>/dev/null | wc -c) -ge 300 ]"
        " && debugfs -R 'ea_get -V /hx2 user.inode2' $IMG 2>/dev/null | grep -qx small2")
    ext("ext3-journal", "journal",
        "mkfs.ext3 -q -F $IMG && d=$(mktemp -d) && echo original-content > $d/o"
        " && debugfs -w -R \"write $d/o victim\" $IMG && b=$(debugfs -R 'bmap victim 0' $IMG)"
        " && printf 'replayed-content\\n' > $d/n && truncate -s 4096 $d/n"
        " && printf 'jo\\njw -b %s %s\\njc\\n' $b $d/n | debugfs -w -f - $IMG && rm -rf $d"
        " && dumpe2fs -h $IMG | grep -q needs_recovery", size=64)
    ext("ext3-mkfs", "mkfs", None)
    ext("ext4-ro", "ext4ro", POP + " && mkfs.ext4 -q -F -O bigalloc -d $d $IMG && rm -rf $d", ty="ext4")
    # ext4 read-write: default features (extents, 64bit, flex_bg, metadata_csum).
    E4 = FSCK + " && debugfs -R 'cat /persist/small' $IMG 2>/dev/null | grep -qx again" + XA
    ext("ext4", "basic", "mkfs.ext4 -q -F $IMG", ty="ext4", boots=2, check=E4)
    ext("ext4-1k", "basic", "mkfs.ext4 -q -F -b 1024 $IMG", ty="ext4", boots=2, check=E4)
    ext("ext4-edge", "ext4edge",
        "mkfs.ext4 -q -F $IMG && d=$(mktemp -d) && head -c 4096 /dev/zero | tr '\\0' A > $d/a"
        " && debugfs -w -R \"write $d/a pre\" $IMG && debugfs -w -R 'fallocate /pre 1 1' $IMG && rm -rf $d",
        size=64, ty="ext4", boots=2,
        check=FSCK + " && ! debugfs -R 'ex /pre' $IMG 2>/dev/null | grep -q Uninit")
    # I/O errors injected mid-operation leave the image inconsistent: no fsck.
    ext("ext4-fail", "ext4fail", "mkfs.ext4 -q -F $IMG", size=16, ty="ext4", check="true")
    ext("ext4-host", "host", POP + " && mkfs.ext4 -q -F -d $d $IMG" + HX + " && rm -rf $d", ty="ext4",
        check=FSCK + " && [ $(debugfs -R 'ls /bigdir' $IMG 2>/dev/null | grep -o 'new[0-9]*' | wc -l) = 500 ]"
        " && debugfs -R 'ea_get -V /hx user.added' $IMG 2>/dev/null | grep -qx lynux")

    # The server image (tools/mkserver.sh) on ext4: its init, sshd, and
    # development work over SSH as the dev user. Where the host has a Rust
    # toolchain (as in CI), the image also carries one plus the Lynux source
    # with vendored crates, and the check builds Lynux inside the VM.
    RUST = bool(shutil.which("rustup"))
    test("server", "root=/dev/vda init=/sbin/lynux-init",
         ["lynux server ready", "ssh dev ok", "chsh dev ok", "node ok", "git ok"] +
         (["rust build ok"] if RUST else []) + ["TEST PASS server"],
         timeout=600, needs=X,
         disks=[(6144, "CLAUDE=none HOOKS=tests/server KEYS=/dev/null tools/mkserver.sh $IMG", FSCK)])
    # The same with the host's Claude Code, run against a mock API.
    test("server-claude", "root=/dev/vda init=/sbin/lynux-init",
         ["lynux server ready", "ssh dev ok", "chsh dev ok"] + (["rust build ok"] if RUST else []) +
         ["claude ok", "claude tui ok", "TEST PASS server"],
         timeout=600, needs=shutil.which("claude") or "/nonexistent/claude", fixture="anthropic",
         disks=[(6144, "HOOKS=tests/server KEYS=/dev/null tools/mkserver.sh $IMG", FSCK)])
    # Partitions: a GPT disk made on the host (vda2: ext4 at sector 67584),
    # and a blank one partitioned in the guest (MBR, logical, BLKRRPART).
    GPT = ("printf 'label: gpt\\nstart=2048,size=65536\\nstart=67584,size=131072\\n' | sfdisk -q $IMG"
           " && d=$(mktemp -d) && echo on-vda2 > $d/marker"
           " && mkfs.ext4 -q -F -E offset=34603008 -d $d $IMG 65536; r=$?; rm -rf $d; exit $r")
    test("parts", "init=/bin/sh -- /tests/parts.sh", ["gpt ok", "mbr ok", "TEST PASS parts"],
         initrd=X, needs=X, timeout=120, disks=[(128, GPT, None), (64, None, None)])
    # Root filesystem on a GPT partition.
    test("partroot", "root=/dev/vda2 init=/bin/sh -- /tests/parts.sh root", ["TEST PASS partroot"],
         timeout=120, needs=B,
         disks=[(512, "printf 'label: gpt\\nstart=2048,size=65536\\nstart=67584\\n' | sfdisk -q $IMG"
                      " && mkfs.ext4 -q -F -E offset=34603008 -d build/rootfs-base $IMG 480000", None)])
    # Root filesystem on ext3 (image built from the base rootfs), two boots.
    test("diskroot", "root=/dev/vda init=/bin/sh -- /tests/diskroot.sh", ["TEST PASS diskroot"],
         timeout=120, needs=B, boots=2,
         disks=[(512, "mkfs.ext3 -q -F -d build/rootfs-base $IMG",
                 FSCK + " && debugfs -R 'cat /root/marker' $IMG 2>/dev/null | tr '\\n' ' ' | grep -qx 'boot1 boot2 '")])
    test("unix-py", "init=/bin/sh -- /tests/unix-py.sh", ["mp forkserver ok", "py-unix ok", "TEST PASS unix-py"],
         initrd=X, needs=X, timeout=120)
    test("pty-tools", "init=/bin/sh -- /tests/pty.sh", ["script ok", "python pty ok", "tmux ok", "TEST PASS pty-tools"],
         initrd=X, needs=X, timeout=120)
    test("strace", "init=/bin/sh -- /tests/strace.sh", ["TEST PASS strace"], initrd=X, needs=X, timeout=120)
    test("proctools", "init=/bin/sh -- /tests/proctools.sh", ["TEST PASS proctools"], initrd=X, needs=X, timeout=120)
    test("fullscreen", "init=/bin/sh -- /tests/fullscreen.sh", ["vim ok", "nano ok", "less ok", "htop ok", "TEST PASS fullscreen"],
         initrd=X, needs=X, timeout=120)
    test("devflow", "init=/bin/sh -- /tests/devflow.sh", ["git+make ok", "python unittest ok", "TEST PASS devflow"],
         initrd=X, needs=X, timeout=240, disks=[(256, "mkfs.ext4 -q -F $IMG", FSCK)])
