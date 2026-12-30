# Lynux roadmap

Goal: Linux ABI parity and no open pull requests. The development server runs unmodified distro `zsh` with the [dotfiles](https://github.com/Lyncredible/dotfiles)
(including `git clone` over HTTPS) on Lynux under QEMU/KVM.

Status: `[ ]` todo, `[~]` in progress, `[x]` done. Details live in `docs/tasks/`.

| # | Task | Status |
|---|------|--------|
| 01 | [Boot & serial](tasks/01-boot.md) | [x] |
| 02 | [Memory management](tasks/02-memory.md) | [x] |
| 03 | [Interrupts & timer](tasks/03-interrupts.md) | [x] |
| 04 | [User mode & syscalls](tasks/04-usermode.md) | [x] |
| 05 | [VFS, tmpfs, initramfs](tasks/05-vfs.md) and [directory ABI (49)](tasks/49-dirents.md) | [x] |
| 06 | [Processes: fork/exec/wait, signals, pipes](tasks/06-processes.md) | [x] |
| 07 | [Dynamic linking (glibc)](tasks/07-dynamic.md) | [x] |
| 08 | [TTY & job control](tasks/08-tty.md) | [x] |
| 09 | [Threads & futex](tasks/09-threads.md) and [non-PI robust mutexes (50)](tasks/50-robust.md) | [x] |
| 10 | [Networking: virtio-net, TCP/UDP, DNS](tasks/10-network.md) | [x] |
| 11 | [HTTPS: git clone, curl](tasks/11-https.md) | [x] |
| 12 | [Dotfiles end-to-end](tasks/12-dotfiles.md) | [x] |

## Phase 2: close gaps with Linux

Verified by terminal workloads from `rootfs/extra.txt` (python3, gcc/make, vim, tmux, strace, ...).

| # | Task | Status |
|---|------|--------|
| 13 | [Loopback networking, TCP servers](tasks/13-loopback.md) | [x] |
| 14 | [Named AF_UNIX sockets, SCM_RIGHTS](tasks/14-unix-sockets.md) | [x] |
| 102 | [Socket control messages](tasks/102-control-messages.md) | [~] |
| 15 | [Pseudo-terminals (/dev/ptmx, /dev/pts)](tasks/15-pty.md) | [x] |
| 16 | [ptrace (strace)](tasks/16-ptrace.md) | [x] |
| 17 | [Accounting & /proc accuracy (top, ps)](tasks/17-accounting.md) | [x] |
| 18 | [Misc: xattr, IPv6 loopback](tasks/18-misc.md) and [xattrat (51)](tasks/51-xattrat.md) | [x] |
| 19 | [Workload suite](tasks/19-workloads.md) | [x] |
| 20 | [Block devices + ext2/ext3 filesystem](tasks/20-ext.md) | [x] |
| 21 | [Event APIs: epoll, inotify, openat2, pidfd](tasks/21-events.md) and [waitid (52)](tasks/52-waitid.md) | [x] |
| 22 | [File permissions, capabilities](tasks/22-perms.md) | [x] |
| 23 | [Namespaces, scheduling policy and dispatch](tasks/23-namespaces.md) | [~] |
| 24 | [Everyday tools: dmesg, vmstat, archivers](tasks/24-tools.md) | [~] |
| 25 | [Minimal sysfs (lscpu, lsblk)](tasks/25-sysfs.md) | [~] |
| 26 | [Debugging: gdb](tasks/26-debugging.md) | [x] |
| 27 | [System V IPC](tasks/27-sysvipc.md) | [x] |

| 28 | [Core dumps](tasks/28-coredump.md) | [x] |
| 29 | [XSAVE state and core layout (AVX)](tasks/29-xsave.md) | [x] |
| 30 | [cgroup v2](tasks/30-cgroup.md) | [x] |
| 31 | [Missing everyday syscalls](tasks/31-syscalls.md) | [x] |
| 32 | [Queued signals with siginfo](tasks/32-siginfo.md) | [x] |
| 33 | [seccomp](tasks/33-seccomp.md) | [x] |
| 34 | [POSIX message queues](tasks/34-mqueue.md) | [x] |
| 35 | [pivot_root and mount moves](tasks/35-pivot.md) | [x] |
| 36 | [Setting the clock, RTC](tasks/36-clock.md) | [x] |
| 37 | [OpenSSH server](tasks/37-sshd.md) | [x] |
| 38 | [OOM killer](tasks/38-oom.md) | [x] |
| 39 | [New mount API; read-only mounts](tasks/39-mountapi.md) | [x] |
| 40 | [Multiprocessor (SMP)](tasks/40-smp.md) | [x] |
| 41 | [Server image](tasks/41-server.md) | [x] |
| 42 | [RAM above 4 GiB](tasks/42-highmem.md) | [x] |
| 43 | [Disk partitions](tasks/43-partitions.md) | [x] |
| 44 | [Virtual terminals and keyboard](tasks/44-vt.md) | [x] |
| 45 | [Build Lynux in the VM](tasks/45-rust-vm.md) | [x] |
| 46 | [Non-root zsh process substitution over SSH](tasks/46-zsh-pipes.md) | [x] |

## Linux ABI parity

The completion criterion is parity with standard Linux across the ABI and zero open PRs.
The SSH development workflow is one regression target. Unchecked interfaces remain open.

| # | Task | Status |
|---|------|--------|
| 47 | [Set-ID exec and chsh](tasks/47-setid.md) | [x] |
| 48 | [Linux ABI comparison](tasks/48-abi.md) | [~] |
| 53 | [Regular file range copies](tasks/53-copy-range.md) | [x] |
| 54 | [File advice and synchronization on disks and pseudo-filesystems](tasks/54-file-advice.md) | [x] |
| 55 | [Pipe transfers: tee, splice, vmsplice](tasks/55-pipe-transfers.md) | [~] |
| 56 | [Process object comparison: kcmp](tasks/56-kcmp.md) | [x] |
| 57 | [Futex ABI: validation, requeue, PI, futex2](tasks/57-futex.md) | [x] |
| 58 | [Remaining small syscalls](tasks/58-small-syscalls.md) | [x] |
| 59 | [NUMA memory policy](tasks/59-mempolicy.md) | [x] |
| 60 | [Memory sealing and protection keys](tasks/60-mseal.md) | [x] |
| 61 | [/proc/pid/maps and address space layout](tasks/61-proc-maps.md) | [~] |
| 62 | [x86-64 I/O port permissions: ioperm, iopl](tasks/62-ioperm.md) | [x] |
| 63 | [Linux asynchronous I/O (AIO)](tasks/63-aio.md) | [x] |
| 64 | [Process and secret memory syscalls](tasks/64-mm-syscalls.md) | [x] |
| 65 | [System administration syscalls](tasks/65-sysadmin.md) | [x] |
| 66 | [Restartable sequences (rseq)](tasks/66-rseq.md) | [x] |
| 71 | [Extended mount/file/namespace and quota syscalls](tasks/71-fs-ns-quota.md) | [x] |
| 69 | [Mount inspection: statmount and listmount](tasks/69-statmount.md) | [x] |
| 68 | [Userspace page fault handling (userfaultfd)](tasks/68-userfaultfd.md) | [x] |
| 67 | [Linux keyrings: add_key, request_key, keyctl](tasks/67-keyrings.md) | [x] |
| 70 | [Filesystem event notification (fanotify)](tasks/70-fanotify.md) | [x] |
| 72 | [x86-64 Local Descriptor Table (modify_ldt)](tasks/72-modify-ldt.md) | [x] |
| 73 | [File handles: name_to_handle_at, open_by_handle_at](tasks/73-file-handles.md) | [x] |
| 74 | [Performance events: perf_event_open](tasks/74-perf-events.md) | [~] |
| 75 | [Landlock](tasks/75-landlock.md) | [x] |
| 76 | [/proc/PID/fdinfo, statx mount fields, open flags](tasks/76-fdinfo.md) | [x] |
| 77 | [Per-thread /proc, status/stat/statm/limits parity](tasks/77-proc-threads.md) | [x] |
| 78 | [More /proc/PID entries: sched, attr, loginuid, timers, timerslack, ...](tasks/78-proc-entries.md) | [~] |
| 79 | [prctl parity](tasks/79-prctl.md) | [x] |
| 80 | [VMA flags (mlock, madvise) and merging](tasks/80-vma-flags.md) | [x] |
| 81 | [Anonymous VMA names (PR_SET_VMA)](tasks/81-vma-names.md) | [x] |
| 82 | [File capabilities, ambient capabilities, securebits](tasks/82-file-caps.md) | [x] |
| 83 | [POSIX ACLs, O_TMPFILE](tasks/83-acl.md) | [x] |
| 84 | [Advisory file locks: flock, POSIX ranges, OFD, /proc/locks](tasks/84-file-locks.md) | [x] |
| 85 | [memfd seals, fallocate modes, /proc/sys/vm](tasks/85-memfd-seals.md) | [x] |
| 86 | [Signal-driven I/O (O_ASYNC, F_SETOWN/F_SETSIG), fcntl queries, RW hints](tasks/86-sigio.md) | [x] |
| 87 | [File leases (F_SETLEASE), dnotify (F_NOTIFY)](tasks/87-leases.md) | [x] |
| 88 | [/proc/PID/pagemap, clear_refs, map_files; zero page, soft-dirty](tasks/88-pagemap.md) | [x] |
| 89 | [Directory listing order (getdents)](tasks/89-dirorder.md) | [x] |
| 90 | [Address-space layout: mmap base, [vvar]/[vdso], [vsyscall], ASLR](tasks/90-layout.md) | [x] |
| 91 | [io_uring](tasks/91-io-uring.md) | [x] |
| 92 | [Classic BPF socket filters](tasks/92-sockfilter.md) | [x] |
| 93 | [AF_PACKET sockets](tasks/93-packet.md) | [x] |
| 94 | [Raw IP sockets](tasks/94-rawip.md) | [x] |
| 95 | [TPACKET rings, SIOCETHTOOL; tcpdump](tasks/95-tpacket.md) | [x] |
| 96 | [bpf(2): maps and socket-filter programs](tasks/96-bpf.md) | [~] |
| 97 | [Syscall restart after interruption](tasks/97-restart.md) | [x] |
| 98 | [User-mode vDSO](tasks/98-vdso-user.md) | [x] |
| 100 | [Inet socket options](tasks/100-sockopts.md) | [~] |
| 99 | [IP fragmentation; lo MTU 65536](tasks/99-ipfrag.md) | [~] |
| 101 | [Socket timeouts](tasks/101-socket-timeouts.md) | [~] |
| 103 | [IPv4 multicast on UDP sockets](tasks/103-multicast.md) | [~] |
| 104 | [tmpfs size and inode limits](tasks/104-tmpfs-limits.md) | [~] |
| 105 | [Account tools (shadow-utils, PAM)](tasks/105-account-tools.md) | [~] |
| 106 | [proc mount options: hidepid=, gid=, subset=pid](tasks/106-proc-options.md) | [~] |
| 107 | [Syscalls with bad arguments fail as Linux](tasks/107-bad-args.md) | [~] |
| 108 | [CPU-time timers](tasks/108-cpu-timers.md) | [~] |
| 116 | [Access times and per-mount flags](tasks/116-atime-mount-flags.md) | [~] |
| 109 | [/proc/sys as Linux lays it out](tasks/109-sysctl.md) | [~] |
| 110 | [Process tools as on Linux](tasks/110-proc-tools.md) | [~] |
| 112 | [/proc file layouts as Linux 7.0](tasks/112-proc-files.md) | [~] |
| 111 | [Namespace ids as Linux 7.0](tasks/111-ns-ids.md) | [~] |
| 113 | [ramfs](tasks/113-ramfs.md) | [x] |
| 115 | [Generic file ioctls, inode flags, statfs types](tasks/115-file-attrs.md) | [~] |
| 114 | [Option and ioctl sweeps against Linux](tasks/114-sweeps.md) | [~] |
