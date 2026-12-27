//! System call entry and dispatch (x86_64 Linux ABI).
pub mod fileioctl;
pub mod fs;
pub mod futex;
pub mod mempolicy;
pub mod misc;
pub mod mm;
pub mod mount;
pub mod mountapi;
pub mod net;
pub mod prctl;
pub mod proc;
pub mod rseq;
pub mod sig;
pub mod time;
pub mod xattr;

use crate::arch::{TrapFrame, gdt, msr};
use crate::errno::*;

/// TrapFrame.vector value marking a syscall (orig rax kept in `error`).
pub const SYSCALL_VECTOR: u64 = 0x100;

core::arch::global_asm!(
    r#"
.section .text
.global syscall_entry
syscall_entry:
    swapgs
    mov %rsp, %gs:0
    mov %gs:8, %rsp
    pushq $0x2b
    pushq %gs:0
    push %r11
    pushq $0x33
    push %rcx
    push %rax
    pushq $0x100
    push %rax
    push %rbx
    push %rcx
    push %rdx
    push %rsi
    push %rdi
    push %rbp
    push %r8
    push %r9
    push %r10
    push %r11
    push %r12
    push %r13
    push %r14
    push %r15
    cld
    mov %rsp, %rdi
    call syscall_handler
    jmp trap_return
"#,
    options(att_syntax)
);

unsafe extern "C" {
    fn syscall_entry();
}

pub fn init() {
    msr::wrmsr(msr::LSTAR, syscall_entry as *const () as u64);
    // sysret base 0x23 (user CS = 0x33, SS = 0x2b); syscall CS = 0x10.
    msr::wrmsr(
        msr::STAR,
        ((gdt::USER_CS32 as u64) << 48) | ((gdt::KERNEL_CS as u64) << 32),
    );
    msr::wrmsr(msr::FMASK, 0x4_7700); // IF, TF, DF, AC, NT
}

static TRACE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn tracing() -> bool {
    TRACE.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn set_trace(on: bool) {
    TRACE.store(on, core::sync::atomic::Ordering::Relaxed);
}

#[unsafe(no_mangle)]
extern "C" fn syscall_handler(tf: &mut TrapFrame) {
    crate::arch::enable_interrupts();
    crate::fs::live::syscall_entry(crate::task::current());
    let mut nr = tf.rax;
    // Syscall user dispatch comes first: a diverted syscall runs nothing,
    // is not traced, and returns with rax holding its number.
    if prctl::user_dispatch(tf, nr) {
        crate::return_to_user(tf);
        return;
    }
    let mut a = [tf.rdi, tf.rsi, tf.rdx, tf.r10, tf.r8, tf.r9];
    let ptraced = crate::task::ptrace::tracing_syscalls();
    if ptraced {
        // Syscall-entry stop: the tracer may rewrite the number and arguments.
        tf.error = nr;
        tf.rax = (-(ENOSYS.0 as i64)) as u64;
        crate::task::ptrace::syscall_stop(tf, true);
        nr = tf.error;
        a = [tf.rdi, tf.rsi, tf.rdx, tf.r10, tf.r8, tf.r9];
    }
    crate::task::current()
        .sysno
        .store(nr.wrapping_add(1), core::sync::atomic::Ordering::Relaxed);
    let r = if ptraced && nr == u64::MAX {
        Ok(tf.rax) // skipped by the tracer
    } else {
        match crate::seccomp::check_syscall(tf, &mut nr, &mut a) {
            crate::seccomp::Verdict::Run => dispatch(tf, nr, a),
            crate::seccomp::Verdict::Skip(v) => Ok(v),
        }
    };
    let v = match r {
        Ok(v) => v,
        Err(e) => (-(e.0 as i64)) as u64,
    };
    if TRACE.load(core::sync::atomic::Ordering::Relaxed) {
        let t = crate::task::current();
        crate::kprintln!(
            "[{}] {}#{}({:#x}, {:#x}, {:#x}, {:#x}) = {:#x}",
            t.tid(),
            name(nr),
            nr,
            a[0],
            a[1],
            a[2],
            a[3],
            v
        );
    }
    // rt_sigreturn/execve rewrite the whole frame.
    if !(nr == 15 || (nr == 59 || nr == 322) && r.is_ok()) {
        tf.rax = v;
    }
    if crate::task::ptrace::tracing_syscalls() {
        // Syscall-exit stop (reporting the syscall even if exec reset the frame).
        let (vec, orig) = (tf.vector, tf.error);
        tf.vector = SYSCALL_VECTOR;
        tf.error = nr;
        crate::task::ptrace::syscall_stop(tf, false);
        if vec != SYSCALL_VECTOR {
            tf.vector = vec;
            tf.error = orig;
        }
    } else {
        crate::task::ptrace::syscall_step(tf);
    }
    crate::return_to_user(tf);
}

fn name(nr: u64) -> &'static str {
    match nr {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        4 => "stat",
        5 => "fstat",
        9 => "mmap",
        12 => "brk",
        16 => "ioctl",
        56 => "clone",
        59 => "execve",
        61 => "wait4",
        257 => "openat",
        262 => "newfstatat",
        _ => "sys",
    }
}

/// A legacy vsyscall entry, emulated (Linux's emulate_vsyscall): the
/// system call it stands for.
pub fn vsyscall(tf: &mut TrapFrame, nr: u64) -> KResult<u64> {
    dispatch(tf, nr, [tf.rdi, tf.rsi, tf.rdx, 0, 0, 0])
}

fn dispatch(tf: &mut TrapFrame, nr: u64, a: [u64; 6]) -> KResult<u64> {
    use fs::*;
    let i = |x: u64| x as i32;
    match nr {
        0 => sys_read(i(a[0]), a[1], a[2]),
        1 => sys_write(i(a[0]), a[1], a[2]),
        2 => sys_openat(AT_FDCWD, a[0], a[1] as u32, a[2] as u32),
        3 => sys_close(i(a[0])),
        4 => sys_fstatat(AT_FDCWD, a[0], a[1], 0),
        5 => sys_fstat(i(a[0]), a[1]),
        6 => sys_fstatat(AT_FDCWD, a[0], a[1], AT_SYMLINK_NOFOLLOW),
        7 => sys_poll(a[0], a[1], a[2] as i32 as i64),
        8 => sys_lseek(i(a[0]), a[1] as i64, a[2] as u32),
        9 => mm::sys_mmap(a[0], a[1], a[2] as u32, a[3] as u32, i(a[4]), a[5]),
        10 => mm::sys_mprotect(a[0], a[1], a[2] as u32),
        11 => mm::sys_munmap(a[0], a[1]),
        12 => mm::sys_brk(a[0]),
        13 => sig::sys_rt_sigaction(a[0] as u32, a[1], a[2], a[3]),
        14 => sig::sys_rt_sigprocmask(a[0] as u32, a[1], a[2], a[3]),
        15 => sig::sys_rt_sigreturn(tf),
        16 => sys_ioctl(i(a[0]), a[1] as u32, a[2]),
        17 => sys_pread(i(a[0]), a[1], a[2], a[3] as i64),
        18 => sys_pwrite(i(a[0]), a[1], a[2], a[3] as i64),
        19 => sys_readv(i(a[0]), a[1], a[2], None),
        20 => sys_writev(i(a[0]), a[1], a[2], None),
        21 => sys_faccessat(AT_FDCWD, a[0], a[1] as u32, 0),
        22 => sys_pipe2(a[0], 0),
        142 => misc::sys_sched_set(a[0] as u32, None, a[1]),
        // A negative policy is EINVAL before anything else.
        144 if (a[1] as i32) < 0 => Err(EINVAL),
        144 => misc::sys_sched_set(a[0] as u32, Some(a[1] as u32), a[2]),
        143 => misc::sys_sched_getparam(a[0] as u32, a[1]),
        145 => misc::sys_sched_getscheduler(a[0] as u32),
        146 => misc::sys_sched_prio_limit(a[0] as u32, true),
        147 => misc::sys_sched_prio_limit(a[0] as u32, false),
        148 => misc::sys_sched_rr_get_interval(a[0] as u32, a[1]),
        140 => misc::sys_getpriority(a[0] as u32, a[1] as u32),
        141 => misc::sys_setpriority(a[0] as u32, a[1] as u32, a[2] as i32),
        41 => net::sys_socket(a[0] as u32, a[1] as u32, a[2] as u32),
        42 => net::sys_connect(i(a[0]), a[1], a[2] as u32),
        43 => net::sys_accept4(i(a[0]), a[1], a[2], 0),
        44 => net::sys_sendto(i(a[0]), a[1], a[2], a[3] as u32, a[4], a[5] as u32),
        45 => net::sys_recvfrom(i(a[0]), a[1], a[2], a[3] as u32, a[4], a[5]),
        46 => net::sys_sendmsg(i(a[0]), a[1], a[2] as u32),
        47 => net::sys_recvmsg(i(a[0]), a[1], a[2] as u32),
        48 => net::sys_shutdown(i(a[0]), a[1] as u32),
        49 => net::sys_bind(i(a[0]), a[1], a[2] as u32),
        50 => net::sys_listen(i(a[0]), a[1] as i32),
        51 => net::sys_getsockname(i(a[0]), a[1], a[2]),
        52 => net::sys_getpeername(i(a[0]), a[1], a[2]),
        53 => net::sys_socketpair(a[0] as u32, a[1] as u32, a[2] as u32, a[3]),
        54 => net::sys_setsockopt(i(a[0]), a[1] as i32, a[2] as i32, a[3], a[4] as u32),
        55 => net::sys_getsockopt(i(a[0]), a[1] as i32, a[2] as i32, a[3], a[4]),
        288 => net::sys_accept4(i(a[0]), a[1], a[2], a[3] as u32),
        299 => net::sys_recvmmsg(i(a[0]), a[1], a[2] as u32, a[3] as u32, a[4]),
        307 => net::sys_sendmmsg(i(a[0]), a[1], a[2] as u32, a[3] as u32),
        23 => sys_select(i(a[0]), a[1], a[2], a[3], a[4], false),
        24 => {
            crate::task::yield_now();
            Ok(0)
        }
        25 => mm::sys_mremap(a[0], a[1], a[2], a[3] as u32, a[4]),
        26 => mm::sys_msync(a[0], a[1], i(a[2])),
        162 => mount::sys_sync(),
        306 => mount::sys_syncfs(i(a[0])),
        // xattrs (not stored yet): no attributes exist, setting is unsupported.
        463..=466 => xattr::sys_xattrat(nr, a),
        188..=199 => {
            use xattr::Target::*;
            let t = match nr {
                188 | 191 | 194 | 197 => Path(a[0], true),
                189 | 192 | 195 | 198 => Path(a[0], false),
                _ => Fd(a[0] as i32),
            };
            match nr {
                188..=190 => xattr::sys_setxattr(t, a[1], a[2], a[3], a[4] as u32),
                191..=193 => xattr::sys_getxattr(t, a[1], a[2], a[3]),
                194..=196 => xattr::sys_listxattr(t, a[1], a[2]),
                _ => xattr::sys_removexattr(t, a[1]),
            }
        }
        74 | 75 => mount::sys_fsync(a[0] as i32), // fsync, fdatasync
        169 => mount::sys_reboot(a[0] as u32, a[1] as u32, a[2] as u32),
        165 => mount::sys_mount(a[0], a[1], a[2], a[3], a[4]),
        166 => mount::sys_umount2(a[0], a[1] as u32),
        27 => mm::sys_mincore(a[0], a[1], a[2]),
        28 => mm::sys_madvise(a[0], a[1], a[2] as u32),
        32 => sys_dup(i(a[0])),
        33 => sys_dup3(i(a[0]), i(a[1]), 0, true),
        34 => sig::sys_pause(),
        35 => time::sys_nanosleep(a[0], a[1]),
        36 => time::sys_getitimer(i(a[0]), a[1]),
        37 => time::sys_alarm(a[0] as u32),
        38 => time::sys_setitimer(i(a[0]), a[1], a[2]),
        39 => Ok(crate::pidns::vnr(crate::task::current().pid()) as u64),
        40 => sys_sendfile(i(a[0]), i(a[1]), a[2], a[3]),
        56 => proc::sys_clone(tf, a[0], a[1], a[2], a[3], a[4]),
        57 => proc::sys_clone(tf, 17, 0, 0, 0, 0),
        58 => proc::sys_clone(tf, 0x4111, 0, 0, 0, 0),
        59 => proc::sys_execve(tf, AT_FDCWD, a[0], a[1], a[2], 0),
        60 => proc::sys_exit(i(a[0])),
        61 => proc::sys_wait4(i(a[0]), a[1], i(a[2]), a[3]),
        62 => sig::sys_kill(i(a[0]), a[1] as u32),
        129 => sig::sys_sigqueueinfo(i(a[0]), None, a[1] as u32, a[2]),
        297 => sig::sys_sigqueueinfo(i(a[0]), Some(i(a[1])), a[2] as u32, a[3]),
        298 => crate::perf::sys_perf_event_open(a[0], i(a[1]), i(a[2]), i(a[3]), a[4]),
        63 => misc::sys_uname(a[0]),
        170 | 171 => misc::sys_setname(a[0], a[1], nr == 171),
        272 => proc::sys_unshare(a[0]),
        314 => misc::sys_sched_setattr(a[0] as u32, a[1], a[2] as u32),
        315 => misc::sys_sched_getattr(a[0] as u32, a[1], a[2] as u32, a[3] as u32),
        251 => misc::sys_ioprio_set(a[0] as u32, a[1] as u32, a[2] as u32),
        252 => misc::sys_ioprio_get(a[0] as u32, a[1] as u32),
        308 => proc::sys_setns(i(a[0]), a[1]),
        72 => sys_fcntl(i(a[0]), i(a[1]), a[2]),
        73 => sys_flock(i(a[0]), i(a[1])),
        76 => sys_truncate(a[0], a[1] as i64),
        77 => sys_ftruncate(i(a[0]), a[1] as i64),
        78 => sys_getdents(i(a[0]), a[1], a[2] as u32, true),
        79 => sys_getcwd(a[0], a[1]),
        80 => sys_chdir(a[0]),
        81 => sys_fchdir(i(a[0])),
        82 => sys_renameat2(AT_FDCWD, a[0], AT_FDCWD, a[1], 0),
        83 => sys_mkdirat(AT_FDCWD, a[0], a[1] as u32),
        84 => sys_unlinkat(AT_FDCWD, a[0], AT_REMOVEDIR),
        85 => sys_openat(AT_FDCWD, a[0], 0o1101, a[1] as u32),
        86 => sys_linkat(AT_FDCWD, a[0], AT_FDCWD, a[1], 0),
        87 => sys_unlinkat(AT_FDCWD, a[0], 0),
        88 => sys_symlinkat(a[0], AT_FDCWD, a[1]),
        89 => sys_readlinkat(AT_FDCWD, a[0], a[1], a[2]),
        90 => sys_fchmodat(AT_FDCWD, a[0], a[1] as u32, 0),
        91 => sys_fchmod(i(a[0]), a[1] as u32),
        92 => sys_fchownat(AT_FDCWD, a[0], a[1] as u32, a[2] as u32, 0),
        93 => sys_fchown(i(a[0]), a[1] as u32, a[2] as u32),
        94 => sys_fchownat(
            AT_FDCWD,
            a[0],
            a[1] as u32,
            a[2] as u32,
            AT_SYMLINK_NOFOLLOW,
        ),
        95 => sys_umask(a[0] as u32),
        96 => time::sys_gettimeofday(a[0], a[1]),
        // getrlimit and setrlimit always copy the struct (a null pointer
        // is EFAULT), unlike prlimit64.
        97 if a[1] == 0 => Err(if a[0] as u32 >= 16 { EINVAL } else { EFAULT }),
        97 => misc::sys_prlimit64(0, a[0] as u32, 0, a[1]),
        98 => misc::sys_getrusage(i(a[0]), a[1]),
        99 => misc::sys_sysinfo(a[0]),
        100 => time::sys_times(a[0]),
        102 | 104 | 107 | 108 => Ok(misc::sys_getid(nr)),
        105 | 106 => misc::sys_setid(a[0] as u32, nr == 106),
        113 | 114 => misc::sys_setreid(a[0] as u32, a[1] as u32, nr == 114),
        117 | 119 => misc::sys_setresid(a[0] as u32, a[1] as u32, a[2] as u32, nr == 119),
        122 | 123 => misc::sys_setfsid(a[0] as u32, nr == 123),
        116 => misc::sys_setgroups(a[0] as i32, a[1]),
        115 => misc::sys_getgroups(a[0] as i32, a[1]),
        118 | 120 => misc::sys_getresid(a[0], a[1], a[2], nr == 120),
        109 => proc::sys_setpgid(i(a[0]), i(a[1])),
        110 => proc::sys_getppid(),
        111 => Ok(crate::pidns::vnr(crate::task::current().process.pgid()) as u64),
        112 => proc::sys_setsid(),
        121 => proc::sys_getpgid(i(a[0])),
        124 => proc::sys_getsid(i(a[0])),
        125 => misc::sys_capget(a[0], a[1]),
        126 => misc::sys_capset(a[0], a[1]),
        127 => sig::sys_rt_sigpending(a[0], a[1]),
        128 => sig::sys_rt_sigtimedwait(a[0], a[1], a[2], a[3]),
        130 => sig::sys_rt_sigsuspend(a[0], a[1]),
        131 => sig::sys_sigaltstack(a[0], a[1]),
        132 => sys_utime(a[0], a[1]),
        133 => sys_mknodat(AT_FDCWD, a[0], a[1] as u32, a[2]),
        135 => misc::sys_personality(a[0] as u32),
        29 => crate::ipc::sys_shmget(a[0] as i32, a[1], a[2] as u32),
        30 => crate::ipc::sys_shmat(a[0] as i32, a[1], a[2] as u32),
        31 => crate::ipc::sys_shmctl(a[0] as i32, a[1] as u32, a[2]),
        67 => crate::ipc::sys_shmdt(a[0]),
        64 => crate::ipc::sys_semget(a[0] as i32, a[1] as i32, a[2] as u32),
        65 => crate::ipc::sys_semtimedop(a[0] as i32, a[1], a[2], 0),
        66 => crate::ipc::sys_semctl(a[0] as i32, a[1] as i32, a[2] as u32, a[3]),
        220 => crate::ipc::sys_semtimedop(a[0] as i32, a[1], a[2], a[3]),
        68 => crate::ipc::sys_msgget(a[0] as i32, a[1] as u32),
        69 => crate::ipc::sys_msgsnd(a[0] as i32, a[1], a[2], a[3] as u32),
        70 => crate::ipc::sys_msgrcv(a[0] as i32, a[1], a[2], a[3] as i64, a[4] as u32),
        71 => crate::ipc::sys_msgctl(a[0] as i32, a[1] as u32, a[2]),
        137 => mount::sys_statfs(a[0], a[1]),
        138 => mount::sys_fstatfs(a[0] as i32, a[1]),
        157 => prctl::sys_prctl(i(a[0]), a[1], a[2], a[3], a[4]),
        158 => misc::sys_arch_prctl(i(a[0]), a[1]),
        160 if a[1] == 0 => Err(EFAULT),
        160 => misc::sys_prlimit64(0, a[0] as u32, a[1], 0),
        161 => sys_chroot(a[0]),
        172 => misc::sys_iopl(a[0] as u32),
        173 => misc::sys_ioperm(a[0], a[1], i(a[2])),
        179 => misc::sys_quotactl(a[0] as u32, a[1], a[2] as u32, a[3]),
        186 => Ok(crate::pidns::vnr(crate::task::current().tid()) as u64),
        200 => sig::sys_tkill(i(a[0]), a[1] as u32),
        201 => time::sys_time(a[0]),
        202 => futex::sys_futex(a[0], i(a[1]), a[2] as u32, a[3], a[4], a[5] as u32),
        203 => misc::sys_sched_setaffinity(a[0], a[1], a[2]),
        204 => misc::sys_sched_getaffinity(a[0], a[1], a[2]),
        206 => crate::aio::sys_io_setup(a[0] as u32, a[1]),
        207 => crate::aio::sys_io_destroy(a[0]),
        208 => crate::aio::sys_io_getevents(a[0], a[1] as i64, a[2] as i64, a[3], a[4]),
        209 => crate::aio::sys_io_submit(a[0], a[1] as i64, a[2]),
        210 => crate::aio::sys_io_cancel(a[0], a[1], a[2]),
        333 => crate::aio::sys_io_pgetevents(a[0], a[1] as i64, a[2] as i64, a[3], a[4], a[5]),
        213 => sys_epoll_create1(if (a[0] as i32) > 0 { 0 } else { u32::MAX }),
        291 => sys_epoll_create1(a[0] as u32),
        253 => sys_inotify_init1(0),
        294 => sys_inotify_init1(a[0] as u32),
        254 => sys_inotify_add_watch(i(a[0]), a[1], a[2] as u32),
        255 => sys_inotify_rm_watch(i(a[0]), i(a[1])),
        233 => sys_epoll_ctl(i(a[0]), i(a[1]), i(a[2]), a[3]),
        232 => sys_epoll_pwait(i(a[0]), a[1], i(a[2]), i(a[3]), 0, 8),
        281 => sys_epoll_pwait(i(a[0]), a[1], i(a[2]), i(a[3]), a[4], a[5]),
        441 => sys_epoll_pwait2(i(a[0]), a[1], i(a[2]), a[3], a[4], a[5]),
        217 => sys_getdents(i(a[0]), a[1], a[2] as u32, false),
        218 => proc::sys_set_tid_address(a[0]),
        222 => time::sys_timer_create(i(a[0]), a[1], a[2]),
        223 => time::sys_timer_settime(i(a[0]), i(a[1]), a[2], a[3]),
        224 => time::sys_timer_gettime(i(a[0]), a[1]),
        225 => time::sys_timer_getoverrun(i(a[0])),
        226 => time::sys_timer_delete(i(a[0])),
        228 => time::sys_clock_gettime(i(a[0]), a[1]),
        229 => time::sys_clock_getres(i(a[0]), a[1]),
        230 => time::sys_clock_nanosleep(i(a[0]), i(a[1]), a[2], a[3]),
        231 => proc::sys_exit_group(i(a[0])),
        234 => sig::sys_tgkill(i(a[0]), i(a[1]), a[2] as u32),
        235 => sys_utimes(AT_FDCWD, a[0], a[1]),
        257 => sys_openat(i(a[0]), a[1], a[2] as u32, a[3] as u32),
        258 => sys_mkdirat(i(a[0]), a[1], a[2] as u32),
        259 => sys_mknodat(i(a[0]), a[1], a[2] as u32, a[3]),
        260 => sys_fchownat(i(a[0]), a[1], a[2] as u32, a[3] as u32, a[4] as u32),
        261 => sys_utimes(i(a[0]), a[1], a[2]),
        262 => sys_fstatat(i(a[0]), a[1], a[2], a[3] as u32),
        263 => sys_unlinkat(i(a[0]), a[1], a[2] as u32),
        264 => sys_renameat2(i(a[0]), a[1], i(a[2]), a[3], 0),
        265 => sys_linkat(i(a[0]), a[1], i(a[2]), a[3], a[4] as u32),
        266 => sys_symlinkat(a[0], i(a[1]), a[2]),
        267 => sys_readlinkat(i(a[0]), a[1], a[2], a[3]),
        268 => sys_fchmodat(i(a[0]), a[1], a[2] as u32, 0),
        452 => sys_fchmodat(i(a[0]), a[1], a[2] as u32, a[3] as u32),
        269 => sys_faccessat(i(a[0]), a[1], a[2] as u32, 0),
        270 => sys_pselect6(i(a[0]), a[1], a[2], a[3], a[4], a[5]),
        271 => sys_ppoll(a[0], a[1], a[2], a[3]),
        273 => proc::sys_set_robust_list(a[0], a[1]),
        274 => proc::sys_get_robust_list(a[0] as u32, a[1], a[2]),
        280 => sys_utimensat(i(a[0]), a[1], a[2], a[3] as u32),
        285 => sys_fallocate(i(a[0]), i(a[1]), a[2] as i64, a[3] as i64),
        292 => sys_dup3(i(a[0]), i(a[1]), a[2] as u32, false),
        293 => sys_pipe2(a[0], a[1] as u32),
        284 => sys_eventfd2(a[0], 0),
        290 => sys_eventfd2(a[0], a[1] as u32),
        101 => crate::task::ptrace::sys_ptrace(a[0], a[1] as u32, a[2], a[3]),
        310 => {
            crate::task::ptrace::sys_process_vm(a[0] as u32, a[1], a[2], a[3], a[4], a[5], false)
        }
        311 => crate::task::ptrace::sys_process_vm(a[0] as u32, a[1], a[2], a[3], a[4], a[5], true),
        282 => sys_signalfd4(a[0] as i32, a[1], a[2], 0),
        289 => sys_signalfd4(a[0] as i32, a[1], a[2], a[3] as u32),
        283 => time::sys_timerfd_create(i(a[0]), a[1] as u32),
        286 => time::sys_timerfd_settime(i(a[0]), i(a[1]), a[2], a[3]),
        287 => time::sys_timerfd_gettime(i(a[0]), a[1]),
        327 => sys_preadv2(i(a[0]), a[1], a[2], a[3] as i64, a[5] as u32),
        328 => sys_pwritev2(i(a[0]), a[1], a[2], a[3] as i64, a[5] as u32),
        149 => mm::sys_mlock(a[0], a[1], 0, true),
        325 => mm::sys_mlock(a[0], a[1], a[2] as u32, true),
        150 => mm::sys_mlock(a[0], a[1], 0, false),
        151 => mm::sys_mlockall(a[0] as u32),
        152 => mm::sys_munlockall(),
        154 => misc::sys_modify_ldt(i(a[0]), a[1], a[2]),
        187 => sys_readahead(i(a[0])),
        277 => sys_sync_file_range(i(a[0]), a[1] as i64, a[2] as i64, a[3] as u32),
        309 => {
            // getcpu: this CPU, node 0.
            for (p, v) in [(a[0], crate::smp::cpu_id()), (a[1], 0)] {
                if p != 0 {
                    crate::uaccess::write::<u32>(p, v)?;
                }
            }
            Ok(0)
        }
        295 => sys_preadv(i(a[0]), a[1], a[2], a[3] as i64),
        296 if (a[3] as i64) < 0 => Err(EINVAL),
        296 => sys_pwritev(i(a[0]), a[1], a[2], a[3] as i64),
        300 => crate::fanotify::sys_fanotify_init(a[0] as u32, a[1] as u32),
        301 => crate::fanotify::sys_fanotify_mark(i(a[0]), a[1] as u32, a[2], i(a[3]), a[4]),
        302 => misc::sys_prlimit64(a[0] as u32, a[1] as u32, a[2], a[3]),
        316 => sys_renameat2(i(a[0]), a[1], i(a[2]), a[3], a[4] as u32),
        318 => misc::sys_getrandom(a[0], a[1], a[2] as u32),
        319 => sys_memfd_create(a[0], a[1] as u32),
        153 => misc::sys_vhangup(),
        155 => mount::sys_pivot_root(a[0], a[1]),
        159 => time::sys_adjtimex(a[0]),
        163 => misc::sys_acct(a[0]),
        164 => time::sys_settimeofday(a[0], a[1]),
        167 => misc::sys_swapon(a[0], a[1] as u32),
        168 => misc::sys_swapoff(a[0]),
        175 => misc::sys_init_module(a[0], a[1], a[2]),
        176 => misc::sys_delete_module(a[0], a[1] as u32),
        246 => misc::sys_kexec_load(a[0], a[1], a[2], a[3]),
        304 => misc::sys_open_by_handle_at(i(a[0]), a[1], a[2] as u32),
        313 => misc::sys_finit_module(i(a[0]), a[1], a[2] as u32),
        320 => misc::sys_kexec_file_load(i(a[0]), a[4]),
        227 => time::sys_clock_settime(i(a[0]), a[1]),
        305 => time::sys_clock_adjtime(i(a[0]), a[1]),
        240 => crate::mqueue::sys_mq_open(a[0], a[1] as u32, a[2] as u32, a[3]),
        241 => crate::mqueue::sys_mq_unlink(a[0]),
        242 => crate::mqueue::sys_mq_timedsend(i(a[0]), a[1], a[2], a[3] as u32, a[4]),
        243 => crate::mqueue::sys_mq_timedreceive(i(a[0]), a[1], a[2], a[3], a[4]),
        244 => crate::mqueue::sys_mq_notify(i(a[0]), a[1]),
        245 => crate::mqueue::sys_mq_getsetattr(i(a[0]), a[1], a[2]),
        248 => crate::keys::sys_add_key(a[0], a[1], a[2], a[3] as usize, i(a[4])),
        249 => crate::keys::sys_request_key(a[0], a[1], a[2], i(a[3])),
        250 => crate::keys::sys_keyctl(i(a[0]), a[1], a[2], a[3], a[4]),
        317 => crate::seccomp::sys_seccomp(a[0] as u32, a[1] as u32, a[2]),
        428 => mountapi::sys_open_tree(a[0] as i32, a[1], a[2] as u32),
        429 => mountapi::sys_move_mount(a[0] as i32, a[1], a[2] as i32, a[3], a[4] as u32),
        430 => mountapi::sys_fsopen(a[0], a[1] as u32),
        431 => mountapi::sys_fsconfig(a[0] as i32, a[1] as u32, a[2], a[3], a[4] as i32),
        432 => mountapi::sys_fsmount(a[0] as i32, a[1] as u32, a[2]),
        433 => mountapi::sys_fspick(a[0] as i32, a[1], a[2] as u32),
        442 => mountapi::sys_mount_setattr(a[0] as i32, a[1], a[2] as u32, a[3], a[4] as usize),
        443 => misc::sys_quotactl_fd(i(a[0]), a[1] as u32, a[2] as u32, a[3]),
        467 => mountapi::sys_open_tree_attr(i(a[0]), a[1], a[2] as u32, a[3], a[4] as usize),
        468 => sys_file_getattr(i(a[0]), a[1], a[2], a[3] as usize, a[4] as u32),
        469 => sys_file_setattr(i(a[0]), a[1], a[2], a[3] as usize, a[4] as u32),
        470 => crate::ns::sys_listns(a[0], a[1], a[2] as usize, a[3] as u32),
        322 => proc::sys_execve(tf, i(a[0]), a[1], a[2], a[3], a[4] as u32),
        323 => crate::userfaultfd::sys_userfaultfd(a[0] as u32),
        332 => sys_statx(i(a[0]), a[1], a[2] as u32, a[3] as u32, a[4]),
        334 => rseq::sys_rseq(a[0], a[1] as u32, i(a[2]), a[3] as u32),
        // uretprobe: only the uretprobe trampoline may call it; anyone
        // else gets SIGILL (SI_KERNEL). uprobe: likewise, EPROTO.
        335 => {
            crate::force_signal(
                &crate::task::current_arc(),
                crate::task::signal::SIGILL,
                0x80,
                0,
            );
            Err(ENOSYS)
        }
        336 => Err(EPROTO),
        321 => crate::bpf::sys_bpf(a[0] as u32, a[1], a[2] as u32),
        425 => crate::io_uring::sys_io_uring_setup(a[0] as u32, a[1]),
        426 => crate::io_uring::sys_io_uring_enter(
            i(a[0]),
            a[1] as u32,
            a[2] as u32,
            a[3] as u32,
            a[4],
            a[5],
        ),
        427 => crate::io_uring::sys_io_uring_register(i(a[0]), a[1] as u32, a[2], a[3] as u32),
        221 => sys_fadvise64(i(a[0]), a[1] as i64, a[2] as i64, i(a[3])),
        326 => sys_copy_file_range(i(a[0]), a[1], i(a[2]), a[3], a[4], a[5] as u32),
        276 => sys_tee(i(a[0]), i(a[1]), a[2] as usize, a[3] as u32),
        275 => sys_splice(i(a[0]), a[1], i(a[2]), a[3], a[4] as usize, a[5] as u32),
        278 => sys_vmsplice(i(a[0]), a[1], a[2], a[3] as u32),
        435 => proc::sys_clone3(tf, a[0], a[1]),
        436 => sys_close_range(a[0] as u32, a[1] as u32, a[2] as u32),
        437 => sys_openat2(i(a[0]), a[1], a[2], a[3]),
        434 => proc::sys_pidfd_open(i(a[0]), a[1] as u32),
        424 => proc::sys_pidfd_send_signal(i(a[0]), i(a[1]), a[2], a[3] as u32),
        438 => proc::sys_pidfd_getfd(i(a[0]), i(a[1]), a[2] as u32),
        247 => proc::sys_waitid(i(a[0]), i(a[1]), a[2], i(a[3]), a[4]),
        439 => sys_faccessat(i(a[0]), a[1], a[2] as u32, a[3] as u32),
        103 => misc::sys_syslog(i(a[0]), a[1], i(a[2])),
        324 => misc::sys_membarrier(i(a[0]), a[1] as u32, i(a[2])),
        // landlock: not enabled, as a kernel booted without it.
        444 => crate::landlock::sys_create_ruleset(a[0], a[1], a[2] as u32),
        445 => crate::landlock::sys_add_rule(i(a[0]), a[1] as u32, a[2], a[3] as u32),
        446 => crate::landlock::sys_restrict_self(i(a[0]), a[1] as u32),
        303 => misc::sys_name_to_handle_at(i(a[0]), a[1], a[2], a[3], a[4] as u32),
        136 => misc::sys_ustat(a[0] as u32, a[1]),
        139 => misc::sys_sysfs(i(a[0]), a[1], a[2]),
        448 => misc::sys_process_mrelease(i(a[0]), a[1] as u32),
        451 => misc::sys_cachestat(a[0] as u32, a[1], a[2], a[3] as u32),
        459 => misc::sys_lsm_get_self_attr(a[0] as u32, a[1], a[2], a[3] as u32),
        460 => misc::sys_lsm_set_self_attr(a[0] as u32, a[1], a[2] as u32, a[3] as u32),
        461 => misc::sys_lsm_list_modules(a[0], a[1], a[2] as u32),
        329 => mm::sys_pkey_mprotect(a[0], a[1], a[2] as u32, i(a[3])),
        330 => mm::sys_pkey_alloc(a[0], a[1]),
        331 => mm::sys_pkey_free(i(a[0])),
        216 => mm::sys_remap_file_pages(a[0], a[1], a[2] as u32, a[3], a[4] as u32),
        440 => mm::sys_process_madvise(i(a[0]), a[1], a[2], a[3] as u32, a[4] as u32),
        447 => mm::sys_memfd_secret(a[0] as u32),
        // No Intel CET shadow stack support on this CPU.
        453 => Err(EOPNOTSUPP),
        462 => mm::sys_mseal(a[0], a[1], a[2]),
        237 => mempolicy::sys_mbind(a[0], a[1], a[2], a[3], a[4], a[5]),
        238 => mempolicy::sys_set_mempolicy(a[0], a[1], a[2]),
        239 => mempolicy::sys_get_mempolicy(a[0], a[1], a[2], a[3], a[4]),
        256 => mempolicy::sys_migrate_pages(a[0] as u32, a[1], a[2], a[3]),
        279 => mempolicy::sys_move_pages(a[0] as u32, a[1], a[2], a[3], a[4], a[5]),
        450 => mempolicy::sys_set_mempolicy_home_node(a[0], a[1], a[2], a[3]),
        457 => mount::sys_statmount(a[0], a[1], a[2] as usize, a[3] as u32),
        458 => mount::sys_listmount(a[0], a[1], a[2] as usize, a[3] as u32),
        312 => proc::sys_kcmp(i(a[0]), i(a[1]), i(a[2]), a[3], a[4]),
        449 => futex::sys_futex_waitv(a[0], a[1] as u32, a[2] as u32, a[3], i(a[4])),
        454 => futex::sys_futex_wake(a[0], a[1], i(a[2]), a[3] as u32),
        455 => futex::sys_futex_wait(a[0], a[1], a[2], a[3] as u32, a[4], i(a[5])),
        456 => futex::sys_futex_requeue(a[0], a[1] as u32, i(a[2]), i(a[3])),
        // Resume a call interrupted with ERESTART_RESTARTBLOCK; called
        // directly, there is nothing to restart.
        219 => {
            let r = crate::task::current().inner.lock().restart.take();
            r.map_or(Err(EINTR), |f| f())
        }
        // sys_ni_syscall: removed, unconfigured (rseq_slice_yield, x32)
        // or unknown. Silent as on Linux; logged only with syscall tracing.
        _ => {
            if tracing() {
                crate::kprintln!(
                    "lynux: unimplemented syscall {} ({:#x}, {:#x}, {:#x})",
                    nr,
                    a[0],
                    a[1],
                    a[2]
                );
            }
            Err(ENOSYS)
        }
    }
}
