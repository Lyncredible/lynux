//! seccomp(2): strict mode, and classic-BPF filters run on every syscall
//! (after the ptrace syscall-entry stop, as Linux syscall_trace_enter).
//! Filters are per thread, inherited by clone and kept across exec.
use crate::arch::TrapFrame;
use crate::errno::*;
use crate::sync::SpinLock;
use crate::task::{current, current_arc};
use crate::uaccess;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

pub const MODE_DISABLED: u8 = 0;
pub const MODE_STRICT: u8 = 1;
pub const MODE_FILTER: u8 = 2;

const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_KILL_THREAD: u32 = 0;
const RET_TRAP: u32 = 0x0003_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_USER_NOTIF: u32 = 0x7fc0_0000;
const RET_TRACE: u32 = 0x7ff0_0000;
const RET_LOG: u32 = 0x7ffc_0000;
const RET_ALLOW: u32 = 0x7fff_0000;
const ACTION_FULL: u32 = 0xffff_0000;
const DATA: u32 = 0xffff;

const FLAG_TSYNC: u32 = 1;
const FLAG_LOG: u32 = 2;
const FLAG_SPEC_ALLOW: u32 = 4;
const FLAG_NEW_LISTENER: u32 = 8;
const FLAG_TSYNC_ESRCH: u32 = 16;
const FLAG_WAIT_KILLABLE_RECV: u32 = 32;

const BPF_MAXINSNS: usize = 4096;
/// Total instructions over a thread's filters, each costing 4 more.
const MAX_INSNS_PER_PATH: usize = 32768;
/// sizeof(struct seccomp_data).
const DATA_SIZE: u32 = 64;

#[derive(Clone, Copy)]
struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

pub struct Filter {
    prog: Vec<Insn>,
    prev: Option<Arc<Filter>>,
    /// SECCOMP_FILTER_FLAG_LOG: log actions other than ALLOW.
    log: bool,
    /// Instructions on the path to the root (with the per-filter penalty).
    path_len: usize,
    /// SECCOMP_FILTER_FLAG_NEW_LISTENER: where USER_NOTIF results go.
    notif: Option<Arc<crate::unotify::Listener>>,
    /// SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV.
    killable: bool,
}

impl Drop for Filter {
    fn drop(&mut self) {
        if let Some(l) = &self.notif {
            l.orphan();
        }
    }
}

/// A thread's seccomp state.
#[derive(Clone, Default)]
pub struct State {
    pub mode: u8,
    pub filter: Option<Arc<Filter>>,
}

impl State {
    /// Number of filters attached (Seccomp_filters in /proc/<pid>/status).
    pub fn count(&self) -> usize {
        let mut n = 0;
        let mut f = self.filter.as_ref();
        while let Some(x) = f {
            n += 1;
            f = x.prev.as_ref();
        }
        n
    }
}

// Classic BPF opcodes.
const LD: u16 = 0x00;
const LDX: u16 = 0x01;
const ST: u16 = 0x02;
const STX: u16 = 0x03;
const ALU: u16 = 0x04;
const JMP: u16 = 0x05;
const RET: u16 = 0x06;
const MISC: u16 = 0x07;
const W: u16 = 0x00;
const IMM: u16 = 0x00;
const ABS: u16 = 0x20;
const MEM: u16 = 0x60;
const LEN: u16 = 0x80;
const K: u16 = 0x00;
const X: u16 = 0x08;
const A: u16 = 0x10;

/// Validate as Linux seccomp_check_filter + bpf_check_classic, rewriting
/// LEN loads into immediates.
fn check(prog: &mut [Insn]) -> KResult<()> {
    let n = prog.len();
    if n == 0 || n > BPF_MAXINSNS {
        return Err(EINVAL);
    }
    for pc in 0..n {
        let i = &mut prog[pc];
        let alu = |op: u16| ALU | op;
        match i.code {
            c if c == LD | W | ABS => {
                if i.k >= DATA_SIZE || i.k & 3 != 0 {
                    return Err(EINVAL);
                }
            }
            c if c == LD | W | LEN => {
                i.code = LD | IMM;
                i.k = DATA_SIZE;
            }
            c if c == LDX | W | LEN => {
                i.code = LDX | IMM;
                i.k = DATA_SIZE;
            }
            c if c == RET | K || c == RET | A => {}
            // ADD SUB MUL DIV OR AND LSH RSH XOR, K or X.
            c if [0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0xa0]
                .iter()
                .any(|&op| c == alu(op) | K || c == alu(op) | X) =>
            {
                let op = c & 0xf0;
                if c & X == 0 && (op == 0x30 && i.k == 0 || (op == 0x60 || op == 0x70) && i.k >= 32)
                {
                    return Err(EINVAL);
                }
            }
            c if c == alu(0x80) => {} // NEG
            c if c == LD | IMM || c == LDX | IMM => {}
            c if c == MISC || c == MISC | 0x80 => {} // TAX, TXA
            c if c == LD | MEM || c == LDX | MEM || c == ST || c == STX => {
                if i.k >= 16 {
                    return Err(EINVAL);
                }
            }
            c if c == JMP => {
                // JA
                if (i.k as usize) >= n - pc - 1 {
                    return Err(EINVAL);
                }
            }
            c if [0x10, 0x20, 0x30, 0x40]
                .iter()
                .any(|&op| c == JMP | op | K || c == JMP | op | X) =>
            {
                if pc + 1 + i.jt as usize >= n || pc + 1 + i.jf as usize >= n {
                    return Err(EINVAL);
                }
            }
            _ => return Err(EINVAL),
        }
    }
    // The last instruction must return.
    if prog[n - 1].code & 0x07 != RET {
        return Err(EINVAL);
    }
    check_mem(prog)
}

/// Every scratch load reads a cell stored on all paths to it (Linux
/// check_load_and_stores): a mask of valid cells flows forward; a jump
/// target keeps the intersection of what reaches it.
fn check_mem(prog: &[Insn]) -> KResult<()> {
    let n = prog.len();
    let mut masks = alloc::vec![0xffffu16; n];
    let mut valid = 0u16;
    for pc in 0..n {
        let i = prog[pc];
        valid &= masks[pc];
        match i.code {
            c if c == ST || c == STX => valid |= 1 << i.k,
            c if c == LD | MEM || c == LDX | MEM => {
                if valid & (1 << i.k) == 0 {
                    return Err(EINVAL);
                }
            }
            c if c == JMP => {
                masks[pc + 1 + i.k as usize] &= valid;
                valid = 0xffff;
            }
            c if c & 0x07 == JMP => {
                masks[pc + 1 + i.jt as usize] &= valid;
                masks[pc + 1 + i.jf as usize] &= valid;
                valid = 0xffff;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Run one filter over `data` (struct seccomp_data).
fn run(prog: &[Insn], data: &[u8; DATA_SIZE as usize]) -> u32 {
    let (mut a, mut x) = (0u32, 0u32);
    let mut m = [0u32; 16];
    let mut pc = 0;
    while pc < prog.len() {
        let i = prog[pc];
        pc += 1;
        let src = if i.code & X != 0 { x } else { i.k };
        match i.code & 0x07 {
            LD => {
                a = match i.code & 0xe0 {
                    ABS => {
                        let o = i.k as usize;
                        u32::from_le_bytes(data[o..o + 4].try_into().unwrap())
                    }
                    MEM => m[i.k as usize],
                    _ => i.k,
                }
            }
            LDX => {
                x = if i.code & 0xe0 == MEM {
                    m[i.k as usize]
                } else {
                    i.k
                }
            }
            ST => m[i.k as usize] = a,
            STX => m[i.k as usize] = x,
            ALU => {
                a = match i.code & 0xf0 {
                    0x00 => a.wrapping_add(src),
                    0x10 => a.wrapping_sub(src),
                    0x20 => a.wrapping_mul(src),
                    0x30 => match a.checked_div(src) {
                        Some(v) => v,
                        None => return 0, // division by zero X: the program returns 0
                    },
                    0x40 => a | src,
                    0x50 => a & src,
                    // 32-bit shifts by X use its low five bits (K < 32
                    // is checked).
                    0x60 => a.wrapping_shl(src),
                    0x70 => a.wrapping_shr(src),
                    0x80 => a.wrapping_neg(),
                    _ => a ^ src,
                }
            }
            JMP => {
                let t = match i.code & 0xf0 {
                    0x00 => {
                        pc += i.k as usize;
                        continue;
                    }
                    0x10 => a == src,
                    0x20 => a > src,
                    0x30 => a >= src,
                    _ => a & src != 0,
                };
                pc += if t { i.jt } else { i.jf } as usize;
            }
            RET => return if i.code & A != 0 { a } else { i.k },
            _ => {
                // MISC
                if i.code & 0x80 != 0 {
                    a = x;
                } else {
                    x = a;
                }
            }
        }
    }
    RET_KILL_PROCESS
}

/// The precedence of an action (lower wins): Linux compares the action
/// part as a signed number, so KILL_PROCESS comes first.
fn rank(r: u32) -> i32 {
    (r & ACTION_FULL) as i32
}

/// Run every filter of the chain; the most restrictive result.
/// Also the filter that chose it.
fn evaluate<'a>(
    f: &'a Arc<Filter>,
    data: &[u8; DATA_SIZE as usize],
) -> (u32, bool, Option<&'a Arc<Filter>>) {
    let mut best = RET_ALLOW;
    let mut log = false;
    let mut by = None;
    let mut cur = Some(f);
    while let Some(x) = cur {
        let r = run(&x.prog, data);
        if rank(r) < rank(best) {
            best = r;
            log = x.log;
            by = Some(x);
        }
        cur = x.prev.as_ref();
    }
    (best, log, by)
}

fn seccomp_data(nr: u64, a: &[u64; 6], ip: u64) -> [u8; DATA_SIZE as usize] {
    let mut d = [0u8; DATA_SIZE as usize];
    d[0..4].copy_from_slice(&(nr as u32).to_le_bytes());
    d[4..8].copy_from_slice(&AUDIT_ARCH_X86_64.to_le_bytes());
    d[8..16].copy_from_slice(&ip.to_le_bytes());
    for (i, v) in a.iter().enumerate() {
        d[16 + 8 * i..24 + 8 * i].copy_from_slice(&v.to_le_bytes());
    }
    d
}

/// What to do with a syscall.
pub enum Verdict {
    Run,
    /// Skipped; this is the return value.
    Skip(u64),
}

/// A filter's decision; a kill is carried out by check_syscall once every
/// filter snapshot is dropped (the exit paths don't return or unwind).
enum Decision {
    Do(Verdict),
    /// The filter's data; the whole process (else only this thread).
    Kill(u32, bool),
}

fn errno_ret(e: u32) -> u64 {
    (-(e.min(4095) as i64)) as u64
}

/// Killed for a syscall: the whole process (with a SIGSYS core dump), or,
/// for KILL_THREAD with other threads alive, only this thread.
fn kill(tf: &mut TrapFrame, nr: u64, data: u32, process: bool) -> ! {
    tf.rax = nr; // the registers as at the syscall (syscall_rollback)
    let t = current();
    if process || t.process.threads.lock().len() <= 1 {
        let f = sigsys(tf, nr, data);
        let core = crate::task::coredump::dump(crate::task::signal::SIGSYS, Some(f));
        crate::task::exit::exit_group(
            crate::task::signal::SIGSYS as i32 | if core { 0x80 } else { 0 },
        );
    }
    crate::task::exit::do_exit_thread()
}

/// SIGSYS details: si_code SYS_SECCOMP, si_call_addr, si_syscall, si_arch,
/// si_errno (the filter's data).
fn sigsys(tf: &TrapFrame, nr: u64, data: u32) -> crate::task::signal::Fault {
    crate::task::signal::Fault {
        sig: crate::task::signal::SIGSYS,
        code: 1, // SYS_SECCOMP
        addr: tf.rip,
        seccomp: Some((nr as i32, AUDIT_ARCH_X86_64, data as i32)),
    }
}

/// Check syscall `nr` of the current thread before it runs.
pub fn check_syscall(tf: &mut TrapFrame, nr: &mut u64, a: &mut [u64; 6]) -> Verdict {
    match decide(tf, nr, a) {
        Decision::Do(v) => v,
        Decision::Kill(data, process) => kill(tf, *nr, data, process),
    }
}

fn decide(tf: &mut TrapFrame, nr: &mut u64, a: &mut [u64; 6]) -> Decision {
    let st = current().inner.lock().seccomp.clone();
    match st.mode {
        MODE_DISABLED => Decision::Do(Verdict::Run),
        MODE_STRICT => {
            // read, write, exit, rt_sigreturn.
            if matches!(*nr, 0 | 1 | 60 | 15) {
                Decision::Do(Verdict::Run)
            } else {
                // Only this thread (Linux do_exit(SIGKILL)); the process's
                // status says SIGKILL when it is the last.
                drop(st);
                let t = current();
                if t.process.threads.lock().len() <= 1 {
                    crate::task::exit::exit_group(crate::task::signal::SIGKILL as i32)
                }
                crate::task::exit::do_exit_thread()
            }
        }
        _ => {
            let f = st.filter.unwrap();
            filter(tf, &f, nr, a, false)
        }
    }
}

fn filter(
    tf: &mut TrapFrame,
    f: &Arc<Filter>,
    nr: &mut u64,
    a: &mut [u64; 6],
    retraced: bool,
) -> Decision {
    let d = seccomp_data(*nr, a, tf.rip);
    let (r, log, by) = evaluate(f, &d);
    let data = r & DATA;
    let v = match r & ACTION_FULL {
        RET_ALLOW => Verdict::Run,
        RET_LOG => {
            crate::kprintln!("audit: seccomp syscall={} (logged)", *nr);
            Verdict::Run
        }
        RET_ERRNO => Verdict::Skip(errno_ret(data)),
        RET_TRAP => {
            tf.rax = *nr; // syscall_rollback
            let t = current_arc();
            let fl = sigsys(tf, *nr, data);
            crate::force_signal_info(&t, fl);
            Verdict::Skip(*nr)
        }
        RET_TRACE => {
            // Rechecked after the tracer had its turn: TRACE again allows.
            if retraced {
                return Decision::Do(Verdict::Run);
            }
            if !crate::task::ptrace::seccomp_stop(tf, *nr, data as u64) {
                return Decision::Do(Verdict::Skip(errno_ret(ENOSYS.0 as u32)));
            }
            // The tracer may have changed the syscall (or skipped it: -1).
            *nr = tf.error;
            *a = [tf.rdi, tf.rsi, tf.rdx, tf.r10, tf.r8, tf.r9];
            if *nr == u64::MAX {
                return Decision::Do(Verdict::Skip(tf.rax));
            }
            // Recheck under the thread's filters as they are now: a sibling
            // may have installed more (TSYNC) during the stop.
            let now = current().inner.lock().seccomp.filter.clone();
            return filter(tf, &now.unwrap_or_else(|| f.clone()), nr, a, true);
        }
        RET_USER_NOTIF => match by.and_then(|b| b.notif.clone().map(|l| (l, b.killable))) {
            None => Verdict::Skip(errno_ret(ENOSYS.0 as u32)), // no listener
            Some((l, killable)) => match l.notify(d, killable) {
                crate::unotify::Outcome::Run => Verdict::Run,
                crate::unotify::Outcome::Ret(v) => Verdict::Skip(v),
            },
        },
        RET_KILL_THREAD => {
            if log {
                crate::kprintln!("audit: seccomp syscall={} killed", *nr);
            }
            return Decision::Kill(data, false);
        }
        _ => return Decision::Kill(data, true), // KILL_PROCESS and unknown actions
    };
    Decision::Do(v)
}

static TSYNC: SpinLock<()> = SpinLock::new(());

/// seccomp(2).
pub fn sys_seccomp(op: u32, flags: u32, args: u64) -> KResult<u64> {
    match op {
        0 => {
            // SECCOMP_SET_MODE_STRICT
            if flags != 0 || args != 0 {
                return Err(EINVAL);
            }
            set_strict()
        }
        1 => set_filter(flags, args),
        2 => {
            // SECCOMP_GET_ACTION_AVAIL
            if flags != 0 {
                return Err(EINVAL);
            }
            let act: u32 = uaccess::read(args)?;
            match act {
                RET_KILL_PROCESS | RET_KILL_THREAD | RET_TRAP | RET_ERRNO | RET_USER_NOTIF
                | RET_TRACE | RET_LOG | RET_ALLOW => Ok(0),
                _ => Err(EOPNOTSUPP),
            }
        }
        3 => {
            // SECCOMP_GET_NOTIF_SIZES: seccomp_notif, seccomp_notif_resp, seccomp_data.
            if flags != 0 {
                return Err(EINVAL);
            }
            uaccess::write::<[u16; 3]>(args, [80, 24, 64])?;
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

fn set_strict() -> KResult<u64> {
    let t = current();
    let mut i = t.inner.lock();
    if i.seccomp.mode == MODE_FILTER {
        return Err(EINVAL);
    }
    i.seccomp.mode = MODE_STRICT;
    Ok(0)
}

/// prctl(PR_GET_SECCOMP).
pub fn mode() -> u8 {
    current().inner.lock().seccomp.mode
}

/// SECCOMP_SET_MODE_FILTER (also prctl PR_SET_SECCOMP, flags 0).
pub fn set_filter(flags: u32, uprog: u64) -> KResult<u64> {
    let all = FLAG_TSYNC
        | FLAG_LOG
        | FLAG_SPEC_ALLOW
        | FLAG_NEW_LISTENER
        | FLAG_TSYNC_ESRCH
        | FLAG_WAIT_KILLABLE_RECV;
    if flags & !all != 0 {
        return Err(EINVAL);
    }
    let listen = flags & FLAG_NEW_LISTENER != 0;
    if (listen && flags & FLAG_TSYNC != 0 && flags & FLAG_TSYNC_ESRCH == 0)
        || (flags & FLAG_WAIT_KILLABLE_RECV != 0 && !listen)
    {
        return Err(EINVAL);
    }
    let t = current_arc();
    // Unprivileged filters need no_new_privs (so set-id exec cannot be fooled).
    let nnp = t.process.cred.lock().no_new_privs;
    if !nnp && !crate::task::cred::own_capable(crate::ns::CAP_SYS_ADMIN) {
        return Err(EACCES);
    }
    let len: u16 = uaccess::read(uprog)?;
    let ptr: u64 = uaccess::read(uprog + 8)?;
    if len == 0 || len as usize > BPF_MAXINSNS {
        return Err(EINVAL);
    }
    let raw = uaccess::read_vec(ptr, len as usize * 8)?;
    let mut prog: Vec<Insn> = raw
        .chunks(8)
        .map(|c| Insn {
            code: u16::from_le_bytes([c[0], c[1]]),
            jt: c[2],
            jf: c[3],
            k: u32::from_le_bytes(c[4..8].try_into().unwrap()),
        })
        .collect();
    check(&mut prog)?;
    // The listener's descriptor first, so a full table fails (EMFILE)
    // before any filter is attached (Linux seccomp_set_mode_filter).
    let files = t.files();
    let fd = match listen {
        true => {
            let limit = t.process.rlimits.lock()[7].0 as usize;
            Some(files.lock().reserve(limit)?)
        }
        false => None,
    };
    let r = attach(&t, flags, prog, listen);
    match (fd, r) {
        (Some(fd), Ok(Attached::Listener(l))) => {
            let f = crate::fd::File::new(l, crate::fd::O_RDWR, "anon_inode:seccomp notify".into());
            files.lock().install(fd, f, true);
            Ok(fd as u64)
        }
        (fd, r) => {
            if let Some(fd) = fd {
                files.lock().unreserve(fd);
            }
            r.map(|a| match a {
                Attached::Ret(v) => v,
                Attached::Listener(_) => unreachable!(),
            })
        }
    }
}

enum Attached {
    Ret(u64),
    Listener(Arc<crate::unotify::Listener>),
}

/// Attach filter `prog` to the current thread (or all, TSYNC).
fn attach(
    t: &Arc<crate::task::Task>,
    flags: u32,
    prog: Vec<Insn>,
    listen: bool,
) -> KResult<Attached> {
    let _g = TSYNC.lock();
    let cur = t.inner.lock().seccomp.clone();
    if cur.mode == MODE_STRICT {
        return Err(EINVAL);
    }
    // One listener per filter chain.
    let mut c = cur.filter.as_ref();
    while let Some(x) = c {
        if listen && x.notif.is_some() {
            return Err(EBUSY);
        }
        c = x.prev.as_ref();
    }
    let path_len = prog.len() + 4 + cur.filter.as_ref().map_or(0, |f| f.path_len);
    if path_len > MAX_INSNS_PER_PATH {
        return Err(ENOMEM);
    }
    let f = Arc::new(Filter {
        prog,
        prev: cur.filter.clone(),
        log: flags & FLAG_LOG != 0,
        path_len,
        notif: listen.then(crate::unotify::Listener::new),
        killable: flags & FLAG_WAIT_KILLABLE_RECV != 0,
    });
    let listener = f.notif.clone();
    let threads = t.process.threads.lock().clone();
    if flags & FLAG_TSYNC != 0 {
        // Every other thread must be on an ancestor of our filter chain.
        for o in threads.iter().filter(|o| !Arc::ptr_eq(o, t)) {
            let s = o.inner.lock().seccomp.clone();
            let ok = s.mode != MODE_STRICT
                && match &s.filter {
                    None => true,
                    Some(of) => {
                        let mut c = cur.filter.as_ref();
                        let mut found = false;
                        while let Some(x) = c {
                            if Arc::ptr_eq(x, of) {
                                found = true;
                                break;
                            }
                            c = x.prev.as_ref();
                        }
                        found
                    }
                };
            if !ok {
                return if flags & FLAG_TSYNC_ESRCH != 0 {
                    Err(ESRCH)
                } else {
                    Ok(Attached::Ret(crate::pidns::vnr(o.tid()) as u64))
                };
            }
        }
        for o in threads.iter() {
            let mut i = o.inner.lock();
            i.seccomp.mode = MODE_FILTER;
            i.seccomp.filter = Some(f.clone());
        }
    } else {
        let mut i = t.inner.lock();
        i.seccomp.mode = MODE_FILTER;
        i.seccomp.filter = Some(f);
    }
    drop(_g);
    Ok(match listener {
        None => Attached::Ret(0),
        Some(l) => Attached::Listener(l),
    })
}
