//! ptrace(2): syscall/signal/event stops, register and memory access,
//! process_vm_readv/writev.
use super::signal::{self, SIGCHLD, SIGKILL, SIGSTOP, SIGTRAP, bit};
use super::*;
use crate::arch::TrapFrame;
use crate::errno::*;
use crate::mm::vm::Mm;
use crate::uaccess;

pub const O_TRACESYSGOOD: u32 = 1;
pub const O_TRACEFORK: u32 = 2;
pub const O_TRACEVFORK: u32 = 4;
pub const O_TRACECLONE: u32 = 8;
pub const O_TRACEEXEC: u32 = 0x10;
pub const O_TRACEEXIT: u32 = 0x40;
pub const O_EXITKILL: u32 = 0x10_0000;
const O_MASK: u32 = 0xff | O_EXITKILL | 0x20_0000;

pub const EVENT_FORK: u32 = 1;
pub const EVENT_VFORK: u32 = 2;
pub const EVENT_CLONE: u32 = 3;
pub const EVENT_EXEC: u32 = 4;
pub const EVENT_EXIT: u32 = 6;
pub const EVENT_STOP: u32 = 128;

#[derive(Clone, Copy)]
pub enum Resume {
    /// Continue, delivering this signal (0: none).
    Cont(u32),
    /// PTRACE_LISTEN: stay in group-stop.
    Listen,
}

pub struct St {
    pub tracer: Weak<Process>,
    pub seized: bool,
    pub options: u32,
    /// In a ptrace-stop with wait status `status`.
    pub stopped: bool,
    pub status: i32,
    pub reported: bool,
    pub group_stop: bool,
    pub resume: Option<Resume>,
    pub event_msg: u64,
    pub si_signo: u32,
    pub si_code: i32,
    /// Exit status not yet collected by the tracer (non-child tracees).
    pub exit: Option<i32>,
    /// Stop with PTRACE_EVENT_STOP before running (auto-attached, seized).
    pub start_stop: bool,
}

pub struct PtraceTask {
    pub traced: AtomicBool,
    /// Stop at syscall entry and exit (PTRACE_SYSCALL).
    pub sys: AtomicBool,
    /// PTRACE_INTERRUPT requested.
    pub interrupt: AtomicBool,
    pub st: SpinLock<St>,
}

impl PtraceTask {
    pub fn new() -> PtraceTask {
        PtraceTask {
            traced: AtomicBool::new(false),
            sys: AtomicBool::new(false),
            interrupt: AtomicBool::new(false),
            st: SpinLock::new(St {
                tracer: Weak::new(),
                seized: false,
                options: 0,
                stopped: false,
                status: 0,
                reported: false,
                group_stop: false,
                resume: None,
                event_msg: 0,
                si_signo: 0,
                si_code: 0,
                exit: None,
                start_stop: false,
            }),
        }
    }
}

fn traced(t: &Task) -> bool {
    t.ptrace.traced.load(Ordering::Relaxed)
}

fn sigkill_pending(t: &Task) -> bool {
    t.inner.lock().pending & bit(SIGKILL) != 0
        || t.process.sig.lock().shared_pending & bit(SIGKILL) != 0
}

/// Enter a ptrace-stop reported to the tracer as `status`; returns how the
/// tracer resumed us. The tracer reads and writes `tf` (the user registers)
/// meanwhile, through another pointer: `black_box` makes the compiler flush
/// stores before the stop and reload after it.
fn stop(tf: &mut TrapFrame, status: i32, signo: u32, code: i32, group: bool) -> Resume {
    core::hint::black_box(&mut *tf);
    let r = stop_inner(status, signo, code, group);
    core::hint::black_box(&mut *tf);
    r
}

fn stop_inner(status: i32, signo: u32, code: i32, group: bool) -> Resume {
    let t = current_arc();
    let tracer = {
        let mut s = t.ptrace.st.lock();
        let Some(tr) = s.tracer.upgrade() else {
            return Resume::Cont(if group { 0 } else { signo });
        };
        s.stopped = true;
        s.status = status;
        s.reported = false;
        s.group_stop = group;
        s.resume = None;
        s.si_signo = signo;
        s.si_code = code;
        tr
    };
    tracer.child_wait.wake_all();
    signal::send_process(&tracer, SIGCHLD);
    drop(tracer);
    let r = loop {
        let irq = crate::sync::irq_save();
        t.set_state(State::Stopped);
        let r = {
            let s = t.ptrace.st.lock();
            if !traced(&t) {
                Some(Resume::Cont(0))
            } else {
                s.resume
            }
        };
        if r.is_some() || sigkill_pending(&t) {
            t.set_state(State::Running);
            crate::sync::irq_restore(irq);
            break r.unwrap_or(Resume::Cont(0));
        }
        schedule();
        crate::sync::irq_restore(irq);
    };
    let mut s = t.ptrace.st.lock();
    s.stopped = false;
    s.resume = None;
    r
}

fn deliver(r: Resume) {
    if let Resume::Cont(sig) = r {
        if sig != 0 {
            signal::send_thread(&current_arc(), sig);
        }
    }
}

/// Syscall-entry/exit stop (PTRACE_SYSCALL).
pub fn syscall_stop(tf: &mut TrapFrame) {
    let opts = current().ptrace.st.lock().options;
    let sig = SIGTRAP | if opts & O_TRACESYSGOOD != 0 { 0x80 } else { 0 };
    deliver(stop(
        tf,
        ((sig as i32) << 8) | 0x7f,
        SIGTRAP,
        sig as i32,
        false,
    ));
}

/// Whether syscalls of the current task stop for the tracer.
pub fn tracing_syscalls() -> bool {
    current().ptrace.sys.load(Ordering::Relaxed)
}

/// Signal-delivery-stop: returns the signal to deliver instead (0: none).
pub fn signal_stop(tf: &mut TrapFrame, sig: u32) -> u32 {
    if !traced(current()) {
        return sig;
    }
    match stop(tf, ((sig as i32) << 8) | 0x7f, sig, 0, false) {
        Resume::Cont(s) => s,
        Resume::Listen => 0,
    }
}

pub fn is_traced() -> bool {
    traced(current())
}

/// Group-stop of a tracee: true if it should then stay job-control stopped.
pub fn group_stop(tf: &mut TrapFrame, sig: u32) -> bool {
    let seized = current().ptrace.st.lock().seized;
    let ev = if seized { (EVENT_STOP as i32) << 16 } else { 0 };
    matches!(
        stop(tf, ((sig as i32) << 8) | 0x7f | ev, sig, 0, true),
        Resume::Listen
    )
}

/// PTRACE_EVENT_STOP traps requested by INTERRUPT or auto-attach (seized).
pub fn pending_traps(tf: &mut TrapFrame) {
    let t = current();
    if !traced(t) {
        t.ptrace.interrupt.store(false, Ordering::Relaxed);
        return;
    }
    let start = core::mem::take(&mut t.ptrace.st.lock().start_stop);
    if start | t.ptrace.interrupt.swap(false, Ordering::Relaxed) {
        let st = ((((EVENT_STOP << 8) | SIGTRAP) as i32) << 8) | 0x7f;
        deliver(stop(tf, st, SIGTRAP, 0, false));
    }
}

/// PTRACE_EVENT_* stop with event message `msg`.
pub fn event(tf: &mut TrapFrame, ev: u32, msg: u64) {
    current().ptrace.st.lock().event_msg = msg;
    let st = ((((ev << 8) | SIGTRAP) as i32) << 8) | 0x7f;
    deliver(stop(tf, st, SIGTRAP, 0, false));
}

fn attach(t: &Arc<Task>, tracer: &Arc<Process>, seized: bool, options: u32) {
    {
        let mut s = t.ptrace.st.lock();
        s.tracer = Arc::downgrade(tracer);
        s.seized = seized;
        s.options = options;
        s.exit = None;
    }
    t.ptrace.sys.store(false, Ordering::Relaxed);
    t.ptrace.traced.store(true, Ordering::Relaxed);
    tracer.tracees.lock().push(t.clone());
}

fn resume(t: &Arc<Task>, r: Resume) {
    t.ptrace.st.lock().resume = Some(r);
    if t.state() == State::Stopped {
        t.set_state(State::Interruptible);
        wake(t);
    }
}

fn detach(t: &Arc<Task>, sig: u32) {
    let tracer = {
        let mut s = t.ptrace.st.lock();
        let tr = core::mem::take(&mut s.tracer);
        s.seized = false;
        s.options = 0;
        tr.upgrade()
    };
    t.ptrace.traced.store(false, Ordering::Relaxed);
    t.ptrace.sys.store(false, Ordering::Relaxed);
    if let Some(tr) = tracer {
        tr.tracees.lock().retain(|x| x.tid != t.tid);
    }
    resume(t, Resume::Cont(sig));
}

/// clone(): auto-attach the child if the tracer asked for this kind of event.
/// Returns the event to report from the parent once the child is running.
pub fn on_clone(child: &Arc<Task>, flags: u64) -> Option<u32> {
    let me = current();
    if !traced(me) {
        return None;
    }
    let (tracer, seized, opts) = {
        let s = me.ptrace.st.lock();
        (s.tracer.upgrade()?, s.seized, s.options)
    };
    let thread = flags & crate::syscall::proc::CLONE_THREAD != 0;
    let (opt, ev) = if flags & crate::syscall::proc::CLONE_VFORK != 0 {
        (O_TRACEVFORK, EVENT_VFORK)
    } else if !thread && flags & 0xff == SIGCHLD as u64 {
        (O_TRACEFORK, EVENT_FORK)
    } else {
        (O_TRACECLONE, EVENT_CLONE)
    };
    if opts & opt == 0 {
        return None;
    }
    attach(child, &tracer, seized, opts);
    if seized {
        child.ptrace.st.lock().start_stop = true;
    } else {
        signal::raise_thread(&mut child.inner.lock(), SIGSTOP);
    }
    Some(ev)
}

/// Successful execve.
pub fn on_exec(tf: &mut TrapFrame) {
    let t = current();
    if !traced(t) {
        return;
    }
    let (opts, seized) = {
        let s = t.ptrace.st.lock();
        (s.options, s.seized)
    };
    if opts & O_TRACEEXEC != 0 {
        // The (former) thread id as the tracer numbers it.
        let tracer = t.ptrace.st.lock().tracer.upgrade();
        let nr = tracer.map_or(t.tid, |tr| tr.ns.lock().pid.nr(t.tid));
        event(tf, EVENT_EXEC, nr as u64);
    } else if !seized {
        signal::send_thread(&current_arc(), SIGTRAP);
    }
}

/// PTRACE_EVENT_EXIT stop (before the thread is torn down).
pub fn exit_event(status: i32) {
    let t = current();
    if traced(t) && t.ptrace.st.lock().options & O_TRACEEXIT != 0 {
        // Exiting never returns to the syscall path, so no live `&mut` aliases it.
        event(t.trap_frame(), EVENT_EXIT, status as u32 as u64);
    }
}

/// A traced thread exits: tracers that are not the parent of a thread-group
/// leader collect the status through wait.
pub fn on_exit(t: &Task, status: i32) {
    if !traced(t) {
        return;
    }
    let Some(tracer) = t.ptrace.st.lock().tracer.upgrade() else {
        return;
    };
    let leader = t.tid == t.process.pid;
    let is_parent = t.process.parent().is_some_and(|p| Arc::ptr_eq(&p, &tracer));
    if !(leader && is_parent) {
        t.ptrace.st.lock().exit = Some(status);
    }
    tracer.child_wait.wake_all();
}

/// The tracer exited: detach (or kill, with PTRACE_O_EXITKILL) its tracees.
pub fn tracer_exited(p: &Process) {
    let v = core::mem::take(&mut *p.tracees.lock());
    for t in v {
        let (kill, gone) = {
            let s = t.ptrace.st.lock();
            (s.options & O_EXITKILL != 0, s.exit.is_some())
        };
        if gone {
            continue;
        }
        if kill {
            signal::send_thread(&t, SIGKILL);
        }
        detach(&t, 0);
    }
}

/// wait4 support: a ptrace stop or tracee exit to report (tid, status).
/// `any` is set if some tracee matches `pid`.
pub fn wait_tracees(me: &Process, pid: i32, any: &mut bool) -> Option<(u32, i32)> {
    let mut v = me.tracees.lock();
    for i in 0..v.len() {
        let t = &v[i];
        let ok = match pid {
            -1 => true,
            0 => t.process.pgid() == me.pgid(),
            p if p > 0 => t.tid == p as u32,
            p => t.process.pgid() == (-p) as u32,
        };
        if !ok {
            continue;
        }
        *any = true;
        let mut s = t.ptrace.st.lock();
        if let Some(st) = s.exit {
            drop(s);
            let t = v.remove(i);
            return Some((t.tid, st));
        }
        if s.stopped && !s.reported {
            s.reported = true;
            return Some((t.tid, s.status));
        }
    }
    None
}

/// Forget tracees belonging to a reaped process.
pub fn reaped(me: &Process, pid: u32) {
    me.tracees.lock().retain(|t| t.process.pid != pid);
}

// ---- memory and registers ----

/// Copy to/from another address space; returns bytes done (Err if none).
pub fn access_mm(mm: &Mm, addr: u64, buf: &mut [u8], write: bool) -> KResult<usize> {
    let mut done = 0;
    let mut m = mm.inner.lock();
    while done < buf.len() {
        let a = addr.checked_add(done as u64).ok_or(EFAULT)?;
        let n = (4096 - (a & 0xfff) as usize).min(buf.len() - done);
        if m.prefault(a, n as u64, write).is_err() {
            break;
        }
        let Some(pa) = crate::mm::paging::translate(m.root, a) else {
            break;
        };
        let p = crate::phys_to_virt(pa);
        unsafe {
            if write {
                core::ptr::copy_nonoverlapping(buf[done..].as_ptr(), p, n);
            } else {
                core::ptr::copy_nonoverlapping(p, buf[done..].as_mut_ptr(), n);
            }
        }
        done += n;
    }
    if done == 0 && !buf.is_empty() {
        return Err(EFAULT);
    }
    Ok(done)
}

const NREGS: usize = 27;

fn get_regs(t: &Task) -> [u64; NREGS] {
    let f = t.trap_frame();
    let orig = if f.vector == crate::syscall::SYSCALL_VECTOR {
        f.error
    } else {
        u64::MAX
    };
    let i = t.inner.lock();
    [
        f.r15, f.r14, f.r13, f.r12, f.rbp, f.rbx, f.r11, f.r10, f.r9, f.r8, f.rax, f.rcx, f.rdx,
        f.rsi, f.rdi, orig, f.rip, f.cs, f.rflags, f.rsp, f.ss, i.fs_base, i.gs_base, 0, 0, 0, 0,
    ]
}

fn set_regs(t: &Task, r: &[u64; NREGS]) {
    let f = t.trap_frame();
    f.r15 = r[0];
    f.r14 = r[1];
    f.r13 = r[2];
    f.r12 = r[3];
    f.rbp = r[4];
    f.rbx = r[5];
    f.r11 = r[6];
    f.r10 = r[7];
    f.r9 = r[8];
    f.r8 = r[9];
    f.rax = r[10];
    f.rcx = r[11];
    f.rdx = r[12];
    f.rsi = r[13];
    f.rdi = r[14];
    f.error = r[15];
    f.rip = r[16];
    const USER_FLAGS: u64 = 0xdd5; // CF PF AF ZF SF TF DF OF
    f.rflags = (f.rflags & !USER_FLAGS) | (r[18] & USER_FLAGS);
    f.rsp = r[19];
    let mut i = t.inner.lock();
    if r[21] < crate::mm::paging::USER_TOP {
        i.fs_base = r[21];
    }
    if r[22] < crate::mm::paging::USER_TOP {
        i.gs_base = r[22];
    }
}

fn regs_bytes(r: &[u64; NREGS]) -> [u8; NREGS * 8] {
    let mut b = [0u8; NREGS * 8];
    for (i, v) in r.iter().enumerate() {
        b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    b
}

fn regs_from(b: &[u8]) -> [u64; NREGS] {
    let mut r = [0u64; NREGS];
    for (i, v) in r.iter_mut().enumerate() {
        *v = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    }
    r
}

fn siginfo(t: &Task) -> [u8; 128] {
    let s = t.ptrace.st.lock();
    let mut b = [0u8; 128];
    b[0..4].copy_from_slice(&(s.si_signo as i32).to_le_bytes());
    b[8..12].copy_from_slice(&s.si_code.to_le_bytes());
    if s.si_signo == SIGCHLD {
        if let Some((code, pid, status)) = signal::sigchld_info(&t.process) {
            b[8..12].copy_from_slice(&code.to_le_bytes());
            b[16..20].copy_from_slice(&pid.to_le_bytes());
            b[24..28].copy_from_slice(&status.to_le_bytes());
        }
    }
    b
}

// ---- the syscall ----

const TRACEME: u64 = 0;
const PEEKTEXT: u64 = 1;
const PEEKDATA: u64 = 2;
const PEEKUSER: u64 = 3;
const POKETEXT: u64 = 4;
const POKEDATA: u64 = 5;
const POKEUSER: u64 = 6;
const CONT: u64 = 7;
const KILL: u64 = 8;
const SINGLESTEP: u64 = 9;
const GETREGS: u64 = 12;
const SETREGS: u64 = 13;
const GETFPREGS: u64 = 14;
const SETFPREGS: u64 = 15;
const ATTACH: u64 = 16;
const DETACH: u64 = 17;
const SYSCALL: u64 = 24;
const SETOPTIONS: u64 = 0x4200;
const GETEVENTMSG: u64 = 0x4201;
const GETSIGINFO: u64 = 0x4202;
const SETSIGINFO: u64 = 0x4203;
const GETREGSET: u64 = 0x4204;
const SETREGSET: u64 = 0x4205;
const SEIZE: u64 = 0x4206;
const INTERRUPT: u64 = 0x4207;
const LISTEN: u64 = 0x4208;

pub fn sys_ptrace(req: u64, pid: u32, addr: u64, data: u64) -> KResult<u64> {
    let me = current_arc();
    if req == TRACEME {
        if traced(&me) {
            return Err(EPERM);
        }
        let parent = me.process.parent().ok_or(EPERM)?;
        attach(&me, &parent, false, 0);
        return Ok(0);
    }
    let t = crate::pidns::find_task(pid).ok_or(ESRCH)?;
    if req == ATTACH || req == SEIZE {
        if Arc::ptr_eq(&t.process, &me.process)
            || traced(&t)
            || t.process.pid == 1
            || !super::cred::may_access(&me.process, &t.process)
        {
            return Err(EPERM);
        }
        if req == SEIZE && (addr != 0 || data as u32 & !O_MASK != 0) {
            return Err(EINVAL);
        }
        attach(
            &t,
            &me.process,
            req == SEIZE,
            if req == SEIZE { data as u32 } else { 0 },
        );
        if req == ATTACH {
            signal::send_thread(&t, SIGSTOP);
        }
        return Ok(0);
    }
    // Everything else needs a tracee of ours.
    let ours = traced(&t)
        && t.ptrace
            .st
            .lock()
            .tracer
            .upgrade()
            .is_some_and(|p| Arc::ptr_eq(&p, &me.process));
    if !ours {
        return Err(ESRCH);
    }
    match req {
        KILL => {
            signal::send_thread(&t, SIGKILL);
            return Ok(0);
        }
        INTERRUPT => {
            if !t.ptrace.st.lock().seized {
                return Err(EIO);
            }
            if !t.ptrace.st.lock().stopped {
                t.ptrace.interrupt.store(true, Ordering::Relaxed);
                if t.state() == State::Interruptible {
                    wake(&t);
                }
            }
            return Ok(0);
        }
        _ => {}
    }
    let (stopped, group) = {
        let s = t.ptrace.st.lock();
        (s.stopped, s.group_stop)
    };
    if !stopped {
        return Err(ESRCH);
    }
    match req {
        PEEKTEXT | PEEKDATA => {
            let mut b = [0u8; 8];
            access_mm(&t.mm(), addr, &mut b, false).map_err(|_| EIO)?;
            uaccess::write::<u64>(data, u64::from_le_bytes(b))?;
            Ok(0)
        }
        POKETEXT | POKEDATA => {
            let mut b = data.to_le_bytes();
            access_mm(&t.mm(), addr, &mut b, true).map_err(|_| EIO)?;
            Ok(0)
        }
        PEEKUSER => {
            if addr & 7 != 0 || addr >= 1024 {
                return Err(EIO);
            }
            let i = (addr / 8) as usize;
            let v = if i < NREGS { get_regs(&t)[i] } else { 0 };
            uaccess::write::<u64>(data, v)?;
            Ok(0)
        }
        POKEUSER => {
            if addr & 7 != 0 || addr >= 1024 {
                return Err(EIO);
            }
            let i = (addr / 8) as usize;
            if i < NREGS {
                let mut r = get_regs(&t);
                r[i] = data;
                set_regs(&t, &r);
            }
            Ok(0)
        }
        GETREGS => {
            uaccess::write_bytes(data, &regs_bytes(&get_regs(&t)))?;
            Ok(0)
        }
        SETREGS => {
            let mut b = [0u8; NREGS * 8];
            uaccess::read_bytes(data, &mut b)?;
            set_regs(&t, &regs_from(&b));
            Ok(0)
        }
        GETFPREGS => {
            uaccess::write_bytes(data, &[0u8; 512])?;
            Ok(0)
        }
        SETFPREGS | SETSIGINFO => Ok(0),
        GETREGSET | SETREGSET => {
            let [base, len]: [u64; 2] = uaccess::read(data)?;
            match addr {
                1 => {
                    // NT_PRSTATUS
                    let n = (len as usize).min(NREGS * 8);
                    if req == GETREGSET {
                        uaccess::write_bytes(base, &regs_bytes(&get_regs(&t))[..n])?;
                    } else {
                        let mut b = regs_bytes(&get_regs(&t));
                        uaccess::read_bytes(base, &mut b[..n])?;
                        set_regs(&t, &regs_from(&b));
                    }
                    uaccess::write::<u64>(data + 8, n as u64)?;
                    Ok(0)
                }
                2 => {
                    // NT_PRFPREG
                    let n = (len as usize).min(512);
                    if req == GETREGSET {
                        uaccess::write_bytes(base, &[0u8; 512][..n])?;
                    }
                    uaccess::write::<u64>(data + 8, n as u64)?;
                    Ok(0)
                }
                _ => Err(EINVAL),
            }
        }
        SETOPTIONS => {
            if data as u32 & !O_MASK != 0 {
                return Err(EINVAL);
            }
            t.ptrace.st.lock().options = data as u32;
            Ok(0)
        }
        GETEVENTMSG => {
            uaccess::write::<u64>(data, t.ptrace.st.lock().event_msg)?;
            Ok(0)
        }
        GETSIGINFO => {
            uaccess::write_bytes(data, &siginfo(&t))?;
            Ok(0)
        }
        CONT | SYSCALL | SINGLESTEP => {
            if data > 64 {
                return Err(EIO);
            }
            t.ptrace.sys.store(req == SYSCALL, Ordering::Relaxed);
            resume(&t, Resume::Cont(data as u32));
            Ok(0)
        }
        LISTEN => {
            if !group || !t.ptrace.st.lock().seized {
                return Err(EIO);
            }
            resume(&t, Resume::Listen);
            Ok(0)
        }
        DETACH => {
            if data > 64 {
                return Err(EIO);
            }
            detach(&t, data as u32);
            Ok(0)
        }
        _ => Err(EIO),
    }
}

/// process_vm_readv / process_vm_writev.
pub fn sys_process_vm(
    pid: u32,
    liov: u64,
    lcnt: u64,
    riov: u64,
    rcnt: u64,
    flags: u64,
    write: bool,
) -> KResult<u64> {
    if flags != 0 || lcnt > 1024 || rcnt > 1024 {
        return Err(EINVAL);
    }
    // Any thread id works, as on Linux.
    let t = match crate::pidns::find_task(pid) {
        Some(t) => t,
        None => crate::pidns::find_process(pid)
            .and_then(|p| p.main_thread())
            .ok_or(ESRCH)?,
    };
    if !super::cred::may_access(&current().process, &t.process) {
        return Err(EPERM);
    }
    let mm = t.mm();
    let read_iov = |base: u64, n: u64| -> KResult<Vec<(u64, usize)>> {
        let mut v = Vec::new();
        for i in 0..n {
            let [b, l]: [u64; 2] = uaccess::read(base + i * 16)?;
            v.push((b, l as usize));
        }
        Ok(v)
    };
    let local = read_iov(liov, lcnt)?;
    let remote = read_iov(riov, rcnt)?;
    let total: usize = local
        .iter()
        .map(|x| x.1)
        .sum::<usize>()
        .min(remote.iter().map(|x| x.1).sum());
    let mut done = 0usize;
    let (mut li, mut loff, mut ri, mut roff) = (0, 0, 0, 0);
    let mut buf = alloc::vec![0u8; 4096];
    while done < total {
        while local[li].1 == loff {
            li += 1;
            loff = 0;
        }
        while remote[ri].1 == roff {
            ri += 1;
            roff = 0;
        }
        let n = (local[li].1 - loff).min(remote[ri].1 - roff).min(buf.len());
        let (la, ra) = (local[li].0 + loff as u64, remote[ri].0 + roff as u64);
        // Bytes count only once both sides were copied; a local fault ends
        // the transfer like a remote one (error if nothing was moved yet).
        let got = if write {
            uaccess::read_bytes(la, &mut buf[..n])
                .and_then(|_| access_mm(&mm, ra, &mut buf[..n], true))
        } else {
            access_mm(&mm, ra, &mut buf[..n], false)
                .and_then(|g| uaccess::write_bytes(la, &buf[..g]).map(|_| g))
        };
        match got {
            Ok(g) => {
                done += g;
                if g < n {
                    break;
                }
                loff += g;
                roff += g;
            }
            Err(e) => {
                if done == 0 {
                    return Err(e);
                }
                break;
            }
        }
    }
    Ok(done as u64)
}
