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
const O_TRACEVFORKDONE: u32 = 0x20;
pub const O_TRACEEXIT: u32 = 0x40;
pub const O_EXITKILL: u32 = 0x10_0000;
const O_MASK: u32 = 0xff | O_EXITKILL | 0x20_0000;

pub const EVENT_FORK: u32 = 1;
pub const EVENT_VFORK: u32 = 2;
pub const EVENT_CLONE: u32 = 3;
pub const EVENT_EXEC: u32 = 4;
const EVENT_VFORK_DONE: u32 = 5;
pub const EVENT_EXIT: u32 = 6;
pub const EVENT_SECCOMP: u32 = 7;
pub const O_TRACESECCOMP: u32 = 0x80;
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
    /// The credentials the tracing began with (ptracer_cred): those of who
    /// attached, or for PTRACE_TRACEME of the tracee. The tracer's may be
    /// others for a while.
    by: Option<By>,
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
    pub si_addr: u64,
    pub si_value: u64,
    /// PTRACE_GET_SYSCALL_INFO op: 1 at syscall entry, 2 at exit, else 0.
    pub sys_op: u8,
    /// Exit status not yet collected by the tracer (non-child tracees).
    pub exit: Option<i32>,
    /// Stop with PTRACE_EVENT_STOP before running (auto-attached, seized).
    pub start_stop: bool,
    /// The number, as the tracer has it, that it had before it execed.
    old_nr: Option<u32>,
}

pub struct PtraceTask {
    pub traced: AtomicBool,
    /// Stop at syscall entry and exit (PTRACE_SYSCALL).
    pub sys: AtomicBool,
    /// PTRACE_INTERRUPT requested.
    pub interrupt: AtomicBool,
    /// PTRACE_SINGLESTEP requested; `forced_tf` if we set TF for it.
    pub step: AtomicBool,
    pub forced_tf: AtomicBool,
    /// Debug registers DR0-DR7 (DR6 virtual: hits reported to the tracer).
    pub dr: [AtomicU64; 8],
    pub st: SpinLock<St>,
}

impl PtraceTask {
    pub fn new() -> PtraceTask {
        PtraceTask {
            traced: AtomicBool::new(false),
            sys: AtomicBool::new(false),
            interrupt: AtomicBool::new(false),
            step: AtomicBool::new(false),
            forced_tf: AtomicBool::new(false),
            dr: Default::default(),
            st: SpinLock::new(St {
                tracer: Weak::new(),
                by: None,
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
                si_addr: 0,
                si_value: 0,
                sys_op: 0,
                exit: None,
                start_stop: false,
                old_nr: None,
            }),
        }
    }
}

pub fn restrict_exec(t: &Task) -> bool {
    if !traced(t) {
        return false;
    }
    let target = t.process.ns.lock().user.clone();
    !tracer_capable(t, &target)
}

type By = (super::cred::Cred, Arc<crate::userns::UserNs>);

/// Whether who began to trace `t` had CAP_SYS_PTRACE in `ns`
/// (ptracer_capable).
fn tracer_capable(t: &Task, ns: &crate::userns::UserNs) -> bool {
    let by = t.ptrace.st.lock().by.clone();
    by.is_some_and(|(c, its)| {
        super::cred::cred_ns_capable(&c, &its, ns, super::cred::CAP_SYS_PTRACE)
    })
}

/// The memory of `t`, for what traces it: not that of a program that it may
/// not read, or that isn't dumpable for another reason (ptrace_access_vm).
fn traced_mm(t: &Task) -> KResult<Arc<Mm>> {
    let l = t.process.mem_attrs();
    if !l.dumpable.load(Ordering::Acquire) && !tracer_capable(t, &l.ns) {
        return Err(EIO);
    }
    Ok(t.mm())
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
fn stop(tf: &mut TrapFrame, status: i32, info: Info, group: bool) -> Resume {
    core::hint::black_box(&mut *tf);
    let r = stop_inner(status, info, group);
    core::hint::black_box(&mut *tf);
    apply_step(tf);
    r
}

/// What GETSIGINFO and GET_SYSCALL_INFO report for a stop.
#[derive(Clone, Copy, Default)]
struct Info {
    signo: u32,
    code: i32,
    addr: u64,
    /// si_value (sigqueue, timers).
    value: u64,
    sys_op: u8,
}

fn info(signo: u32, code: i32) -> Info {
    Info {
        signo,
        code,
        ..Default::default()
    }
}

/// ptrace_do_notify: what is told of a stop that no signal made. `code`: its
/// event above the signal.
fn notice(signo: u32, code: u32) -> Info {
    let t = current();
    let tracer = t.ptrace.st.lock().tracer.upgrade();
    let pid = tracer.map_or(0, |p| p.ns.lock().pid.nr(t.tid()));
    let uid = t.process.cred.lock().uid;
    Info {
        addr: pid as u64 | (uid as u64) << 32,
        ..info(signo, code as i32)
    }
}

const TF: u64 = 1 << 8;

/// Set or clear the trap flag as the tracer's last resume asked.
fn apply_step(tf: &mut TrapFrame) {
    let p = &current().ptrace;
    if p.step.load(Ordering::Relaxed) {
        if tf.rflags & TF == 0 {
            tf.rflags |= TF;
            p.forced_tf.store(true, Ordering::Relaxed);
        }
    } else if p.forced_tf.swap(false, Ordering::Relaxed) {
        tf.rflags &= !TF;
    }
}

fn stop_inner(status: i32, info: Info, group: bool) -> Resume {
    let signo = info.signo;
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
        s.si_code = info.code;
        s.si_addr = info.addr;
        s.si_value = info.value;
        s.sys_op = info.sys_op;
        tr
    };
    tracer.child_changed();
    // CLD_STOPPED of a stop by job control or PTRACE_EVENT_STOP, else
    // CLD_TRAPPED (do_notify_parent_cldstop).
    let told = match group || status >> 16 == EVENT_STOP as i32 {
        true => (5, signal::stopped_by(&t.process).unwrap_or(0) as i32),
        false => (4, (status >> 8) & 0x7f),
    };
    signal::tell_stop(&tracer, &t.process, t.tid(), told);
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
        // One that ends by itself can still be killed; one killed already
        // stays until the tracer lets it go on.
        let killed = match status >> 16 == EVENT_EXIT as i32 {
            true => signal::thread_killed(&t),
            false => sigkill_pending(&t),
        };
        if r.is_some() || killed {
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
pub fn syscall_stop(tf: &mut TrapFrame, entry: bool) {
    let opts = {
        let mut s = current().ptrace.st.lock();
        s.event_msg = if entry { 1 } else { 2 }; // PTRACE_EVENTMSG_SYSCALL_*
        s.options
    };
    let good = opts & O_TRACESYSGOOD != 0;
    let sig = SIGTRAP | if good { 0x80 } else { 0 };
    // Linux identifies syscall stops by si_code SIGTRAP|0x80.
    let i = Info {
        sys_op: if !good {
            0
        } else if entry {
            1
        } else {
            2
        },
        ..notice(SIGTRAP, sig)
    };
    deliver(stop(tf, ((sig as i32) << 8) | 0x7f, i, false));
}

/// Syscall exit while single-stepping: report the step (as Linux, TRAP_BRKPT).
pub fn syscall_step(tf: &mut TrapFrame) {
    let t = current_arc();
    if traced(&t) && t.ptrace.step.load(Ordering::Relaxed) {
        crate::force_signal(&t, SIGTRAP, 1, tf.rip);
    }
}

/// Whether syscalls of the current task stop for the tracer.
pub fn tracing_syscalls() -> bool {
    current().ptrace.sys.load(Ordering::Relaxed)
}

/// Signal-delivery-stop: returns the signal to deliver instead (0: none).
pub fn signal_stop(
    tf: &mut TrapFrame,
    sig: u32,
    queued: Option<signal::Info>,
    fault: Option<signal::Fault>,
) -> u32 {
    if !traced(current()) {
        return sig;
    }
    let mut i = Info {
        addr: fault.map_or(0, |f| f.addr),
        ..info(sig, fault.map_or(0, |f| f.code))
    };
    if let (None, Some(q)) = (fault, queued) {
        // si_pid/si_uid (or si_tid/si_overrun) share si_addr's 8 bytes.
        let (code, a, b, value) = signal::info_fields(q);
        i.code = code;
        i.addr = a as u64 | (b as u64) << 32;
        i.value = value;
    }
    match stop(tf, ((sig as i32) << 8) | 0x7f, i, false) {
        Resume::Cont(s) => s,
        Resume::Listen => 0,
    }
}

pub fn interrupted(t: &Task) -> bool {
    traced(t) && t.ptrace.interrupt.load(Ordering::SeqCst)
}

pub fn is_traced() -> bool {
    traced(current())
}

/// SIGCONT came: a seized thread is to stop with PTRACE_EVENT_STOP.
pub fn notify_cont(t: &Task) -> bool {
    let seized = traced(t) && t.ptrace.st.lock().seized;
    if seized {
        t.ptrace.interrupt.store(true, Ordering::SeqCst);
    }
    seized
}

/// Whether the parent of `t`'s process traces it.
pub fn by_parent(t: &Task) -> bool {
    traced(t)
        && match (t.ptrace.st.lock().tracer.upgrade(), t.process.parent()) {
            (Some(a), Some(b)) => Arc::ptr_eq(&a, &b),
            _ => false,
        }
}

/// `t` joins its process's stop: a seized one tells of all that was asked of it
/// in one report (do_jobctl_trap).
pub fn joins_stop(t: &Task) {
    let mut s = t.ptrace.st.lock();
    if s.seized {
        s.start_stop = false;
        t.ptrace.interrupt.store(false, Ordering::SeqCst);
    }
}

/// Group-stop of a tracee: true if it should then stay job-control stopped.
pub fn group_stop(tf: &mut TrapFrame, sig: u32) -> bool {
    let seized = current().ptrace.st.lock().seized;
    let ev = if seized { (EVENT_STOP as i32) << 16 } else { 0 };
    matches!(
        stop(
            tf,
            ((sig as i32) << 8) | 0x7f | ev,
            notice(sig, EVENT_STOP << 8 | sig),
            true
        ),
        Resume::Listen
    )
}

/// What `pending_traps` did.
pub enum Trap {
    /// Nothing was asked for.
    None,
    /// A stop, now over.
    Done,
    /// A stop, and it should now stay job-control stopped.
    Listen,
}

/// PTRACE_EVENT_STOP traps requested by INTERRUPT, SIGCONT or auto-attach
/// (seized): with the stop signal in a stopped process (do_jobctl_trap).
pub fn pending_traps(tf: &mut TrapFrame) -> Trap {
    let t = current();
    if !traced(t) {
        return Trap::None;
    }
    let start = core::mem::take(&mut t.ptrace.st.lock().start_stop);
    if !(start | t.ptrace.interrupt.swap(false, Ordering::SeqCst)) {
        return Trap::None;
    }
    let by = signal::stopped_by(&t.process);
    let sig = by.unwrap_or(SIGTRAP);
    let code = EVENT_STOP << 8 | sig;
    // A signal given with its end is ignored, as with all events'.
    match stop(
        tf,
        ((code as i32) << 8) | 0x7f,
        notice(sig, code),
        by.is_some(),
    ) {
        Resume::Listen => Trap::Listen,
        _ => Trap::Done,
    }
}

/// SECCOMP_RET_TRACE: a PTRACE_EVENT_SECCOMP stop with the filter's data,
/// where the tracer may change or skip (number -1) the syscall. False if
/// no tracer asked for these (the syscall then fails with ENOSYS).
pub fn seccomp_stop(tf: &mut TrapFrame, nr: u64, data: u64) -> bool {
    let t = current_arc();
    if !traced(&t) || t.ptrace.st.lock().options & O_TRACESECCOMP == 0 {
        return false;
    }
    t.ptrace.st.lock().event_msg = data;
    tf.error = nr;
    tf.rax = (-(crate::errno::ENOSYS.0 as i64)) as u64;
    let st = ((((EVENT_SECCOMP << 8) | SIGTRAP) as i32) << 8) | 0x7f;
    let i = Info {
        sys_op: 3, // PTRACE_SYSCALL_INFO_SECCOMP
        ..notice(SIGTRAP, EVENT_SECCOMP << 8 | SIGTRAP)
    };
    stop(tf, st, i, false);
    true
}

/// PTRACE_EVENT_* stop with event message `msg`.
pub fn event(tf: &mut TrapFrame, ev: u32, msg: u64) {
    current().ptrace.st.lock().event_msg = msg;
    let st = ((((ev << 8) | SIGTRAP) as i32) << 8) | 0x7f;
    stop(tf, st, notice(SIGTRAP, ev << 8 | SIGTRAP), false);
}

/// False if the tracer has ended.
fn attach(t: &Arc<Task>, tracer: &Arc<Process>, by: By, seized: bool, options: u32) -> bool {
    {
        let mut s = t.ptrace.st.lock();
        s.tracer = Arc::downgrade(tracer);
        s.by = Some(by);
        s.seized = seized;
        s.options = options;
        s.exit = None;
        // What an earlier tracer asked for.
        s.start_stop = false;
        t.ptrace.interrupt.store(false, Ordering::SeqCst);
    }
    t.ptrace.sys.store(false, Ordering::Relaxed);
    t.ptrace.traced.store(true, Ordering::Relaxed);
    let ended = {
        let mut v = tracer.tracees.lock();
        let ended = tracer.traces_no_more.load(Ordering::Relaxed);
        if !ended {
            v.push(t.clone());
        }
        ended
    };
    if ended {
        detach(t, 0);
        return false;
    }
    // One in a stop has it told to the tracer.
    signal::rejoin_stop(t);
    true
}

fn resume(t: &Arc<Task>, r: Resume) {
    {
        let mut s = t.ptrace.st.lock();
        s.resume = Some(r);
        // The stop is over for wait and other requests, though it may not
        // run yet.
        s.stopped = false;
    }
    if t.state() == State::Stopped {
        t.set_state(State::Interruptible);
        wake(t);
    }
}

fn detach(t: &Arc<Task>, sig: u32) {
    let tracer = {
        let mut s = t.ptrace.st.lock();
        let tr = core::mem::take(&mut s.tracer);
        s.by = None;
        s.seized = false;
        s.options = 0;
        tr.upgrade()
    };
    t.ptrace.traced.store(false, Ordering::Relaxed);
    t.ptrace.sys.store(false, Ordering::Relaxed);
    t.ptrace.step.store(false, Ordering::Relaxed);
    t.ptrace.interrupt.store(false, Ordering::SeqCst);
    clear_debugregs(t);
    if let Some(tr) = tracer {
        tr.tracees.lock().retain(|x| x.tid() != t.tid());
    }
    // Back to the stop of its process, if that is stopped (__ptrace_unlink).
    signal::rejoin_stop(t);
    resume(t, Resume::Cont(sig));
}

/// clone(): auto-attach the child if the tracer asked for this kind of event.
/// Returns the event to report from the parent once the child is running.
pub fn on_clone(child: &Arc<Task>, flags: u64, sig: u32) -> Option<u32> {
    let me = current();
    if !traced(me) {
        return None;
    }
    let (tracer, by, seized, opts) = {
        let s = me.ptrace.st.lock();
        (s.tracer.upgrade()?, s.by.clone()?, s.seized, s.options)
    };
    let thread = flags & crate::syscall::proc::CLONE_THREAD != 0;
    let (opt, ev) = if flags & crate::syscall::proc::CLONE_VFORK != 0 {
        (O_TRACEVFORK, EVENT_VFORK)
    } else if !thread && sig == SIGCHLD {
        (O_TRACEFORK, EVENT_FORK)
    } else {
        (O_TRACECLONE, EVENT_CLONE)
    };
    if opts & opt == 0 {
        return None;
    }
    if !attach(child, &tracer, by, seized, opts) {
        if opts & O_EXITKILL != 0 {
            signal::send_thread(child, SIGKILL);
        }
        return None;
    }
    if seized {
        child.ptrace.st.lock().start_stop = true;
    } else {
        signal::raise_thread(&mut child.inner.lock(), SIGSTOP);
    }
    Some(ev)
}

/// The vfork child `tid` has let its parent go on.
pub fn vfork_done(tf: &mut TrapFrame, tid: u32) {
    let t = current();
    if traced(t) && t.ptrace.st.lock().options & O_TRACEVFORKDONE != 0 {
        event(tf, EVENT_VFORK_DONE, tid as u64);
    }
}

/// Successful execve.
pub fn on_exec(tf: &mut TrapFrame) {
    let t = current();
    clear_debugregs(t);
    if !traced(t) {
        return;
    }
    let (opts, seized, old) = {
        let mut s = t.ptrace.st.lock();
        (s.options, s.seized, s.old_nr.take())
    };
    if opts & O_TRACEEXEC != 0 {
        // The (former) thread id as the tracer numbers it.
        let tracer = t.ptrace.st.lock().tracer.upgrade();
        let nr = old.unwrap_or_else(|| tracer.map_or(t.tid(), |tr| tr.ns.lock().pid.nr(t.tid())));
        event(tf, EVENT_EXEC, nr as u64);
    } else if !seized {
        signal::send_thread(&current_arc(), SIGTRAP);
    }
}

/// PTRACE_EVENT_EXIT stop (before the thread is torn down).
pub fn exit_event(status: i32) {
    let t = current();
    t.parked.store(true, Ordering::SeqCst);
    if t.process.dumping.load(Ordering::SeqCst) {
        super::coredump::PARKED.wake_all();
    }
    if traced(t) && t.ptrace.st.lock().options & O_TRACEEXIT != 0 {
        // A core dump doesn't wait for the tracer (coredump_task_exit).
        let p = &t.process;
        let _ = super::wait::wait_event(&[&super::coredump::DONE], None, false, || {
            (!p.dumping.load(Ordering::SeqCst)).then_some(())
        });
        // The SIGKILL it dies of is taken, and doesn't end the stop.
        signal::take_kill(t);
        // Exiting never returns to the syscall path, so no live `&mut` aliases it.
        event(t.trap_frame(), EVENT_EXIT, status as u32 as u64);
    }
}

/// `t` is about to exchange its number `old` for its process's: a tracer is
/// told of `old` once. The process's first thread, which ended, is nobody's
/// any more.
pub fn take_over(t: &Arc<Task>, old: u32) {
    {
        let mut s = t.ptrace.st.lock();
        let tracer = s.tracer.upgrade();
        s.old_nr = tracer.map(|tr| tr.ns.lock().pid.nr(old));
    }
    let first = t.process.first.lock().take();
    let Some(first) = first else {
        return;
    };
    // Not held along with `tracees`: wait_tracees takes them the other way.
    let tracer = first.ptrace.st.lock().tracer.upgrade();
    if let Some(tracer) = tracer {
        tracer.tracees.lock().retain(|x| !Arc::ptr_eq(x, &first));
        tracer.child_changed();
    }
}

/// A traced thread exits: tracers that are not the parent of a thread-group
/// leader collect the status through wait. The first thread's comes with the
/// process's end (delay_group_leader).
pub fn on_exit(t: &Arc<Task>, status: i32) {
    if !traced(t) {
        return;
    }
    if t.tid() == t.process.pid {
        *t.process.first.lock() = Some(t.clone());
        return;
    }
    tell_exit(t, status);
}

/// Who traces the first thread of `p`, whose threads have all ended.
pub enum Tracer {
    None,
    Parent,
    /// Another, to be told of the end by tell_exit before the parent is.
    Other(Arc<Task>),
}

pub fn first_tracer(p: &Process) -> Tracer {
    let first = p.first.lock().take();
    let Some(first) = first else {
        return Tracer::None;
    };
    let tracer = first.ptrace.st.lock().tracer.upgrade();
    match (tracer, p.parent()) {
        (None, _) => Tracer::None,
        (Some(tr), Some(parent)) if Arc::ptr_eq(&tr, &parent) => Tracer::Parent,
        _ => Tracer::Other(first),
    }
}

/// Tell the tracer of `t`, which ended with `status`. False: it has none any
/// more.
pub fn tell_exit(t: &Task, status: i32) -> bool {
    let tracer = {
        let mut s = t.ptrace.st.lock();
        let tracer = s.tracer.upgrade();
        s.exit = tracer.is_some().then_some(status);
        tracer
    };
    if let Some(tracer) = &tracer {
        signal::notify_thread_exit(t, tracer, status);
    }
    tracer.is_some()
}

/// The tracer exited: detach (or kill, with PTRACE_O_EXITKILL) its tracees.
pub fn tracer_exited(p: &Process) {
    let v = {
        let mut v = p.tracees.lock();
        // Those not let go yet may still make children.
        p.traces_no_more.store(true, Ordering::Relaxed);
        core::mem::take(&mut *v)
    };
    for t in v {
        if t.ptrace.st.lock().options & O_EXITKILL != 0 {
            signal::send_thread(&t, SIGKILL);
        }
        detach(&t, 0);
        // It may have ended, told to nobody but this tracer.
        if t.ptrace.st.lock().exit.is_some() && t.tid() == t.process.pid {
            super::exit::release_held(&t.process);
        }
    }
}

/// The ptrace stop of `t` that its tracer hasn't been told of. `take`: what is
/// told isn't told again.
pub fn wait_stop(t: &Task, take: bool) -> Option<i32> {
    let mut s = t.ptrace.st.lock();
    if !s.stopped || s.reported {
        return None;
    }
    s.reported = take;
    Some(s.status)
}

/// wait4 support: a ptrace stop or tracee exit to report (tid, status), of the
/// newest tracee first. `any` is set if some tracee matches `pid`.
pub fn wait_tracees(me: &Process, pid: i32, any: &mut bool, take: bool) -> Option<(u32, i32)> {
    let mut v = me.tracees.lock();
    for i in (0..v.len()).rev() {
        let t = &v[i];
        let ok = match pid {
            -1 => true,
            0 => t.process.pgid() == me.pgid(),
            p if p > 0 => t.tid() == p as u32,
            p => t.process.pgid() == (-p) as u32,
        };
        if !ok {
            continue;
        }
        *any = true;
        let exit = t.ptrace.st.lock().exit;
        if let Some(st) = exit {
            let tid = t.tid();
            if take {
                v.remove(i);
            }
            return Some((tid, st));
        }
        if let Some(st) = wait_stop(t, take) {
            return Some((t.tid(), st));
        }
    }
    None
}

/// Forget tracees belonging to a reaped process.
pub fn reaped(me: &Process, pid: u32) {
    me.tracees.lock().retain(|t| t.process.pid != pid);
}

// ---- memory and registers ----

#[derive(Clone, Copy, PartialEq)]
pub enum Access {
    Read,
    Write,
    /// Debugger access whatever the protection (ptrace, /proc/<pid>/mem):
    /// read, or write (private mappings copied on write).
    ForceRead,
    Force,
}

/// Copy to/from another address space; returns bytes done (Err if none).
pub fn access_mm(mm: &Mm, addr: u64, buf: &mut [u8], how: Access) -> KResult<usize> {
    let write = matches!(how, Access::Write | Access::Force);
    let mut done = 0;
    let mut m = mm.inner.lock();
    while done < buf.len() {
        let a = addr.checked_add(done as u64).ok_or(EFAULT)?;
        let n = (4096 - (a & 0xfff) as usize).min(buf.len() - done);
        let pa = if matches!(how, Access::Force | Access::ForceRead) {
            match m.force_page(a, write) {
                Ok(f) => f + (a & 0xfff),
                Err(_) => break,
            }
        } else {
            if m.prefault(a, n as u64, write).is_err() {
                break;
            }
            match crate::mm::paging::translate(m.root, a) {
                Some(pa) => pa,
                None => break,
            }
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

pub(crate) fn get_regs(t: &Task) -> [u64; NREGS] {
    // The caller's own bases may have moved under FSGSBASE.
    if crate::task::has_current() && core::ptr::eq(t, crate::task::current()) {
        crate::task::sync_bases();
    }
    let f = t.trap_frame();
    let orig = if f.vector == crate::syscall::SYSCALL_VECTOR {
        f.error
    } else {
        u64::MAX
    };
    let flags = if t.ptrace.forced_tf.load(Ordering::Relaxed) {
        f.rflags & !TF
    } else {
        f.rflags
    };
    let i = t.inner.lock();
    [
        f.r15,
        f.r14,
        f.r13,
        f.r12,
        f.rbp,
        f.rbx,
        f.r11,
        f.r10,
        f.r9,
        f.r8,
        f.rax,
        f.rcx,
        f.rdx,
        f.rsi,
        f.rdi,
        orig,
        f.rip,
        f.cs,
        flags,
        f.rsp,
        f.ss,
        i.fs_base,
        i.gs_base,
        i.segs.ds as u64,
        i.segs.es as u64,
        i.segs.fs as u64,
        i.segs.gs as u64,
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

pub(crate) fn regs_bytes(r: &[u64; NREGS]) -> [u8; NREGS * 8] {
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
    b[16..24].copy_from_slice(&s.si_addr.to_le_bytes());
    b[24..32].copy_from_slice(&s.si_value.to_le_bytes());
    b
}

fn set_fpregs(t: &Task, b: &[u8; 512]) {
    let f = t.fpu_state();
    f.0[..512].copy_from_slice(b);
    f.sanitize(false);
}

/// NT_X86_XSTATE as Linux's ptrace and core files show it: the XSAVE area
/// with XCR0 in the software-reserved bytes.
pub(crate) fn xstate(t: &Task) -> alloc::vec::Vec<u8> {
    let mut b = t.fpu_state().0[..super::switch::xsize()].to_vec();
    b[464..472].copy_from_slice(&super::switch::xcr0().to_le_bytes());
    b
}

/// struct ptrace_syscall_info for the current stop.
fn syscall_info(t: &Task) -> alloc::vec::Vec<u8> {
    let op = t.ptrace.st.lock().sys_op;
    let f = t.trap_frame();
    let mut b = alloc::vec::Vec::with_capacity(80);
    b.push(op);
    b.extend_from_slice(&[0; 3]);
    b.extend_from_slice(&0xc000_003eu32.to_le_bytes()); // AUDIT_ARCH_X86_64
    b.extend_from_slice(&f.rip.to_le_bytes());
    b.extend_from_slice(&f.rsp.to_le_bytes());
    match op {
        1 => {
            for v in [f.error, f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9] {
                b.extend_from_slice(&v.to_le_bytes());
            }
        }
        3 => {
            for v in [f.error, f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            b.extend_from_slice(&(t.ptrace.st.lock().event_msg as u32).to_le_bytes());
            b.extend_from_slice(&[0; 4]);
        }
        2 => {
            b.extend_from_slice(&f.rax.to_le_bytes());
            b.push((f.rax as i64 >= -4095 && (f.rax as i64) < 0) as u8);
        }
        _ => {}
    }
    b
}

// ---- debug registers ----

const DR6_RESERVED: u64 = 0xffff_0ff0;
const DR_STEP: u64 = 1 << 14;
const RF: u64 = 1 << 16;

fn get_debugreg(t: &Task, n: usize) -> u64 {
    match n {
        6 => t.ptrace.dr[6].load(Ordering::Relaxed) ^ DR6_RESERVED,
        4 | 5 => 0,
        _ => t.ptrace.dr[n].load(Ordering::Relaxed),
    }
}

fn set_debugreg(t: &Task, n: usize, v: u64) -> KResult<()> {
    match n {
        0..4 => {
            if v >= crate::mm::paging::USER_TOP {
                return Err(EIO);
            }
        }
        6 => {
            t.ptrace.dr[6].store(v ^ DR6_RESERVED, Ordering::Relaxed);
            return Ok(());
        }
        7 => {
            for i in 0..4 {
                if v >> (2 * i) & 3 == 0 {
                    continue;
                }
                let rw = v >> (16 + 4 * i) & 3;
                let len = v >> (18 + 4 * i) & 3;
                // No I/O breakpoints; execute breakpoints are one byte.
                if rw == 2 || (rw == 0 && len != 0) {
                    return Err(EINVAL);
                }
            }
        }
        _ => return Err(EIO),
    }
    t.ptrace.dr[n].store(v, Ordering::Relaxed);
    Ok(())
}

fn clear_debugregs(t: &Task) {
    for d in &t.ptrace.dr {
        d.store(0, Ordering::Relaxed);
    }
    if core::ptr::eq(t, current()) {
        unsafe { core::arch::asm!("mov dr7, {}", in(reg) 0u64) };
    }
}

/// Context switch: load the next task's breakpoints, or disable ours.
pub fn switch_debugregs(prev: &Task, next: &Task) {
    let n7 = next.ptrace.dr[7].load(Ordering::Relaxed) & 0xffff_00ff;
    if n7 != 0 {
        let d = |i: usize| next.ptrace.dr[i].load(Ordering::Relaxed);
        unsafe {
            core::arch::asm!("mov dr0, {}", in(reg) d(0));
            core::arch::asm!("mov dr1, {}", in(reg) d(1));
            core::arch::asm!("mov dr2, {}", in(reg) d(2));
            core::arch::asm!("mov dr3, {}", in(reg) d(3));
            core::arch::asm!("mov dr7, {}", in(reg) n7);
        }
    } else if prev.ptrace.dr[7].load(Ordering::Relaxed) != 0 {
        unsafe { core::arch::asm!("mov dr7, {}", in(reg) 0u64) };
    }
}

fn take_dr6() -> u64 {
    let v: u64;
    unsafe {
        core::arch::asm!("mov {}, dr6", out(reg) v);
        core::arch::asm!("mov dr6, {}", in(reg) DR6_RESERVED);
    }
    v ^ DR6_RESERVED
}

/// #DB from user mode: single-step or hardware breakpoint.
pub fn debug_trap(tf: &mut TrapFrame) {
    let dr6 = take_dr6();
    let t = current_arc();
    let dr7 = t.ptrace.dr[7].load(Ordering::Relaxed);
    let hits = dr6 & 0xf & (0..4).fold(0, |m, i| m | ((dr7 >> (2 * i) & 3 != 0) as u64) << i);
    t.ptrace.dr[6].store((dr6 & DR_STEP) | hits, Ordering::Relaxed);
    // Execute breakpoints fault before the instruction: resume past them.
    if (0..4).any(|i| hits >> i & 1 != 0 && dr7 >> (16 + 4 * i) & 3 == 0) {
        tf.rflags |= RF;
    }
    let code = if dr6 & DR_STEP != 0 {
        2 // TRAP_TRACE
    } else if hits != 0 {
        4 // TRAP_HWBKPT
    } else if dr6 == 0 {
        1 // TRAP_BRKPT (int1)
    } else {
        return;
    };
    crate::force_signal(&t, SIGTRAP, code, tf.rip);
}

/// #DB in kernel mode (a user watchpoint hit while copying user memory, or
/// a stray trap flag): note the hit and carry on.
pub fn debug_kernel(tf: &mut TrapFrame) {
    let dr6 = take_dr6();
    if crate::task::has_current() {
        current().ptrace.dr[6].fetch_or(dr6 & 0xf, Ordering::Relaxed);
    }
    tf.rflags &= !TF;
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
const GET_SYSCALL_INFO: u64 = 0x420e;

/// offsetof(struct user, u_debugreg) and sizeof(struct user).
const USER_DR: u64 = 848;
const USER_SIZE: u64 = 912;

pub fn sys_ptrace(req: u64, pid: u32, addr: u64, data: u64) -> KResult<u64> {
    let me = current_arc();
    if req == TRACEME {
        let parent = me.process.parent().ok_or(EPERM)?;
        // Another may attach at the same time.
        let _guard = me.process.exec_guard.lock();
        if traced(&me) || !super::cred::may_trace_me(&parent, &me.process) {
            return Err(EPERM);
        }
        attach(&me, &parent, super::cred::current_cred(), false, 0);
        return Ok(0);
    }
    let t = crate::pidns::find_task(pid).ok_or(ESRCH)?;
    if req == ATTACH || req == SEIZE {
        let _guard = t.process.exec_guard.lock();
        if t.process.exec_task.load(Ordering::Acquire) != 0 {
            return Err(EBUSY);
        }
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
            super::cred::current_cred(),
            req == SEIZE,
            if req == SEIZE { data as u32 } else { 0 },
        );
        if req == ATTACH {
            // SEND_SIG_PRIV
            let by = signal::Sender {
                code: 0x80,
                pid: 0,
                uid: 0,
                value: 0,
                poll: false,
                times: (0, 0),
            };
            let _ = signal::send_thread_info(&t, SIGSTOP, Some(by));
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
            // In a ptrace stop, for when that is over.
            t.ptrace.interrupt.store(true, Ordering::SeqCst);
            signal::rouse(&t);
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
    // Its registers and FPU state are saved once it is off its CPU.
    t.wait_inactive();
    match req {
        PEEKTEXT | PEEKDATA => {
            let mut b = [0u8; 8];
            access_mm(&*traced_mm(&t)?, addr, &mut b, Access::ForceRead).map_err(|_| EIO)?;
            uaccess::write::<u64>(data, u64::from_le_bytes(b))?;
            Ok(0)
        }
        POKETEXT | POKEDATA => {
            let mut b = data.to_le_bytes();
            access_mm(&*traced_mm(&t)?, addr, &mut b, Access::Force).map_err(|_| EIO)?;
            Ok(0)
        }
        PEEKUSER => {
            if addr & 7 != 0 || addr >= USER_SIZE {
                return Err(EIO);
            }
            let i = (addr / 8) as usize;
            let v = if i < NREGS {
                get_regs(&t)[i]
            } else if addr >= USER_DR {
                get_debugreg(&t, ((addr - USER_DR) / 8) as usize)
            } else {
                0
            };
            uaccess::write::<u64>(data, v)?;
            Ok(0)
        }
        POKEUSER => {
            if addr & 7 != 0 || addr >= USER_SIZE {
                return Err(EIO);
            }
            let i = (addr / 8) as usize;
            if i < NREGS {
                let mut r = get_regs(&t);
                r[i] = data;
                set_regs(&t, &r);
                Ok(0)
            } else if addr >= USER_DR {
                set_debugreg(&t, ((addr - USER_DR) / 8) as usize, data)?;
                Ok(0)
            } else {
                Err(EIO)
            }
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
            uaccess::write_bytes(data, t.fpu_state().legacy())?;
            Ok(0)
        }
        SETFPREGS => {
            let mut b = [0u8; 512];
            uaccess::read_bytes(data, &mut b)?;
            set_fpregs(&t, &b);
            Ok(0)
        }
        SETSIGINFO => Ok(0),
        GET_SYSCALL_INFO => {
            let b = syscall_info(&t);
            let n = (addr as usize).min(b.len());
            uaccess::write_bytes(data, &b[..n])?;
            Ok(b.len() as u64)
        }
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
                    let mut b = *t.fpu_state().legacy();
                    if req == GETREGSET {
                        uaccess::write_bytes(base, &b[..n])?;
                    } else {
                        uaccess::read_bytes(base, &mut b[..n])?;
                        set_fpregs(&t, &b);
                    }
                    uaccess::write::<u64>(data + 8, n as u64)?;
                    Ok(0)
                }
                0x202 if super::switch::xcr0() != 0 => {
                    // NT_X86_XSTATE
                    let mut b = xstate(&t);
                    let n = (len as usize).min(b.len());
                    if req == GETREGSET {
                        uaccess::write_bytes(base, &b[..n])?;
                    } else {
                        // As Linux: the whole area, with a valid header.
                        if n < b.len() {
                            return Err(EFAULT);
                        }
                        uaccess::read_bytes(base, &mut b)?;
                        let f = t.fpu_state();
                        f.0[..b.len()].copy_from_slice(&b);
                        f.0[464..512].fill(0);
                        f.sanitize(true);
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
            // An attached one has none in a group stop.
            if group && !t.ptrace.st.lock().seized {
                return Err(EINVAL);
            }
            uaccess::write_bytes(data, &siginfo(&t))?;
            Ok(0)
        }
        CONT | SYSCALL | SINGLESTEP => {
            if data > 64 {
                return Err(EIO);
            }
            t.ptrace.sys.store(req == SYSCALL, Ordering::Relaxed);
            t.ptrace.step.store(req == SINGLESTEP, Ordering::Relaxed);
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
    // Linux's order: flags, the local iovecs (nothing to do if they are
    // empty), the remote ones (nothing to do if they cover no page), and
    // only then the target.
    if flags != 0 {
        return Err(EINVAL);
    }
    let read_iov = |base: u64, n: u64| -> KResult<Vec<(u64, usize)>> {
        if n > 1024 {
            return Err(EINVAL);
        }
        let mut v = Vec::new();
        for i in 0..n {
            let [b, l]: [u64; 2] = uaccess::read(base + i * 16)?;
            if (l as i64) < 0 {
                return Err(EINVAL);
            }
            v.push((b, l as usize));
        }
        Ok(v)
    };
    let local = read_iov(liov, lcnt)?;
    if local.iter().all(|x| x.1 == 0) {
        return Ok(0);
    }
    let remote = read_iov(riov, rcnt)?;
    if remote.iter().all(|x| x.1 == 0) {
        return Ok(0);
    }
    // Any thread id works, as on Linux.
    let t = match crate::pidns::find_task(pid) {
        Some(t) => t,
        None => crate::pidns::find_process(pid)
            .and_then(|p| p.main_thread())
            .ok_or(ESRCH)?,
    };
    use super::cred;
    let mm = cred::access_to(&t.process, cred::may_access, || t.mm())?.ok_or(EPERM)?;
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
                .and_then(|_| access_mm(&mm, ra, &mut buf[..n], Access::Write))
        } else {
            access_mm(&mm, ra, &mut buf[..n], Access::Read)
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
