//! POSIX signals with Linux x86_64 rt_sigframe layout.
use super::{ChildEvent, Process, State, Task, current};
use crate::arch::TrapFrame;
use crate::errno::*;
use crate::uaccess;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

pub type SigSet = u64;

pub const SIGHUP: u32 = 1;
pub const SIGINT: u32 = 2;
pub const SIGQUIT: u32 = 3;
pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGABRT: u32 = 6;
pub const SIGBUS: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGKILL: u32 = 9;
pub const SIGUSR1: u32 = 10;
pub const SIGSEGV: u32 = 11;
pub const SIGUSR2: u32 = 12;
pub const SIGPIPE: u32 = 13;
pub const SIGALRM: u32 = 14;
pub const SIGTERM: u32 = 15;
pub const SIGCHLD: u32 = 17;
pub const SIGCONT: u32 = 18;
pub const SIGSTOP: u32 = 19;
pub const SIGTSTP: u32 = 20;
pub const SIGTTIN: u32 = 21;
pub const SIGTTOU: u32 = 22;
pub const SIGURG: u32 = 23;
pub const SIGXCPU: u32 = 24;
pub const SIGXFSZ: u32 = 25;
pub const SIGVTALRM: u32 = 26;
pub const SIGPROF: u32 = 27;
pub const SIGWINCH: u32 = 28;
pub const SIGIO: u32 = 29;
pub const SIGPWR: u32 = 30;
pub const SIGSYS: u32 = 31;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

pub const SA_NOCLDSTOP: u64 = 1;
pub const SA_NOCLDWAIT: u64 = 2;
pub const SA_SIGINFO: u64 = 4;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;
pub const SA_RESTORER: u64 = 0x0400_0000;

pub const fn bit(sig: u32) -> SigSet {
    1 << (sig - 1)
}
pub const UNBLOCKABLE: SigSet = bit(SIGKILL) | bit(SIGSTOP);
const STOP_SET: SigSet = bit(SIGSTOP) | bit(SIGTSTP) | bit(SIGTTIN) | bit(SIGTTOU);

#[derive(Clone, Copy, Default, Debug)]
#[repr(C)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: SigSet,
}

#[derive(Clone, Copy, Default)]
pub struct AltStack {
    pub sp: u64,
    pub flags: i32,
    pub size: u64,
}

#[derive(PartialEq, Eq)]
enum Default_ {
    Term,
    Ign,
    Core,
    Stop,
    Cont,
}

fn default_action(sig: u32) -> Default_ {
    match sig {
        SIGCHLD | SIGURG | SIGWINCH => Default_::Ign,
        SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => Default_::Stop,
        SIGCONT => Default_::Cont,
        SIGQUIT | SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGXCPU | SIGXFSZ
        | SIGSYS => Default_::Core,
        32..=64 => Default_::Term,
        _ => Default_::Term,
    }
}

/// True if a signal sent to `p` would be discarded immediately.
fn ignored(p: &Process, sig: u32) -> bool {
    let a = p.sig.lock().actions[sig as usize];
    a.handler == SIG_IGN || (a.handler == SIG_DFL && default_action(sig) == Default_::Ign)
}

/// Whether `sig`, sent to `p`, is dropped as ignored: no one `keeps` it. The
/// two are looked at apart, so what is ignored must be so before and after:
/// it may be handled first and then opened.
fn dropped(p: &Process, sig: u32, keeps: impl Fn() -> bool) -> bool {
    ignored(p, sig) && !keeps() && ignored(p, sig)
}

/// A synchronous fault (exception) signal's siginfo details.
#[derive(Clone, Copy)]
pub struct Fault {
    pub sig: u32,
    pub code: i32,
    pub addr: u64,
    /// SIGSYS from seccomp: si_syscall, si_arch, si_errno.
    pub seccomp: Option<(i32, u32, i32)>,
}

pub const SI_USER: i32 = 0;
pub const SI_QUEUE: i32 = -1;
pub const SI_TKILL: i32 = -6;

/// Who sent a signal (kill, tgkill, sigqueue): siginfo si_code, si_pid (in
/// the receiver's PID namespace), si_uid and si_value.
#[derive(Clone, Copy, Default)]
pub struct Sender {
    pub code: i32,
    pub pid: u32,
    pub uid: u32,
    pub value: u64,
    /// SIGPOLL details (fasync): si_band in pid/uid, si_fd in value.
    pub poll: bool,
    /// A child's si_utime and si_stime.
    pub times: (u64, u64),
}

/// A signal instance queued with details in a pending set (thread or
/// process): a POSIX timer notification or a sender's siginfo.
#[derive(Clone, Copy)]
pub struct Note {
    pub signo: u32,
    pub kind: NoteKind,
}

#[derive(Clone, Copy)]
pub enum NoteKind {
    Timer { id: i32, value: u64 },
    Sender(Sender),
}

impl Note {
    fn timer_id(&self) -> Option<i32> {
        match self.kind {
            NoteKind::Timer { id, .. } => Some(id),
            NoteKind::Sender(_) => None,
        }
    }
}

/// Details of a dequeued signal.
#[derive(Clone, Copy)]
pub enum Info {
    Timer(super::itimer::TimerInfo),
    Sender(Sender),
}

// Each pending set has three parts kept in sync under its lock: `bits`
// (what everyone reads), `plain` (ordinary signals) and `notes` (timers).
fn set_bits(bits: &mut SigSet, plain: SigSet, notes: &[Note]) {
    *bits = plain | notes.iter().fold(0, |m, n| m | bit(n.signo));
}

/// Standard (non-RT) signals don't queue: a second instance is dropped.
fn coalesces(bits: SigSet, sig: u32) -> bool {
    sig < 32 && bits & bit(sig) != 0
}

/// Make an ordinary `sig` pending for thread `i`.
pub fn raise_thread(i: &mut super::TaskInner, sig: u32) {
    i.plain |= bit(sig);
    set_bits(&mut i.pending, i.plain, &i.notes);
}

fn flush_set(
    bits: &mut SigSet,
    plain: &mut SigSet,
    notes: &mut alloc::vec::Vec<Note>,
    mask: SigSet,
    gone: &mut alloc::vec::Vec<i32>,
) {
    *plain &= !mask;
    notes.retain(|n| {
        let keep = mask & bit(n.signo) == 0;
        if !keep && let Some(id) = n.timer_id() {
            gone.push(id);
        }
        keep
    });
    set_bits(bits, *plain, notes);
}

/// Discard pending signals in `mask` (thread sets too if `threads`),
/// including timer notifications, whose timers may then fire again.
pub fn flush(p: &Process, mask: SigSet, threads: bool) {
    let mut gone = alloc::vec::Vec::new();
    {
        let mut s = p.sig.lock();
        let s = &mut *s;
        flush_set(
            &mut s.shared_pending,
            &mut s.shared_plain,
            &mut s.shared_notes,
            mask,
            &mut gone,
        );
    }
    if threads {
        for t in p.threads.lock().iter() {
            let mut i = t.inner.lock();
            let i = &mut *i;
            flush_set(&mut i.pending, &mut i.plain, &mut i.notes, mask, &mut gone);
        }
    }
    for id in gone {
        super::itimer::unqueue(p, id);
    }
}

/// Drop queued notifications of timer `id` (all timers if None) after the
/// timer was deleted.
pub fn purge_timer_notes(p: &Process, id: Option<i32>) {
    let keep = |n: &Note| match n.timer_id() {
        Some(t) => id.is_some_and(|x| x != t),
        None => true,
    };
    {
        let mut s = p.sig.lock();
        let s = &mut *s;
        s.shared_notes.retain(keep);
        set_bits(&mut s.shared_pending, s.shared_plain, &s.shared_notes);
    }
    for t in p.threads.lock().iter() {
        let mut i = t.inner.lock();
        let i = &mut *i;
        i.notes.retain(keep);
        set_bits(&mut i.pending, i.plain, &i.notes);
    }
}

/// Take pending `sig` for `t` from its own set if pending there, else from
/// the process's. An ordinary instance goes first; otherwise the oldest timer
/// notification for `sig` is consumed and its details returned.
pub fn take_pending(
    t: &Task,
    i: &mut super::TaskInner,
    s: &mut super::SigState,
    sig: u32,
) -> Option<Info> {
    let (bits, plain, notes) = if i.pending & bit(sig) != 0 {
        (&mut i.pending, &mut i.plain, &mut i.notes)
    } else {
        (
            &mut s.shared_pending,
            &mut s.shared_plain,
            &mut s.shared_notes,
        )
    };
    let info = if *plain & bit(sig) != 0 {
        *plain &= !bit(sig);
        None
    } else {
        notes
            .iter()
            .position(|n| n.signo == sig)
            .map(|k| notes.remove(k))
            .map(|n| match n.kind {
                NoteKind::Timer { id, value } => {
                    Info::Timer(super::itimer::consumed(&t.process, id, value))
                }
                NoteKind::Sender(s) => Info::Sender(s),
            })
    };
    set_bits(bits, *plain, notes);
    info
}

/// Queue a timer notification at its actual target (`t`, else the process).
/// Returns false if nothing was queued: the target discards the signal
/// (ignored and not blocked) or a standard signal is already pending there.
pub fn send_timer(p: &Arc<Process>, t: Option<&Arc<Task>>, note: Note) -> bool {
    let sig = note.signo;
    if p.zombie.lock().is_some() {
        return false;
    }
    job_control(p, sig);
    match t {
        Some(t) => {
            if thread_drops(t, sig) {
                return false;
            }
            {
                let mut i = t.inner.lock();
                let i = &mut *i;
                if coalesces(i.pending, sig) {
                    return false;
                }
                i.notes.push(note);
                set_bits(&mut i.pending, i.plain, &i.notes);
            }
            p.sig_head.wake(0);
            settle(p, Some(t), None, sig);
            kick(t, sig);
        }
        None => {
            if dropped(p, sig, || blocked_anywhere(p, sig)) {
                return false;
            }
            {
                let mut s = p.sig.lock();
                let s = &mut *s;
                if coalesces(s.shared_pending, sig) {
                    return false;
                }
                s.shared_notes.push(note);
                s.takers[sig as usize] = UNPICKED;
                set_bits(&mut s.shared_pending, s.shared_plain, &s.shared_notes);
            }
            p.sig_head.wake(0);
            settle(p, None, None, sig);
            wake_taker(p, None, sig);
        }
    }
    true
}

/// Whether `t` keeps an ignored `sig`: it has it blocked, but for a
/// sigtimedwait maybe, or a tracer (sig_ignored).
fn keeps(t: &Task, sig: u32) -> bool {
    kept(t, &t.inner.lock(), sig)
}

fn kept(t: &Task, i: &super::TaskInner, sig: u32) -> bool {
    (i.sigmask | i.real_blocked) & bit(sig) != 0 || t.ptrace.traced.load(Ordering::Relaxed)
}

/// Whether `sig`, sent to `t` alone, is dropped as ignored: its mask and the
/// handler in one look.
fn thread_drops(t: &Task, sig: u32) -> bool {
    let i = t.inner.lock();
    !kept(t, &i, sig) && ignored(&t.process, sig)
}

fn blocked_anywhere(p: &Process, sig: u32) -> bool {
    p.threads.lock().iter().any(|t| keeps(t, sig))
}

/// No thread's number: which takes the signal is about to be known.
pub const UNPICKED: u32 = u32::MAX;

/// Whether `t` is one to take `sig` (wants_signal): not one that has another
/// to look at first.
fn wants(t: &Task, sig: u32) -> bool {
    if t.exiting.load(Ordering::SeqCst) {
        return false;
    }
    let i = t.inner.lock();
    let others = (i.pending | t.process.sig.lock().shared_pending) & !i.sigmask & !bit(sig);
    sig == SIGKILL
        || i.sigmask & bit(sig) == 0
            && t.state() != State::Stopped
            && (t.on_cpu.load(Ordering::Relaxed) || others == 0 || !t.told.load(Ordering::Relaxed))
}

/// The one of `threads` to take process-directed `sig`: `via`, the one it was
/// sent through (else the first), then from the last one picked on.
fn pick<'a>(
    p: &Process,
    via: Option<&'a Arc<Task>>,
    threads: &'a [Arc<Task>],
    sig: u32,
) -> Option<&'a Arc<Task>> {
    let first = via.or_else(|| threads.iter().find(|t| t.tid() == p.pid));
    first.filter(|t| wants(t, sig)).or_else(|| {
        let last = p.sig.lock().picked;
        let at = threads.iter().position(|t| t.tid() == last).unwrap_or(0);
        let mut ring = threads.iter().cycle().skip(at).take(threads.len());
        ring.find(|t| wants(t, sig))
    })
}

/// Pick and wake the thread to take `sig` (complete_signal).
fn wake_taker(p: &Process, via: Option<&Arc<Task>>, sig: u32) {
    let open =
        |t: &Arc<Task>| !t.exiting.load(Ordering::SeqCst) && t.inner.lock().sigmask & bit(sig) == 0;
    for _ in 0..8 {
        let threads = p.threads.lock().clone();
        let t = pick(p, via, &threads, sig).cloned();
        let first = via.map_or(p.pid, |t| t.tid());
        if let Some(t) = t.as_ref().filter(|t| t.tid() != first) {
            p.sig.lock().picked = t.tid();
        }
        p.sig.lock().takers[sig as usize] = t.as_ref().map_or(0, |t| t.tid());
        let Some(t) = t else {
            // All have others to look at: any of them may take it, and one
            // may block it before. Or it is blocked everywhere: any thread
            // may be waiting for it (signalfd).
            let any = threads.iter().any(open);
            for t in threads.iter().filter(|t| !any || open(t)) {
                kick(t, sig);
            }
            return;
        };
        kick(&t, sig);
        // It may have blocked it before it was the one to pass it on; not if
        // it took it already, and has it blocked for the handler.
        let left = {
            let s = p.sig.lock();
            s.shared_pending & bit(sig) != 0 && s.takers[sig as usize] == t.tid()
        };
        if !left || open(&t) {
            return;
        }
    }
    p.sig.lock().takers[sig as usize] = 0;
    p.threads.lock().iter().for_each(|t| kick(t, sig));
}

/// The caller blocked signals, or is `ending`: those of its process it was
/// picked for go to other threads (retarget_shared_pending). Those it
/// unblocked it looks at (recalc_sigpending).
pub fn mask_changed(ending: bool) {
    let t = current();
    if ending && t.process.group_exiting.load(Ordering::Relaxed) {
        return;
    }
    let (lost, all) = {
        let i = t.inner.lock();
        let s = t.process.sig.lock();
        if s.shared_pending == 0 {
            return;
        }
        if !ending && s.shared_pending & !i.sigmask != 0 {
            t.told.store(true, Ordering::Relaxed);
        }
        let gone = if ending { !0 } else { i.sigmask };
        (s.shared_pending & gone, s.takers)
    };
    for sig in 1..65u32 {
        if lost & bit(sig) != 0 && all[sig as usize] == t.tid() {
            wake_taker(&t.process, None, sig);
        }
    }
}

/// Job-control side effects of sending `sig` to `p` (any source, timers
/// included): SIGCONT resumes a stopped process and drops pending stops; a
/// stop signal drops a pending SIGCONT. SIGKILL ends a stop once queued
/// (settle): before, the process would run on.
fn job_control(p: &Arc<Process>, sig: u32) {
    if sig == SIGCONT && !p.ending() {
        // Resume a stopped process; drop pending stop signals. Its threads
        // wake once the parent is told: one with a tracer stops again and
        // tells that.
        let mut woken = alloc::vec::Vec::new();
        let was = {
            let _s = p.stopping.lock();
            let was = stop_ended(p);
            if was {
                *p.event.lock() = ChildEvent::Continued;
            }
            flush(p, STOP_SET, true);
            for t in p.threads.lock().iter() {
                t.stop.store(false, Ordering::SeqCst);
                t.stop_taken.store(false, Ordering::SeqCst);
                t.in_stop.store(false, Ordering::SeqCst);
                // A seized one tells its tracer (ptrace_trap_notify).
                if super::ptrace::notify_cont(t) && t.state() == State::Interruptible {
                    woken.push(t.clone());
                }
                if t.state() == State::Stopped {
                    t.set_state(State::Interruptible);
                    woken.push(t.clone());
                }
            }
            was
        };
        if was {
            notify_parent(p, (6, SIGCONT as i32));
        }
        woken.iter().for_each(super::wake);
    }
    if STOP_SET & bit(sig) != 0 {
        flush(p, bit(SIGCONT), true);
    }
}

/// Send a signal to a whole process.
pub fn send_process(p: &Arc<Process>, sig: u32) {
    let _ = send_process_info(p, sig, None);
}

/// Queue `sig` with sender details in a set: a real-time signal queues
/// every instance (EAGAIN past RLIMIT_SIGPENDING); a standard one is
/// dropped while pending, and loses its details when the queue is full.
fn queue(
    bits: &mut SigSet,
    plain: &mut SigSet,
    notes: &mut alloc::vec::Vec<Note>,
    sig: u32,
    info: Option<Sender>,
    max: u64,
) -> KResult<bool> {
    if coalesces(*bits, sig) {
        return Ok(false);
    }
    // `max`: the recipient's RLIMIT_SIGPENDING (counted per queue here, per
    // user on Linux); standard signals from kill/tgkill ignore it. Past it,
    // a real-time signal fails unless from kill (then queued without
    // details).
    let room = |s: &Sender| (sig < 32 && s.code >= 0) || (notes.len() as u64) < max;
    match info {
        Some(s) if room(&s) => notes.push(Note {
            signo: sig,
            kind: NoteKind::Sender(s),
        }),
        Some(s) if sig >= 32 && s.code != SI_USER => return Err(EAGAIN),
        _ => *plain |= bit(sig),
    }
    set_bits(bits, *plain, notes);
    Ok(true)
}

/// send_process with the sender's details (kill, sigqueue).
pub fn send_process_info(p: &Arc<Process>, sig: u32, info: Option<Sender>) -> KResult<()> {
    send_process_via(p, None, sig, info)
}

/// send_process_info to the process of thread `via`, which takes it if it can.
pub fn send_process_via(
    p: &Arc<Process>,
    via: Option<&Arc<Task>>,
    sig: u32,
    info: Option<Sender>,
) -> KResult<()> {
    if sig == 0 || sig > 64 || p.zombie.lock().is_some() || too_late(p, sig) {
        return Ok(());
    }
    job_control(p, sig);
    // Blocked signals are queued even if ignored: the disposition may change
    // before they are unblocked, and signalfd/sigwait read them.
    // Tracers see ignored signals too.
    if dropped(p, sig, || blocked_anywhere(p, sig)) {
        return Ok(());
    }
    let max = p.rlimits.lock()[11].0;
    {
        let mut s = p.sig.lock();
        let s = &mut *s;
        let n = &mut s.shared_notes;
        if !queue(
            &mut s.shared_pending,
            &mut s.shared_plain,
            n,
            sig,
            info,
            max,
        )? {
            return Ok(());
        }
        s.takers[sig as usize] = UNPICKED;
    }
    // signalfd readiness.
    p.sig_head.wake(0);
    settle(p, None, via, sig);
    wake_taker(p, via, sig);
    Ok(())
}

/// End one thread, if its process or an exec has decided so.
pub fn kill_thread(t: &Arc<Task>) {
    raise_thread(&mut t.inner.lock(), SIGKILL);
    kick(t, SIGKILL);
}

/// `sig` was queued for `p`, or its thread `to`: if it is sure to end the
/// process, that is settled now, whatever comes later (complete_signal).
/// `via`: the thread `p` was named by, if not its first.
fn settle(p: &Process, to: Option<&Arc<Task>>, via: Option<&Arc<Task>>, sig: u32) {
    let ends = sig == SIGKILL
        || matches!(default_action(sig), Default_::Term)
            && p.sig.lock().actions[sig as usize].handler == SIG_DFL
            && !crate::syscall::proc::is_ns_init(p);
    if !ends || p.group_exiting.load(Ordering::Relaxed) || p.fatal.load(Ordering::Relaxed) != 0 {
        return;
    }
    let threads = p.threads.lock().clone();
    let first = to
        .or(via)
        .or_else(|| threads.iter().find(|t| t.tid() == p.pid));
    let traced = |t: &Arc<Task>| t.ptrace.traced.load(Ordering::Relaxed);
    if sig != SIGKILL && first.is_some_and(traced) {
        return;
    }
    // In one look: it is still pending and fatal, and `t` has it open. One in
    // sigtimedwait has it blocked by one of the two masks at any time.
    let ends = |t: &Arc<Task>| {
        wants(t, sig)
            && (sig == SIGKILL || {
                let i = t.inner.lock();
                let s = p.sig.lock();
                let pending = to.map_or(s.shared_pending, |_| i.pending);
                pending & !(i.sigmask | i.real_blocked) & bit(sig) != 0
                    && s.actions[sig as usize].handler == SIG_DFL
            })
    };
    let taken = match to {
        Some(t) => ends(t),
        None if sig == SIGKILL => threads.iter().any(ends),
        None => pick(p, via, &threads, sig).is_some_and(ends),
    };
    if taken
        && (p.fatal)
            .compare_exchange(0, sig, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
    {
        // As the list is now: no thread joins it any more (do_clone).
        let threads = p.threads.lock().clone();
        threads.iter().for_each(kill_thread);
    }
}

/// Send to one thread.
pub fn send_thread(t: &Arc<Task>, sig: u32) {
    let _ = send_thread_info(t, sig, None);
}

/// send_thread with the sender's details (tgkill, rt_tgsigqueueinfo).
pub fn send_thread_info(t: &Arc<Task>, sig: u32, info: Option<Sender>) -> KResult<()> {
    if sig == 0 || sig > 64 || too_late(&t.process, sig) {
        return Ok(());
    }
    job_control(&t.process, sig);
    if sig != SIGKILL && thread_drops(t, sig) {
        return Ok(());
    }
    let max = t.process.rlimits.lock()[11].0;
    {
        let mut i = t.inner.lock();
        let i = &mut *i;
        if !queue(&mut i.pending, &mut i.plain, &mut i.notes, sig, info, max)? {
            return Ok(());
        }
    }
    t.process.sig_head.wake(0);
    settle(&t.process, Some(t), None, sig);
    kick(t, sig);
    Ok(())
}

/// The current task as the sender of `sig` to `target` (kill: SI_USER,
/// tgkill: SI_TKILL).
pub fn sender(target: &Process, code: i32) -> Sender {
    let me = current();
    Sender {
        code,
        pid: target.ns.lock().pid.nr(me.pid()),
        uid: me.process.cred.lock().uid,
        value: 0,
        poll: false,
        times: (0, 0),
    }
}

/// Fill a 128-byte siginfo_t for `sig` being delivered (its queued details;
/// SI_USER otherwise).
pub fn fill_siginfo(sig: u32, info: Option<Info>, fault: Option<Fault>, b: &mut [u8]) {
    b[..128].fill(0);
    b[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
    if let Some(f) = fault {
        b[8..12].copy_from_slice(&f.code.to_le_bytes());
        b[16..24].copy_from_slice(&f.addr.to_le_bytes());
        if let Some((nr, arch, err)) = f.seccomp {
            b[4..8].copy_from_slice(&err.to_le_bytes());
            b[24..28].copy_from_slice(&nr.to_le_bytes());
            b[28..32].copy_from_slice(&arch.to_le_bytes());
        }
        return;
    }
    // Queued details win, whatever the signal number.
    if let Some(Info::Sender(s)) = info
        && s.times != (0, 0)
    {
        b[32..40].copy_from_slice(&s.times.0.to_le_bytes());
        b[40..48].copy_from_slice(&s.times.1.to_le_bytes());
    }
    if let Some((code, a, b2, value)) = info.map(info_fields) {
        b[8..12].copy_from_slice(&code.to_le_bytes());
        b[16..20].copy_from_slice(&a.to_le_bytes());
        b[20..24].copy_from_slice(&b2.to_le_bytes());
        b[24..32].copy_from_slice(&value.to_le_bytes());
    }
}

/// (si_code, first u32 at offset 16, second at 20, si_value) of queued
/// details: timer (si_tid, si_overrun) or sender (si_pid, si_uid).
pub fn info_fields(i: Info) -> (i32, u32, u32, u64) {
    match i {
        Info::Timer((id, overrun, value)) => (-2, id as u32, overrun, value), // SI_TIMER
        Info::Sender(s) => (s.code, s.pid, s.uid, s.value),
    }
}

fn kick(t: &Arc<Task>, sig: u32) {
    t.told.store(true, Ordering::Relaxed);
    if sig == SIGKILL && t.state() == State::Stopped {
        // wake() leaves stopped tasks alone; SIGKILL ends any stop.
        t.set_state(State::Interruptible);
    }
    let killable = sig == SIGKILL
        && t.state() == State::Uninterruptible
        && t.killable.load(core::sync::atomic::Ordering::Acquire);
    if t.state() == State::Interruptible || killable {
        super::wake(t);
    } else {
        super::kick_running(t);
    }
}

/// `t` acts on SIGKILL, which isn't pending for it any more.
pub fn take_kill(t: &Task) {
    let mut i = t.inner.lock();
    let i = &mut *i;
    i.plain &= !bit(SIGKILL);
    i.notes.retain(|n| n.signo != SIGKILL);
    set_bits(&mut i.pending, i.plain, &i.notes);
}

/// A process that is ending takes no more signals (prepare_signal),
/// but SIGKILL for one dumping core.
fn too_late(p: &Process, sig: u32) -> bool {
    p.ending() && !(sig == SIGKILL && p.dumping.load(Ordering::SeqCst))
}

/// SIGKILL is pending for `t` itself: it is given to every thread once, as the
/// process's end is settled.
pub fn thread_killed(t: &Task) -> bool {
    t.inner.lock().pending & bit(SIGKILL) != 0
}

/// SIGKILL is pending for `t` (or its process).
pub fn fatal_pending(t: &Task) -> bool {
    t.inner.lock().pending & bit(SIGKILL) != 0
        || t.process.sig.lock().shared_pending & bit(SIGKILL) != 0
}

/// A signal sent by the current process that the init of a PID namespace
/// drops (Linux SIGNAL_UNKILLABLE): one it has no handler for, unless
/// SIGKILL or SIGSTOP from an ancestor namespace (the initial namespace's
/// init has none, so it drops them all).
pub fn init_drops(target: &Arc<Process>, sig: u32) -> bool {
    let ns = target.ns.lock().pid.clone();
    if ns.nr(target.pid) != 1 || sig == 0 {
        return false;
    }
    // A blocked signal is queued, not ignored (Linux sig_ignored): its
    // handler may change before it is unblocked, or signalfd may read it.
    // Mask and handler in one look: `i` is held for both.
    let threads = target.threads.lock().clone();
    let first = threads.iter().find(|t| t.tid() == target.pid);
    let default = {
        let i = first.map(|t| t.inner.lock());
        if i.as_ref()
            .is_some_and(|i| (i.sigmask | i.real_blocked) & bit(sig) != 0)
        {
            return false;
        }
        target.sig.lock().actions[sig as usize].handler == SIG_DFL
    };
    let from_outside = ns.nr(current().pid()) == 0;
    let drops = default && !(from_outside && (sig == SIGKILL || sig == SIGSTOP));
    if drops {
        // SIGCONT continues it all the same (prepare_signal).
        job_control(target, sig);
    }
    drops
}

/// The process that `nr`, any of its threads' numbers, names for a signal, and
/// that thread, which takes it if it can; None: a zombie's.
pub fn by_number(nr: u32) -> Option<(Arc<Process>, Option<Arc<Task>>)> {
    if let Some(t) = crate::pidns::find_task(nr) {
        return Some((t.process.clone(), Some(t)));
    }
    Some((crate::pidns::find_process(nr)?, None))
}

/// kill(2): `pid` in the caller's PID namespace; -1 is every process it
/// can see except its namespace's init and itself.
pub fn kill_pid(pid: i32, sig: u32) -> KResult<()> {
    let me = current();
    let ns = crate::pidns::current();
    if pid == 0 {
        return kill_group(me.process.pgid(), sig);
    } else if pid < -1 {
        return kill_group(ns.global(pid.unsigned_abs()).ok_or(ESRCH)?, sig);
    }
    if pid > 0 {
        let (p, via) = by_number(pid as u32).ok_or(ESRCH)?;
        if sig > 64 {
            return Err(EINVAL);
        }
        if !super::cred::may_signal(&me.process, &p, sig) {
            return Err(EPERM);
        }
        if init_drops(&p, sig) {
            return Ok(());
        }
        return send_process_via(&p, via.as_ref(), sig, Some(sender(&p, SI_USER)));
    }
    let targets: alloc::vec::Vec<Arc<Process>> = crate::pidns::visible_processes()
        .into_iter()
        .filter(|p| ns.nr(p.pid) > 1 && p.pid != me.pid() && p.zombie.lock().is_none())
        .collect();
    // kill(-1) in the first pid namespace always has targets on Linux (its
    // kernel threads), so it never gives ESRCH there.
    if targets.is_empty() && !ns.is_init() {
        return Err(ESRCH);
    }
    // kill(-1) ignores EPERM.
    send_all(targets, sig, true)
}

/// Every member of the group `pg` (a global id), even outside the caller's
/// namespace: Linux signals the group itself (struct pid), not numbers.
pub fn kill_group(pg: u32, sig: u32) -> KResult<()> {
    let targets: alloc::vec::Vec<Arc<Process>> = super::all_processes()
        .into_iter()
        .filter(|p| p.pgid() == pg && p.zombie.lock().is_none())
        .collect();
    if targets.is_empty() {
        return Err(ESRCH);
    }
    send_all(targets, sig, false)
}

/// Only permitted targets get `sig`: EPERM if there were none, unless `any`.
fn send_all(targets: alloc::vec::Vec<Arc<Process>>, sig: u32, mut any: bool) -> KResult<()> {
    let me = current();
    if sig > 64 {
        return Err(EINVAL);
    }
    for p in targets {
        if super::cred::may_signal(&me.process, &p, sig) {
            any = true;
            if !init_drops(&p, sig) {
                send_process_info(&p, sig, Some(sender(&p, SI_USER)))?;
            }
        }
    }
    if any { Ok(()) } else { Err(EPERM) }
}

/// SIGCHLD to `to`, the parent or tracer of `p`: its thread `tid` stopped or
/// went on. `what`: si_code and si_status (do_notify_parent_cldstop).
pub fn tell_stop(to: &Arc<Process>, p: &Process, tid: u32, what: (i32, i32)) {
    let a = to.sig.lock().actions[SIGCHLD as usize];
    if a.handler != SIG_IGN && a.flags & SA_NOCLDSTOP == 0 {
        // The thread's own time, unlike at the end.
        let t = p.threads.lock().iter().find(|t| t.tid() == tid).cloned();
        let times = t.map_or((0, 0), |t| t.times.get());
        let _ = send_process_info(to, SIGCHLD, Some(child_info(to, p, tid, what, times)));
    }
}

/// A child's siginfo for `to`, with the CPU time (ns) it used.
fn child_info(
    to: &Process,
    p: &Process,
    tid: u32,
    (code, status): (i32, i32),
    (user, sys): (u64, u64),
) -> Sender {
    /// Of a clock tick (USER_HZ).
    const NS: u64 = 10_000_000;
    let ns = to.ns.lock().clone();
    Sender {
        code,
        pid: ns.pid.nr(tid),
        uid: ns.user.munge(p.cred.lock().uid, false),
        value: status as u32 as u64,
        poll: false,
        times: (user / NS, sys / NS),
    }
}

/// Tell the parent of `p` that it stopped or goes on (`what`: as
/// `tell_stop`'s).
fn notify_parent(p: &Arc<Process>, what: (i32, i32)) {
    if let Some(parent) = p.parent() {
        tell_stop(&parent, p, p.pid, what);
        parent.child_changed();
    }
}

/// `p` ended with wait status `st`: `sig` to `parent` (do_notify_parent).
pub fn notify_exit(p: &Process, parent: &Arc<Process>, sig: u32, st: i32) {
    notify_end(p, p.pid, super::acct::process_ticks(p), parent, sig, st);
}

/// Thread `t` ended: SIGCHLD to its tracer.
pub fn notify_thread_exit(t: &Task, tracer: &Arc<Process>, st: i32) {
    let (mut user, mut sys) = t.process.dead_times.get();
    if t.tid() != t.process.pid {
        // Not among those yet, unlike the first thread's.
        let own = t.times.get();
        (user, sys) = (user + own.0, sys + own.1);
    }
    notify_end(&t.process, t.tid(), (user, sys), tracer, SIGCHLD, st);
}

fn notify_end(p: &Process, tid: u32, times: (u64, u64), to: &Arc<Process>, sig: u32, st: i32) {
    let what = if st & 0x7f == 0 {
        (1, (st >> 8) & 0xff) // CLD_EXITED
    } else if st & 0x80 != 0 {
        (3, st & 0x7f) // CLD_DUMPED
    } else {
        (2, st & 0x7f) // CLD_KILLED
    };
    // A child can't kill or stop the init of a PID namespace.
    let spared = matches!(sig, SIGKILL | SIGSTOP) && crate::syscall::proc::is_ns_init(to);
    if !spared {
        let _ = send_process_info(to, sig, Some(child_info(to, p, tid, what, times)));
    }
    to.child_changed();
}

/// The largest signal frame (AT_MINSIGSTKSZ): FPU/XSAVE state with its
/// magic and alignment, the frame, and its alignment.
pub fn frame_max() -> u64 {
    let fsize = if super::switch::xcr0() != 0 {
        super::switch::xsize() + 4
    } else {
        512
    };
    fsize as u64 + 63 + FRAME_SIZE + 15 + 8
}

// ---- frame layout ----
const UC_OFF: u64 = 8;
const MCTX_OFF: u64 = UC_OFF + 40;
const MASK_OFF: u64 = UC_OFF + 296;
const INFO_OFF: u64 = UC_OFF + 304;
const FRAME_SIZE: u64 = INFO_OFF + 128;

/// The signal of `want` a thread takes next: its own before its process's,
/// those a fault raises before others (dequeue_signal).
pub fn next(own: SigSet, shared: SigSet, want: SigSet) -> Option<u32> {
    let faults = [SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGSYS];
    let faults = faults.iter().fold(0, |m, &s| m | bit(s));
    let set = match own & want {
        0 => shared & want,
        m => m,
    };
    let set = match set & faults {
        0 => set,
        m => m,
    };
    (set != 0).then(|| set.trailing_zeros() + 1)
}

/// Pick a pending deliverable signal and dequeue it.
type Dequeued = (u32, Option<Info>, Option<Fault>);

fn dequeue(t: &Task) -> Option<Dequeued> {
    let mut i = t.inner.lock();
    let mut s = t.process.sig.lock();
    let kill = (i.pending | s.shared_pending) & bit(SIGKILL) != 0;
    let sig = match kill {
        true => Some(SIGKILL),
        false => next(i.pending, s.shared_for(t), !i.sigmask | UNBLOCKABLE),
    };
    let Some(sig) = sig else {
        t.told.store(false, Ordering::Relaxed);
        return None;
    };
    let info = take_pending(t, &mut i, &mut s, sig);
    let fault = i.fault.take_if(|f| f.sig == sig);
    // A tracer may make any signal a stop.
    if STOP_SET & bit(sig) != 0 || t.ptrace.traced.load(Ordering::Relaxed) {
        t.stop_taken.store(true, Ordering::SeqCst);
    }
    Some((sig, info, fault))
}

/// Deliver pending signals before returning to user mode.
const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;

pub fn handle_signals(tf: &mut TrapFrame) {
    // The mask from before a call like ppoll, back now, may open others.
    while handle_pending(tf) {}
}

/// Whether there may be more to look at.
fn handle_pending(tf: &mut TrapFrame) -> bool {
    let t = current();
    if t.process.group_exiting.load(Ordering::Relaxed) {
        super::exit::do_exit_thread();
    }
    // Linux de_thread(): while a group exec is in progress, the other
    // threads are marked for death — at their next signal check they
    // exit thread-only, and the group lives on through the execing one.
    let exec_tid = t.process.exec_task.load(Ordering::Acquire);
    if exec_tid != 0 && t.tid() != exec_tid {
        super::exit::do_exit_thread();
    }
    loop {
        if t.stop.load(Ordering::SeqCst) && !t.process.ending() {
            stop_here(tf);
            continue;
        }
        match super::ptrace::pending_traps(tf) {
            super::ptrace::Trap::None => {}
            super::ptrace::Trap::Done => continue,
            super::ptrace::Trap::Listen => {
                stay_stopped(t);
                continue;
            }
        }
        let Some((mut sig, mut timer, mut fault)) = dequeue(t) else {
            break;
        };
        if sig == SIGKILL {
            // de_thread(): a sibling already inside this loop must still
            // die thread-only — the execing thread waits for the last one.
            let et = t.process.exec_task.load(Ordering::Acquire);
            if et != 0 && t.tid() != et {
                super::exit::do_exit_thread();
            }
            let by = match t.process.fatal.load(Ordering::SeqCst) {
                0 => SIGKILL,
                by => by,
            };
            super::exit::exit_group(by as i32);
        }
        if super::ptrace::is_traced() {
            // Signal-delivery-stop: the tracer may suppress or replace it.
            let orig = sig;
            sig = super::ptrace::signal_stop(tf, sig, timer, fault);
            if sig != orig {
                (timer, fault) = (None, None); // replaced by the tracer
            }
            if sig == 0 {
                continue;
            }
            if sig == SIGKILL {
                // Same de_thread() re-check as above, post-ptrace-stop.
                let et = t.process.exec_task.load(Ordering::Acquire);
                if et != 0 && t.tid() != et {
                    super::exit::do_exit_thread();
                }
                super::exit::exit_group(sig as i32);
            }
            let mut i = t.inner.lock();
            if i.sigmask & bit(sig) != 0 {
                raise_thread(&mut i, sig);
                continue;
            }
        }
        let act = t.process.sig.lock().actions[sig as usize];
        match act.handler {
            SIG_IGN => continue,
            // A namespace's init gets no signal it has no handler for, even
            // one queued while blocked (init_drops); a fault still kills it.
            // SIGKILL and SIGSTOP are only queued if they may act.
            SIG_DFL
                if fault.is_none()
                    && sig != SIGSTOP
                    && crate::syscall::proc::is_ns_init(&t.process) =>
            {
                continue;
            }
            SIG_DFL => match default_action(sig) {
                Default_::Ign | Default_::Cont => continue,
                Default_::Stop => {
                    // SIGTSTP and the like don't stop a group nobody could
                    // continue.
                    if sig == SIGSTOP || !orphaned_pgrp(&t.process) {
                        begin_stop(t, sig);
                    }
                    continue;
                }
                Default_::Term => super::exit::exit_group(sig as i32),
                Default_::Core => {
                    // 0x80 (WCOREDUMP) only when a core file was written.
                    let core = super::coredump::dump(sig, fault);
                    let st = sig as i32 | if core { 0x80 } else { 0 };
                    t.process.exit_code.store(st, Ordering::SeqCst);
                    super::exit::exit_group(st)
                }
            },
            _ => {
                restart_syscall(tf, Some(act.flags & SA_RESTART != 0));
                // A handler runs: a later restart_syscall(2) has nothing to resume.
                t.inner.lock().restart = None;
                // Abort any active rseq critical section before pushing the signal frame.
                if !crate::syscall::rseq::notify_resume(tf) {
                    continue;
                }
                if setup_frame(t, tf, sig, timer, fault, &act).is_err() {
                    // As Linux force_sigsegv: killed by SIGSEGV (with core).
                    let core = super::coredump::dump(SIGSEGV, None);
                    let st = SIGSEGV as i32 | if core { 0x80 } else { 0 };
                    t.process.exit_code.store(st, Ordering::SeqCst);
                    super::exit::exit_group(st);
                }
                if act.flags & SA_RESETHAND != 0 {
                    t.process.sig.lock().actions[sig as usize] = SigAction::default();
                }
                // Another signal's handler runs before this one does.
            }
        }
    }
    // If no handler is to run: transparently restart interrupted syscalls.
    restart_syscall(tf, None);
    let saved = {
        let mut i = t.inner.lock();
        let saved = i.saved_mask.take();
        i.sigmask = saved.unwrap_or(i.sigmask);
        saved
    };
    if saved.is_some() {
        mask_changed(false);
    }
    saved.is_some() && t.signal_pending()
}

/// Linux's restart codes. `handler`: whether a handler is about to run,
/// and if so whether it has SA_RESTART.
fn restart_syscall(tf: &mut TrapFrame, handler: Option<bool>) {
    if tf.vector != crate::syscall::SYSCALL_VECTOR {
        return;
    }
    let r = tf.rax as i64;
    if !(-4095..0).contains(&r) {
        return;
    }
    let e = Errno(-r as i32);
    let restart = match e {
        ERESTARTSYS => handler != Some(false),
        ERESTARTNOINTR => true,
        ERESTARTNOHAND | ERESTART_RESTARTBLOCK => handler.is_none(),
        _ => return,
    };
    if !restart {
        tf.rax = (-(EINTR.0 as i64)) as u64;
    } else if e == ERESTART_RESTARTBLOCK {
        tf.rax = 219; // restart_syscall runs the saved continuation
        tf.rip -= 2;
    } else {
        tf.rax = tf.error; // original syscall number
        tf.rip -= 2;
    }
    tf.vector = 0; // only once
}

/// Stopped processes.
static STOPPED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// `p` is no longer stopped; whether it was.
pub fn stop_ended(p: &Process) -> bool {
    let was = p.stopped.swap(false, Ordering::SeqCst);
    if was {
        STOPPED.fetch_sub(1, Ordering::SeqCst);
    }
    was
}

/// `p` ended, or its parent `parent` did: if that leaves p's group with no
/// one to continue it and a member is stopped, all of it gets SIGHUP and
/// SIGCONT (kill_orphaned_pgrp).
pub fn orphan_check(p: &Process, parent: &Process) {
    let pg = p.pgid();
    if STOPPED.load(Ordering::SeqCst) == 0
        || parent.pgid() == pg
        || parent.sid() != p.sid()
        || !orphaned_pgrp(p)
    {
        return;
    }
    let mut group = super::all_processes();
    group.retain(|q| q.pgid() == pg && q.zombie.lock().is_none());
    if group.iter().any(|q| q.stopped.load(Ordering::SeqCst)) {
        for sig in [SIGHUP, SIGCONT] {
            group.iter().for_each(|q| send_process(q, sig));
        }
    }
}

/// `sig`, which `t` took, stops its process: every thread is to take part,
/// unless a SIGCONT came after it (do_signal_stop).
fn begin_stop(t: &Task, sig: u32) {
    let p = &t.process;
    let mut s = p.stopping.lock();
    if !t.stop_taken.swap(false, Ordering::SeqCst) || p.ending() {
        return;
    }
    if !p.stopped.swap(true, Ordering::SeqCst) {
        STOPPED.fetch_add(1, Ordering::SeqCst);
        *s = (sig, false);
    }
    for x in p.threads.lock().iter() {
        // One that listens to its tracer tells it of this stop too.
        let listens = x.ptrace.traced.load(Ordering::Relaxed);
        let there = x.in_stop.load(Ordering::SeqCst);
        if x.exiting.load(Ordering::SeqCst) || there && !listens {
            continue;
        }
        x.stop.store(true, Ordering::SeqCst);
        if there && x.state() == State::Stopped {
            x.set_state(State::Interruptible);
        }
        if x.tid() == t.tid() {
        } else if x.state() == State::Interruptible {
            super::wake(x);
        } else {
            super::kick_running(x);
        }
    }
}

/// The signal that stopped `p`, if it is stopped.
pub fn stopped_by(p: &Process) -> Option<u32> {
    let s = p.stopping.lock();
    p.stopped.load(Ordering::SeqCst).then_some(s.0)
}

/// Wake `t` from an interruptible sleep or its process's stop, but not from a
/// ptrace stop, which only its tracer ends.
pub fn rouse(t: &Arc<Task>) {
    let _s = t.process.stopping.lock();
    rouse_locked(t);
}

/// `rouse`, with the process's `stopping` held.
fn rouse_locked(t: &Arc<Task>) {
    if t.in_stop.load(Ordering::SeqCst) && t.state() == State::Stopped {
        t.set_state(State::Interruptible);
    }
    if t.state() == State::Interruptible {
        super::wake(t);
    }
}

/// `t`, whose tracer comes or goes, is to take part in the stop its process
/// is in, again if it did.
pub fn rejoin_stop(t: &Arc<Task>) {
    let p = &t.process;
    let _s = p.stopping.lock();
    if p.stopped.load(Ordering::SeqCst) && !p.ending() && !t.exiting.load(Ordering::SeqCst) {
        t.stop.store(true, Ordering::SeqCst);
        rouse_locked(t);
    }
}

/// `t` has stopped, or ends: the last one to tells the parent, unless that
/// traces it and hears by ptrace. False if the stop is over already.
pub fn join_stop(t: &Task) -> bool {
    let p = t.process.clone();
    let (tell, sig) = {
        let mut s = p.stopping.lock();
        if !t.stop.swap(false, Ordering::SeqCst) {
            return false;
        }
        // Not once it is over: SIGCONT has its own report.
        super::ptrace::joins_stop(t);
        let threads = p.threads.lock();
        let last = !(threads.iter()).any(|x| x.stop.load(Ordering::SeqCst));
        let first = threads.first().cloned();
        drop(threads);
        let last = last && p.stopped.load(Ordering::SeqCst) && !s.1 && !p.ending();
        s.1 |= last;
        let tell = last && !first.is_some_and(|f| super::ptrace::by_parent(&f));
        if tell {
            *p.event.lock() = ChildEvent::Stopped(s.0 as i32);
        }
        (tell, s.0)
    };
    if tell {
        notify_parent(&p, (5, sig as i32));
    }
    true
}

/// Take part in the stop of the current process, until SIGCONT or its end.
fn stop_here(tf: &mut TrapFrame) {
    let t = current();
    let sig = t.process.stopping.lock().0;
    if !join_stop(t) || super::ptrace::is_traced() && !super::ptrace::group_stop(tf, sig) {
        return;
    }
    stay_stopped(t);
}

/// Sleep until SIGCONT, the process's end, or an interrupt by the tracer.
fn stay_stopped(t: &Task) {
    let p = &t.process;
    loop {
        let irq = crate::sync::irq_save();
        let stays = {
            // Under the lock, as begin_stop counts who sleeps already: not
            // between a new stop's start and this thread's mark for it.
            let _s = p.stopping.lock();
            let stays = p.stopped.load(Ordering::SeqCst) && !t.stop.load(Ordering::SeqCst);
            t.in_stop.store(stays, Ordering::SeqCst);
            if stays {
                t.set_state(State::Stopped);
            }
            stays
        };
        // SIGKILL and PTRACE_INTERRUPT look at the state once they are noted.
        let called = fatal_pending(t) || super::ptrace::interrupted(t);
        if stays && !called {
            super::schedule();
        } else {
            super::set_running();
        }
        crate::sync::irq_restore(irq);
        if !stays || called {
            let _s = p.stopping.lock();
            t.in_stop.store(false, Ordering::SeqCst);
            return;
        }
    }
}

/// Whether no member of the process's group has its parent in another
/// group of the session, one that could continue it (will_become_orphaned_pgrp).
pub fn orphaned_pgrp(p: &Process) -> bool {
    let pg = p.pgid();
    !super::all_processes().iter().any(|q| {
        q.pgid() == pg
            && q.zombie.lock().is_none()
            && q.parent()
                .is_some_and(|x| x.pid != 1 && x.pgid() != pg && x.sid() == q.sid())
    })
}

fn setup_frame(
    t: &Task,
    tf: &mut TrapFrame,
    sig: u32,
    timer: Option<Info>,
    fault: Option<Fault>,
    act: &SigAction,
) -> KResult<()> {
    let (mask, alt) = {
        let i = t.inner.lock();
        (i.saved_mask.unwrap_or(i.sigmask), i.altstack)
    };
    // As Linux get_sigframe: on the alternate stack (already, or entering
    // it for SA_ONSTACK), a frame that would not fit is never written below
    // it; the caller kills the process with SIGSEGV instead.
    let within = |sp: u64| alt.size != 0 && sp > alt.sp && sp - alt.sp <= alt.size;
    let nested = within(tf.rsp);
    let entering = act.flags & SA_ONSTACK != 0 && alt.flags & 2 == 0 && alt.size != 0 && !nested;
    let mut sp = if entering {
        alt.sp + alt.size
    } else {
        tf.rsp - 128 // red zone
    };
    // FPU state, 64-aligned: with XSAVE, as Linux, the XSAVE area marked
    // by FP_XSTATE_MAGIC1 (software-reserved bytes) and MAGIC2 (after it).
    let xs = super::switch::xsize();
    let xsave = super::switch::xcr0() != 0;
    let fsize = if xsave { xs + 4 } else { 512 };
    sp = (sp - fsize as u64) & !63;
    let fp = sp;
    if (nested || entering) && !within(((fp - FRAME_SIZE) & !15) - 8) {
        return Err(EFAULT);
    }
    let mut fpu = super::switch::FpuState::new();
    fpu.save();
    if xsave {
        let sw = &mut fpu.0[464..512];
        sw.fill(0);
        sw[0..4].copy_from_slice(&FP_XSTATE_MAGIC1.to_le_bytes());
        sw[4..8].copy_from_slice(&(xs as u32 + 4).to_le_bytes());
        sw[8..16].copy_from_slice(&super::switch::xcr0().to_le_bytes());
        sw[16..20].copy_from_slice(&(xs as u32).to_le_bytes());
        uaccess::write_bytes(fp, &fpu.0[..xs])?;
        uaccess::write_bytes(fp + xs as u64, &FP_XSTATE_MAGIC2.to_le_bytes())?;
    } else {
        uaccess::write_bytes(fp, fpu.legacy())?;
    }
    sp = ((sp - FRAME_SIZE) & !15) - 8;
    let frame = sp;
    let mut buf = [0u8; FRAME_SIZE as usize];
    let put = |b: &mut [u8], off: u64, v: u64| {
        b[off as usize..off as usize + 8].copy_from_slice(&v.to_le_bytes())
    };
    put(&mut buf, 0, act.restorer);
    // ucontext: flags (UC_FP_XSTATE, UC_SIGCONTEXT_SS, UC_STRICT_RESTORE_SS
    // as Linux), link, stack
    put(&mut buf, UC_OFF, if xsave { 7 } else { 6 });
    put(&mut buf, UC_OFF + 16, alt.sp);
    buf[(UC_OFF + 24) as usize..(UC_OFF + 28) as usize].copy_from_slice(&alt.flags.to_le_bytes());
    put(&mut buf, UC_OFF + 32, alt.size);
    let regs = [
        tf.r8, tf.r9, tf.r10, tf.r11, tf.r12, tf.r13, tf.r14, tf.r15, tf.rdi, tf.rsi, tf.rbp,
        tf.rbx, tf.rdx, tf.rax, tf.rcx, tf.rsp, tf.rip, tf.rflags,
    ];
    for (i, r) in regs.iter().enumerate() {
        put(&mut buf, MCTX_OFF + i as u64 * 8, *r);
    }
    put(
        &mut buf,
        MCTX_OFF + 144,
        (tf.cs & 0xffff) | ((tf.ss & 0xffff) << 48),
    );
    put(&mut buf, MCTX_OFF + 152, tf.error);
    put(&mut buf, MCTX_OFF + 160, tf.vector);
    put(&mut buf, MCTX_OFF + 168, mask);
    put(
        &mut buf,
        MCTX_OFF + 176,
        fault.filter(|_| tf.vector == 14).map_or(0, |f| f.addr),
    ); // cr2
    put(&mut buf, MCTX_OFF + 184, fp);
    put(&mut buf, MASK_OFF, mask);
    fill_siginfo(
        sig,
        timer,
        fault,
        &mut buf[INFO_OFF as usize..INFO_OFF as usize + 128],
    );
    uaccess::write_bytes(frame, &buf)?;
    {
        let mut i = t.inner.lock();
        i.saved_mask = None;
        let mut m = i.sigmask | act.mask;
        if act.flags & SA_NODEFER == 0 {
            m |= bit(sig);
        }
        i.sigmask = m & !UNBLOCKABLE;
    }
    mask_changed(false);
    tf.rsp = frame;
    tf.rip = act.handler;
    tf.rdi = sig as u64;
    tf.rsi = frame + INFO_OFF;
    tf.rdx = frame + UC_OFF;
    tf.rax = 0;
    tf.rflags &= !(1 << 10 | 1 << 8); // DF, TF
    tf.cs = crate::arch::gdt::USER_CS as u64;
    tf.ss = crate::arch::gdt::USER_DS as u64;
    Ok(())
}

/// rt_sigreturn: restore context saved by `setup_frame`.
pub fn sigreturn(tf: &mut TrapFrame) -> KResult<()> {
    let frame = tf.rsp - 8;
    let mut buf = [0u8; FRAME_SIZE as usize];
    uaccess::read_bytes(frame, &mut buf)?;
    let get =
        |off: u64| u64::from_le_bytes(buf[off as usize..off as usize + 8].try_into().unwrap());
    let r = |i: u64| get(MCTX_OFF + i * 8);
    tf.r8 = r(0);
    tf.r9 = r(1);
    tf.r10 = r(2);
    tf.r11 = r(3);
    tf.r12 = r(4);
    tf.r13 = r(5);
    tf.r14 = r(6);
    tf.r15 = r(7);
    tf.rdi = r(8);
    tf.rsi = r(9);
    tf.rbp = r(10);
    tf.rbx = r(11);
    tf.rdx = r(12);
    tf.rax = r(13);
    tf.rcx = r(14);
    tf.rsp = r(15);
    tf.rip = r(16);
    // Only user-modifiable flags.
    let mask = 0x0000_0000_0025_4dd5u64;
    tf.rflags = (tf.rflags & !mask) | (r(17) & mask) | 0x202;
    tf.cs = crate::arch::gdt::USER_CS as u64;
    tf.ss = crate::arch::gdt::USER_DS as u64;
    tf.vector = 0; // not restartable
    let fp = get(MCTX_OFF + 184);
    if fp != 0 {
        // The XSAVE area if marked as such (both magics, our sizes), else
        // the legacy part with the rest in its initial state.
        let mut fpu = super::switch::FpuState::new();
        uaccess::read_bytes(fp, &mut fpu.0[..512])?;
        let xs = super::switch::xsize();
        let w = |o: usize| u32::from_le_bytes(fpu.0[o..o + 4].try_into().unwrap());
        let mut full = super::switch::xcr0() != 0
            && w(464) == FP_XSTATE_MAGIC1
            && w(468) as usize == xs + 4
            && w(480) as usize == xs;
        if full {
            let xf = u64::from_le_bytes(fpu.0[472..480].try_into().unwrap());
            let mut m2 = [0u8; 4];
            uaccess::read_bytes(fp + xs as u64, &mut m2)?;
            full = u32::from_le_bytes(m2) == FP_XSTATE_MAGIC2;
            if full {
                uaccess::read_bytes(fp + 512, &mut fpu.0[512..xs])?;
                // Only the features the frame says it holds.
                let bv = u64::from_le_bytes(fpu.0[512..520].try_into().unwrap()) & xf;
                fpu.0[512..520].copy_from_slice(&bv.to_le_bytes());
            }
        }
        if !full {
            fpu.0[512..].fill(0);
        }
        fpu.0[464..512].fill(0);
        fpu.sanitize(full);
        fpu.restore();
    }
    current().inner.lock().sigmask = get(MASK_OFF) & !UNBLOCKABLE;
    mask_changed(false);
    Ok(())
}
