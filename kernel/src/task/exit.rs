//! Thread and process exit.
use super::ptrace::Tracer;
use super::signal::{self, SIGCHLD};
use super::wait::WaitQueue;
use super::*;

/// Woken when any vfork child execs or exits.
pub static VFORK_WAIT: WaitQueue = WaitQueue::new();

/// Woken when a thread exits: an execing thread waits for the group's
/// other threads to go (Linux de_thread's notify_count).
pub static GROUP_EXEC_WAIT: WaitQueue = WaitQueue::new();

/// Terminate the whole thread group. `status` is a wait(2) status word.
/// Neither this nor do_exit_thread returns, so nothing owned in a caller's
/// frame is ever dropped: callers release what they hold first.
pub fn exit_group(status: i32) -> ! {
    let p = &current().process;
    if !p.group_exiting.swap(true, Ordering::SeqCst) {
        // A signal already settled how it ends.
        let status = match p.fatal.load(Ordering::SeqCst) {
            0 => status,
            by => by as i32,
        };
        p.exit_code.store(status, Ordering::Relaxed);
        // Once: another SIGKILL would end their PTRACE_EVENT_EXIT stops.
        if p.fatal.load(Ordering::SeqCst) == 0 {
            kill_others();
        }
    }
    do_exit_thread()
}

/// SIGKILL the process's other threads, for a core dump but those that were
/// ending already.
pub fn kill_others() {
    let t = current();
    let p = t.process.clone();
    let others: Vec<Arc<Task>> = p
        .threads
        .lock()
        .iter()
        .filter(|x| x.tid() != t.tid())
        .filter(|x| !(p.dumping.load(Ordering::SeqCst) && x.parked.load(Ordering::SeqCst)))
        .cloned()
        .collect();
    for o in others {
        signal::kill_thread(&o);
    }
}

pub fn release_vfork(t: &Task) {
    if !t.vfork_done.swap(true, Ordering::Relaxed) {
        VFORK_WAIT.wake_all();
    }
}

/// Exit the current thread; the process exits with the last thread.
pub fn do_exit_thread() -> ! {
    let t = current();
    let me = current_arc();
    let p = t.process.clone();
    let by = p.fatal.load(Ordering::SeqCst);
    if by != 0 && !p.group_exiting.load(Ordering::SeqCst) {
        p.exit_code.store(by as i32, Ordering::Relaxed);
    }
    let code = if p.group_exiting.load(Ordering::Relaxed) || p.threads.lock().len() == 1 {
        p.exit_code.load(Ordering::Relaxed)
    } else {
        0
    };
    super::ptrace::exit_event(code);
    crate::syscall::futex::exit_robust_list();
    crate::io_uring::exit();
    t.exiting.store(true, Ordering::SeqCst);
    super::signal::mask_changed(true);
    super::signal::join_stop(t);
    crate::syscall::futex::exit_pi(t.tid());
    let ctid = t.inner.lock().clear_child_tid;
    if ctid != 0 && !p.group_exiting.load(Ordering::Relaxed) {
        let _ = crate::uaccess::write::<u32>(ctid, 0);
        crate::syscall::futex::wake(ctid, 1);
    }
    release_vfork(t);
    super::ptrace::on_exit(&me, code);
    release_mm(t);
    // Close files now so pipe readers see EOF.
    let files = core::mem::take(&mut t.inner.lock().files);
    // The process's own table going away closes each descriptor (not a
    // table still shared, or left behind by a sibling's exec).
    if Arc::strong_count(&files) == 1 && p.threads.lock().len() == 1 {
        for e in files.lock().fds.iter().flatten() {
            e.file.node.flush();
        }
    }
    drop(files);
    // Its filters' users drop (a seccomp listener sees POLLHUP when none
    // are left).
    let filter = t.inner.lock().seccomp.filter.take();
    drop(filter);
    if t.tid() == p.pid {
        let facts = t.facts();
        *p.ended.lock() = Some(facts);
    }
    let (last, heir) = {
        let mut th = p.threads.lock();
        // In one go with leaving the list, for who adds them up.
        super::acct::thread_exited(t);
        th.retain(|x| x.tid() != t.tid());
        (th.is_empty(), th.first().map(|x| x.tid()))
    };
    release_fs(t);
    // Children this thread created now belong to another thread of the
    // group (Linux's real_parent is a thread): their parent-death signal.
    if let Some(heir) = heir {
        let mine: Vec<Arc<Process>> = p
            .children
            .lock()
            .iter()
            .filter(|c| c.parent_tid.load(Ordering::Relaxed) == t.tid())
            .cloned()
            .collect();
        for c in mine {
            c.parent_tid.store(heir, Ordering::Relaxed);
            send_pdeathsig(&c);
        }
    }
    if t.tid() == p.pid {
        // For who asks of it by the process's number.
        p.nice
            .store(t.nice.load(Ordering::Relaxed), Ordering::Relaxed);
        p.ioprio
            .store(t.ioprio.lock().load(Ordering::Relaxed), Ordering::Relaxed);
    }
    unregister_task(t);
    // An execing thread awaits the group's other threads here.
    GROUP_EXEC_WAIT.wake_all();
    crate::perf::exit(t);
    if last {
        process_exit(&p);
    }
    drop(p);
    let irq = crate::sync::irq_save();
    me.set_state(State::Dead);
    drop(me);
    schedule();
    crate::sync::irq_restore(irq);
    unreachable!("dead task scheduled");
}

/// Drop the thread's address space before the parent can see it exit, as
/// Linux exit_mm: shared memory attachments end (shm_nattch), and a zombie
/// has none. The thread runs on an empty address space until it is gone.
fn release_mm(t: &Task) {
    static EMPTY: crate::sync::SpinLock<Option<Arc<crate::mm::vm::Mm>>> =
        crate::sync::SpinLock::new(None);
    let empty = {
        let mut e = EMPTY.lock();
        if e.is_none() {
            *e = crate::mm::vm::Mm::new().ok();
        }
        e.clone()
    };
    let Some(empty) = empty else {
        return;
    };
    super::acct::note_rss(&t.process, &t.mm());
    // Replace, then load the empty one: a switch in between activates the
    // empty one, and the old stays alive until loaded no more.
    let old = core::mem::replace(&mut t.inner.lock().mm, empty.clone());
    crate::mm::vm::activate(&empty);
    crate::mm::vm::put(old);
}

/// Drop the thread's root and working directory before the parent can see
/// it exit, as Linux exit_fs, so they keep no filesystem alive. Called
/// once the thread is off its process's list, so no mount change sees the
/// stand-in.
fn release_fs(t: &Task) {
    use crate::fs::path::{Base, MntFlags, root};
    let gone = MntFlags::gone();
    let none = Arc::new(crate::sync::SpinLock::new(super::FsCtx {
        root: root(),
        root_path: "/".into(),
        root_mnt: gone.clone(),
        cwd: Base::new_in(root(), "/".into(), 0, "/", gone),
        umask: 0o022,
    }));
    let old = core::mem::replace(&mut t.inner.lock().fs, none);
    drop(old);
}

fn process_exit(p: &Arc<Process>) {
    let status = p.exit_code.load(Ordering::Relaxed);
    if p.pid == 1 {
        crate::kprintln!("init exited with status {:#x}", status);
        crate::fs::ext2::shutdown();
        crate::qemu::exit(if status == 0 {
            crate::qemu::EXIT_SUCCESS
        } else {
            crate::qemu::EXIT_FAILURE
        });
    }
    // The executable goes with the address space (Linux mm->exe_file):
    // a zombie holds no mount busy, and its /proc/PID/exe is gone.
    *p.exe_live.lock() = None;
    crate::tty::process_exited(p);
    crate::ipc::exit(p);
    super::ptrace::tracer_exited(p);
    // The init of a PID namespace takes the namespace with it.
    let pidns = p.ns.lock().pid.clone();
    if !pidns.is_init() && pidns.nr(p.pid) == 1 {
        crate::pidns::kill_all(&pidns);
    }
    // Reparent children to the nearest live namespace init (Linux
    // child_reaper): this process's namespace's, else an ancestor's.
    // A live subreaper ancestor (PR_SET_CHILD_SUBREAPER) comes first.
    let children = core::mem::take(&mut *p.children.lock());
    if !children.is_empty() {
        let init = subreaper_for(p, &pidns).unwrap_or_else(|| reaper_for(&pidns, p.pid));
        for c in children.iter() {
            // First: if it exits now, its new parent gets no other signal.
            c.exit_signal.store(SIGCHLD, Ordering::Relaxed);
            *c.parent.lock() = Arc::downgrade(&init);
            c.parent_tid.store(init.pid, Ordering::Relaxed);
        }
        init.children.lock().extend(children.iter().cloned());
        init.child_changed();
        for c in children.iter() {
            send_pdeathsig(c);
            signal::orphan_check(c, p);
            // A zombie tells its new parent (or is reaped if it ignores SIGCHLD).
            if c.zombie.lock().is_some() && !c.held.load(Ordering::SeqCst) {
                notify_or_reap(c, &init, false);
            }
        }
    }
    let tracer = super::ptrace::first_tracer(p);
    if matches!(tracer, Tracer::Other(_)) {
        p.held.store(true, Ordering::SeqCst);
    }
    crate::ns::release(p);
    *p.zombie.lock() = Some(status);
    p.pid_head.wake(0);
    let cg = p.cgroup.lock().clone();
    cg.update_populated();
    signal::stop_ended(p);
    let parent = p.parent();
    if let Some(parent) = parent {
        signal::orphan_check(p, &parent);
        if !p.held.load(Ordering::SeqCst) {
            notify_or_reap(p, &parent, matches!(tracer, Tracer::Parent));
        }
    }
    if let Tracer::Other(first) = tracer
        && !super::ptrace::tell_exit(&first, status)
    {
        release_held(p);
    }
}

/// The tracer of ended `p` has waited for it, or is gone: its parent's turn.
pub fn release_held(p: &Arc<Process>) {
    if p.held.swap(false, Ordering::SeqCst)
        && let Some(parent) = p.parent()
    {
        notify_or_reap(p, &parent, false);
    }
}

/// `p` became a zombie of `parent`: its exit signal. If that is SIGCHLD and the
/// parent ignores it, or set SA_NOCLDWAIT, it is reaped, unless the parent
/// `traces` it.
fn notify_or_reap(p: &Arc<Process>, parent: &Arc<Process>, traces: bool) {
    let a = parent.sig.lock().actions[SIGCHLD as usize];
    // A parent that execed since is another program, perhaps with more
    // privileges than who chose the signal (do_notify_parent).
    let same = p.parent_exec_id.load(Ordering::Relaxed) == parent.exec_id.load(Ordering::Acquire);
    let sig = match p.exit_signal.load(Ordering::Relaxed) {
        s if same => s,
        _ => SIGCHLD,
    };
    let chld = sig == SIGCHLD;
    let ignored = chld && a.handler == signal::SIG_IGN;
    if !traces && (ignored || chld && a.flags & signal::SA_NOCLDWAIT != 0) {
        parent.children.lock().retain(|c| c.pid != p.pid);
        if !ignored {
            signal::notify_exit(p, parent, sig, status_of(p));
        }
        unregister_process(p.pid);
        parent.child_changed();
    } else {
        signal::notify_exit(p, parent, sig, status_of(p));
    }
}

fn status_of(p: &Process) -> i32 {
    p.zombie.lock().unwrap_or(0)
}

/// The parent thread of `c` exited: each of its threads' PR_SET_PDEATHSIG
/// signal goes to the process (SI_USER from the exiting parent).
fn send_pdeathsig(c: &Arc<Process>) {
    let sigs: Vec<u32> = c
        .threads
        .lock()
        .iter()
        .map(|t| t.attrs.pdeathsig.load(Ordering::Relaxed))
        .filter(|&s| s != 0)
        .collect();
    for s in sigs {
        let _ = signal::send_process_info(c, s, Some(signal::sender(c, 0)));
    }
}

/// The nearest live ancestor of `p` that is a child subreaper, below the
/// namespace's reaper.
fn subreaper_for(p: &Arc<Process>, ns: &Arc<crate::pidns::PidNs>) -> Option<Arc<Process>> {
    let ns_reaper = ns.reaper();
    let mut a = p.parent();
    while let Some(x) = a {
        if ns_reaper.as_ref().is_some_and(|r| Arc::ptr_eq(r, &x)) || x.pid == 1 {
            return None;
        }
        if x.subreaper.load(Ordering::Relaxed)
            && x.zombie.lock().is_none()
            && !x.threads.lock().is_empty()
        {
            return Some(x);
        }
        a = x.parent();
    }
    None
}

/// The process that adopts orphans of `dying` in `ns`.
fn reaper_for(ns: &Arc<crate::pidns::PidNs>, dying: u32) -> Arc<Process> {
    let mut n = Some(ns.clone());
    while let Some(x) = n {
        if let Some(r) = x.reaper().filter(|r| r.pid != dying) {
            return r;
        }
        n = x.parent.clone();
    }
    find_process(1).expect("init missing")
}

pub fn exit_status(code: i32) -> i32 {
    (code & 0xff) << 8
}
