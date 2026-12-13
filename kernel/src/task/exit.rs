//! Thread and process exit.
use super::signal::{self, SIGCHLD, SIGKILL};
use super::wait::WaitQueue;
use super::*;

/// Woken when any vfork child execs or exits.
pub static VFORK_WAIT: WaitQueue = WaitQueue::new();

/// Woken when a thread exits: an execing thread waits for the group's
/// other threads to go (Linux de_thread's notify_count).
pub static GROUP_EXEC_WAIT: WaitQueue = WaitQueue::new();

/// Terminate the whole thread group. `status` is a wait(2) status word.
pub fn exit_group(status: i32) -> ! {
    let p = current().process.clone();
    if !p.group_exiting.swap(true, Ordering::Relaxed) {
        p.exit_code.store(status, Ordering::Relaxed);
    }
    kill_others();
    do_exit_thread()
}

/// SIGKILL the process's other threads.
pub fn kill_others() {
    let t = current();
    let p = t.process.clone();
    let others: Vec<Arc<Task>> = p
        .threads
        .lock()
        .iter()
        .filter(|x| x.tid != t.tid)
        .cloned()
        .collect();
    for o in others {
        signal::send_thread(&o, SIGKILL);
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
    let code = if p.group_exiting.load(Ordering::Relaxed) || p.threads.lock().len() == 1 {
        p.exit_code.load(Ordering::Relaxed)
    } else {
        0
    };
    super::ptrace::exit_event(code);
    crate::syscall::futex::exit_robust_list();
    t.exiting.store(true, Ordering::SeqCst);
    crate::syscall::futex::exit_pi(t.tid);
    let ctid = t.inner.lock().clear_child_tid;
    if ctid != 0 && !p.group_exiting.load(Ordering::Relaxed) {
        let _ = crate::uaccess::write::<u32>(ctid, 0);
        crate::syscall::futex::wake(ctid, 1);
    }
    release_vfork(t);
    super::ptrace::on_exit(t, code);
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
    let last = {
        let mut th = p.threads.lock();
        th.retain(|x| x.tid != t.tid);
        th.is_empty()
    };
    // An execing thread awaits the group's other threads here.
    GROUP_EXEC_WAIT.wake_all();
    unregister_task(t.tid);
    crate::perf::exit(t);
    super::acct::thread_exited(t);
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
    let children = core::mem::take(&mut *p.children.lock());
    if !children.is_empty() {
        let init = reaper_for(&pidns, p.pid);
        for c in children.iter() {
            *c.parent.lock() = Arc::downgrade(&init);
        }
        init.children.lock().extend(children);
        init.child_wait.wake_all();
    }
    *p.zombie.lock() = Some(status);
    super::wait::poll_wake(); // pidfd readiness
    let parent = p.parent();
    if let Some(parent) = parent {
        let a = parent.sig.lock().actions[SIGCHLD as usize];
        if a.handler == signal::SIG_IGN || a.flags & signal::SA_NOCLDWAIT != 0 {
            // Auto-reap.
            parent.children.lock().retain(|c| c.pid != p.pid);
            unregister_process(p.pid);
            parent.child_wait.wake_all();
        } else {
            signal::notify_parent(p, SIGCHLD);
        }
    }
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
