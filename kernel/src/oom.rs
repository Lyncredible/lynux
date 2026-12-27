//! The OOM killer: when a user page fault finds no memory (globally, or
//! within a cgroup's memory.max), kill the process with the highest badness
//! (resident pages, biased by oom_score_adj) and let the faulting task retry
//! once it is gone.
use crate::cgroup::Cgroup;
use crate::task::{self, Process};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{
    AtomicU64,
    Ordering::{Relaxed, SeqCst},
};

pub const OOM_SCORE_ADJ_MIN: i32 = -1000;
pub const OOM_SCORE_ADJ_MAX: i32 = 1000;

/// Processes killed by the OOM killer (/proc/vmstat oom_kill).
pub static KILLS: AtomicU64 = AtomicU64::new(0);

fn rss(p: &Process) -> u64 {
    p.main_thread()
        .map(|t| task::acct::rss_pages(&t.mm()))
        .unwrap_or(0)
}

/// Linux oom_badness: resident pages plus oom_score_adj thousandths of
/// `total`; None if unkillable (init, a zombie, adj -1000).
pub fn badness(p: &Process, total: u64) -> Option<i64> {
    let adj = p.oom_score_adj.load(Relaxed);
    if p.pid == 1
        || p.zombie.lock().is_some()
        || p.oom_reaped.load(Relaxed)
        || adj == OOM_SCORE_ADJ_MIN
    {
        return None;
    }
    Some(rss(p) as i64 + adj as i64 * total as i64 / 1000)
}

/// /proc/<pid>/oom_score: badness scaled to 0..2000.
pub fn score(p: &Process) -> i64 {
    let total = crate::mm::frame::stats().1.max(1) as u64;
    match badness(p, total) {
        None => 0,
        Some(b) => (1000 + b * 1000 / total as i64).clamp(0, 2000),
    }
}

/// A victim among `cands`: one already dying (wait for it) or the worst.
fn select(cands: &[Arc<Process>], total: u64) -> Option<(Arc<Process>, bool)> {
    if let Some(p) = cands.iter().find(|p| {
        p.oom_victim.load(Relaxed) && !p.oom_reaped.load(Relaxed) && p.zombie.lock().is_none()
    }) {
        return Some((p.clone(), false));
    }
    cands
        .iter()
        .filter_map(|p| badness(p, total).map(|b| (b, p)))
        .max_by_key(|(b, _)| *b)
        .map(|(_, p)| (p.clone(), true))
}

fn kill(p: &Arc<Process>, memcg: bool) {
    let (vm, rss_kb) = match p.main_thread() {
        Some(t) => {
            let mm = t.mm();
            (
                task::acct::vsize(&mm) / 1024,
                task::acct::rss_pages(&mm) * 4,
            )
        }
        None => (0, 0),
    };
    let comm = p
        .main_thread()
        .map(|t| t.inner.lock().comm.clone())
        .unwrap_or_default();
    crate::console::log_record(
        3,
        alloc::format!(
            "{}: Killed process {} ({}) total-vm:{}kB, anon-rss:{}kB, file-rss:0kB, shmem-rss:0kB, UID:{} pgtables:0kB oom_score_adj:{}",
            if memcg { "Memory cgroup out of memory" } else { "Out of memory" },
            p.pid,
            comm,
            vm,
            rss_kb,
            p.cred.lock().uid,
            p.oom_score_adj.load(Relaxed)
        )
        .as_bytes(),
    );
    p.oom_victim.store(true, Relaxed);
    KILLS.fetch_add(1, Relaxed);
    task::signal::send_process(p, task::signal::SIGKILL);
}

/// Take the memory of dying `p` if none of its threads runs its program any
/// more, though one may stay long in its PTRACE_EVENT_EXIT stop (oom_reaper).
fn reap(p: &Arc<Process>) -> bool {
    let threads = p.threads.lock().clone();
    if !p.ending() || threads.iter().any(|t| !t.parked.load(SeqCst)) || p.dumping.load(SeqCst) {
        return false;
    }
    // One that still has it: `exiting` is set before it is let go.
    let Some(mm) = threads
        .iter()
        .map(|t| (t.mm(), t.exiting.load(SeqCst)))
        .find_map(|(mm, exiting)| (!exiting).then_some(mm))
    else {
        return false;
    };
    // Another process may use it too (CLONE_VM), by any of its threads.
    let shared = |q: &Arc<Process>| {
        let threads = q.threads.lock().clone();
        !Arc::ptr_eq(p, q) && threads.iter().any(|t| Arc::ptr_eq(&t.mm(), &mm))
    };
    if !task::all_processes().iter().any(shared) {
        let mut m = mm.inner.lock();
        let all: Vec<(u64, u64)> = m.vmas.values().map(|v| (v.start, v.end)).collect();
        for (start, end) in all {
            m.drop_private(start, end);
        }
    }
    p.oom_reaped.store(true, Relaxed);
    true
}

/// Kill a victim among `cands` and wait for it to go; the caller then
/// retries its fault. A victim that is the caller dies on its way back to
/// user mode (SIGKILL), with this stack, and its references, unwound.
fn run(cands: Vec<Arc<Process>>, total: u64, memcg: Option<&Arc<Cgroup>>) {
    let me = task::current().process.clone();
    let comm = task::current().inner.lock().comm.clone();
    let Some((victim, fresh)) = select(&cands, total) else {
        // Nothing killable (memory still being freed by an exiting one).
        let _ = task::wait::sleep_ns(10_000_000);
        return;
    };
    drop(cands);
    if fresh {
        crate::console::log_record(
            4,
            alloc::format!(
                "{} invoked oom-killer: gfp_mask=0x140cca(GFP_HIGHUSER_MOVABLE|__GFP_COMP), order=0, oom_score_adj={}",
                comm,
                me.oom_score_adj.load(Relaxed)
            )
            .as_bytes(),
        );
        if let Some(cg) = memcg {
            cg.oom_event(true);
        }
        kill(&victim, memcg.is_some());
    }
    if Arc::ptr_eq(&victim, &me) {
        return;
    }
    // Until it has exited and released its memory (bounded: an unkillable
    // sleeper must not hang us forever).
    for _ in 0..300 {
        if victim.zombie.lock().is_some() || task::current().signal_pending() || reap(&victim) {
            break;
        }
        let _ = task::wait::sleep_ns(10_000_000);
    }
}

/// A user page was allocated for the current process (any path: a fault,
/// MAP_POPULATE, mlock, a kernel copy to user memory). Called under the mm
/// lock, so it only notes that a check is due.
pub fn charged() {
    if !task::has_current() {
        return;
    }
    let t = task::current();
    let cg = t.process.cgroup.lock().clone();
    if cg.charge_page() {
        t.oom_check.store(true, Relaxed);
    }
}

/// On the way back to user mode: enforce memory.max if a batch completed
/// (measuring usage walks page tables, so not after every page).
pub fn check_pending() {
    let t = task::current();
    if !t.oom_check.swap(false, Relaxed) {
        return;
    }
    let cg = t.process.cgroup.lock().clone();
    if let Some(over) = cg.over_mem_max() {
        memcg(&over);
    }
}

/// No free page for a user fault.
pub fn global() {
    // Threads that are gone may have left enough.
    if crate::mm::kstack::trim(0) {
        return;
    }
    let total = crate::mm::frame::stats().1 as u64;
    run(task::all_processes(), total, None);
}

/// The faulting process's cgroup `cg` is at memory.max.
pub fn memcg(cg: &Arc<Cgroup>) {
    let total = (cg.mem_max() / 4096).max(1);
    run(cg.procs(true), total, Some(cg));
}
