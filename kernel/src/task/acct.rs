//! CPU-time accounting (tick sampling), load average and RSS.
use super::*;
use core::sync::atomic::AtomicU64;

/// Nanoseconds per timer tick.
const TICK_NS: u64 = 1_000_000_000 / crate::arch::time::HZ;

/// System-wide time in ticks: user, system, idle (for /proc/stat).
pub static CPU_USER: AtomicU64 = AtomicU64::new(0);
pub static CPU_SYS: AtomicU64 = AtomicU64::new(0);
pub static CPU_IDLE: AtomicU64 = AtomicU64::new(0);
pub static CTXT: AtomicU64 = AtomicU64::new(0);
pub static FORKS: AtomicU64 = AtomicU64::new(0);
/// Load averages (1, 5, 15 min), fixed point with 11 fractional bits.
pub static LOADAVG: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

/// Per-task CPU time in ns.
#[derive(Default)]
pub struct Times {
    pub user: AtomicU64,
    pub sys: AtomicU64,
}

impl Times {
    pub fn get(&self) -> (u64, u64) {
        (
            self.user.load(Ordering::Relaxed),
            self.sys.load(Ordering::Relaxed),
        )
    }
    pub fn add(&self, (u, s): (u64, u64)) {
        self.user.fetch_add(u, Ordering::Relaxed);
        self.sys.fetch_add(s, Ordering::Relaxed);
    }
}

/// Charge the tick to the running task (timer interrupt).
/// A scheduler tick on this CPU; `ticks`: the BSP's global tick count.
pub fn tick(user: bool, ticks: Option<u64>) {
    let t = current();
    let st = &crate::smp::this_cpu().stat;
    if t.tid == 0 {
        CPU_IDLE.fetch_add(1, Ordering::Relaxed);
        st[2].fetch_add(1, Ordering::Relaxed);
    } else {
        if user {
            t.times.user.fetch_add(TICK_NS, Ordering::Relaxed);
            CPU_USER.fetch_add(1, Ordering::Relaxed);
            st[0].fetch_add(1, Ordering::Relaxed);
        } else {
            t.times.sys.fetch_add(TICK_NS, Ordering::Relaxed);
            CPU_SYS.fetch_add(1, Ordering::Relaxed);
            st[1].fetch_add(1, Ordering::Relaxed);
        }
        crate::cgroup::charge_cpu(&t.process, user, TICK_NS);
    }
    if ticks.is_some_and(|t| t.is_multiple_of(5 * crate::arch::time::HZ)) {
        // Every 5 s, as Linux: load = load*e + n*(1-e).
        let n = (runnable_count() + crate::smp::busy_cpus()) as u64 * 2048;
        for (l, e) in LOADAVG.iter().zip([1884u64, 2014, 2037]) {
            let v = l.load(Ordering::Relaxed);
            l.store((v * e + n * (2048 - e)) >> 11, Ordering::Relaxed);
        }
    }
}

/// (user, system) ns of all live and exited threads of `p`.
pub fn process_times(p: &Process) -> (u64, u64) {
    let (mut u, mut s) = p.dead_times.get();
    for t in p.threads.lock().iter() {
        let (a, b) = t.times.get();
        u += a;
        s += b;
    }
    (u, s)
}

/// A thread exits: fold its time into the process.
pub fn thread_exited(t: &Task) {
    t.process.dead_times.add(t.times.get());
}

/// A child is reaped: its time (and its children's) goes to the parent.
pub fn reaped(parent: &Process, child: &Process) {
    let (u, s) = process_times(child);
    let (cu, cs) = child.child_times.get();
    parent.child_times.add((u + cu, s + cs));
    let m = child
        .maxrss_kb
        .load(Ordering::Relaxed)
        .max(child.cmaxrss_kb.load(Ordering::Relaxed));
    parent.cmaxrss_kb.fetch_max(m, Ordering::Relaxed);
}

/// Resident user pages of an address space.
pub fn rss_pages(mm: &crate::mm::vm::Mm) -> u64 {
    crate::mm::paging::count_user_pages(mm.inner.lock().root)
}

/// Mapped bytes of an address space.
pub fn vsize(mm: &crate::mm::vm::Mm) -> u64 {
    mm.inner.lock().vmas.values().map(|v| v.end - v.start).sum()
}

/// Record the current RSS as a peak candidate (getrusage ru_maxrss).
pub fn note_rss(p: &Process, mm: &crate::mm::vm::Mm) -> u64 {
    let kb = rss_pages(mm) * 4;
    p.maxrss_kb.fetch_max(kb, Ordering::Relaxed);
    p.maxrss_kb.load(Ordering::Relaxed)
}

/// Fill a struct rusage.
pub fn rusage(times: (u64, u64), maxrss_kb: u64) -> [u8; 144] {
    let mut b = [0u8; 144];
    let tv = |ns: u64| -> [u8; 16] {
        let mut x = [0u8; 16];
        x[0..8].copy_from_slice(&((ns / 1_000_000_000) as i64).to_le_bytes());
        x[8..16].copy_from_slice(&(((ns % 1_000_000_000) / 1000) as i64).to_le_bytes());
        x
    };
    b[0..16].copy_from_slice(&tv(times.0));
    b[16..32].copy_from_slice(&tv(times.1));
    b[32..40].copy_from_slice(&(maxrss_kb as i64).to_le_bytes());
    b
}

/// Clock ticks (USER_HZ = 100) from ns.
pub fn clock_t(ns: u64) -> u64 {
    ns / 10_000_000
}
