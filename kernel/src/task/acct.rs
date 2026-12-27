//! CPU-time accounting (exact run times, split by tick samples), load average
//! and RSS.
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

/// Event counts of a task (getrusage, /proc/pid/stat, /proc/pid/io): page
/// faults without and with I/O, voluntary and involuntary context switches,
/// 512-byte blocks read and written; bytes and calls of read and write
/// syscalls.
#[derive(Default)]
pub struct Counters {
    pub c: [AtomicU64; N],
}

pub const N: usize = 10;

pub const MINFLT: usize = 0;
pub const MAJFLT: usize = 1;
pub const NVCSW: usize = 2;
pub const NIVCSW: usize = 3;
pub const INBLOCK: usize = 4;
pub const OUBLOCK: usize = 5;
pub const RCHAR: usize = 6;
pub const WCHAR: usize = 7;
pub const SYSCR: usize = 8;
pub const SYSCW: usize = 9;

/// A read (`write` false) or write syscall of the current task moved
/// `r` bytes (Linux add_rchar/inc_syscr: bytes only on success).
pub fn rw_syscall(write: bool, r: &crate::errno::KResult<u64>) {
    let t = current();
    let n = *r.as_ref().unwrap_or(&0);
    let (b, c) = if write {
        (WCHAR, SYSCW)
    } else {
        (RCHAR, SYSCR)
    };
    t.ctr.inc(b, n);
    t.ctr.inc(c, 1);
}

impl Counters {
    pub fn get(&self) -> [u64; N] {
        core::array::from_fn(|i| self.c[i].load(Ordering::Relaxed))
    }
    pub fn add(&self, v: [u64; N]) {
        for (c, v) in self.c.iter().zip(v) {
            c.fetch_add(v, Ordering::Relaxed);
        }
    }
    pub fn inc(&self, i: usize, n: u64) {
        self.c[i].fetch_add(n, Ordering::Relaxed);
    }
}

fn sum(a: [u64; N], b: [u64; N]) -> [u64; N] {
    core::array::from_fn(|i| a[i] + b[i])
}

/// Counts of all live and exited threads of `p`.
pub fn process_counters(p: &Process) -> [u64; N] {
    let threads = p.threads.lock();
    let mut v = p.dead_ctr.get();
    for t in threads.iter() {
        v = sum(v, t.ctr.get());
    }
    v
}

/// Counts of an exited child and its reaped children (wait4 rusage).
pub fn reaped_counters(c: &Process) -> [u64; N] {
    sum(process_counters(c), c.child_ctr.get())
}

/// Blocks moved by the block layer on behalf of the current task.
pub fn block_io(write: bool, bytes: usize) {
    if has_current() {
        let t = current();
        if t.tid() != 0 {
            t.ctr
                .inc(if write { OUBLOCK } else { INBLOCK }, bytes as u64 / 512);
        }
    }
}

/// A page fault on a user address was resolved; `blocks_before`: the
/// task's INBLOCK count when it started (a fault that read the disk is
/// major). Returns whether it was major.
pub fn fault_done(t: &Task, blocks_before: u64) -> bool {
    let major = t.ctr.c[INBLOCK].load(Ordering::Relaxed) != blocks_before;
    t.ctr.inc(if major { MAJFLT } else { MINFLT }, 1);
    let ev = if major {
        crate::smp::EV_MAJFLT
    } else {
        crate::smp::EV_MINFLT
    };
    crate::smp::this_cpu().ev[ev].fetch_add(1, Ordering::Relaxed);
    major
}

/// Whether this tick came on time. After a stall of the host the missed ones
/// come all at once, and aren't the time of what runs then.
fn on_time() -> bool {
    let at = &crate::smp::this_cpu().charged_at;
    let now = crate::arch::time::monotonic_ns();
    let last = at.load(Ordering::Relaxed);
    let ok = now.saturating_sub(last) >= TICK_NS / 2;
    if ok {
        // When it was due: a late one isn't held against the next.
        let due = (last + TICK_NS).max(now.saturating_sub(TICK_NS));
        at.store(due.min(now), Ordering::Relaxed);
    }
    ok
}

/// Charge the tick to the running task (timer interrupt).
/// A scheduler tick on this CPU; `ticks`: the BSP's global tick count.
pub fn tick(user: bool, ticks: Option<u64>) {
    let t = current();
    let st = &crate::smp::this_cpu().stat;
    if t.tid() == 0 {
        CPU_IDLE.fetch_add(1, Ordering::Relaxed);
        st[2].fetch_add(1, Ordering::Relaxed);
    } else {
        let (all, i, times) = if user {
            (&CPU_USER, 0, &t.times.user)
        } else {
            (&CPU_SYS, 1, &t.times.sys)
        };
        all.fetch_add(1, Ordering::Relaxed);
        st[i].fetch_add(1, Ordering::Relaxed);
        if on_time() {
            times.fetch_add(TICK_NS, Ordering::Relaxed);
            crate::cgroup::charge_cpu(&t.process, user, TICK_NS);
            cpu_limit(&t.process);
        }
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

/// RLIMIT_CPU, as Linux's check_process_timers: SIGKILL at the hard limit;
/// SIGXCPU at the soft limit, which then moves up a second so the signal
/// repeats each second of CPU time.
fn cpu_limit(p: &alloc::sync::Arc<Process>) {
    let (soft, hard) = p.rlimits.lock()[0];
    if soft == u64::MAX {
        return;
    }
    let (u, s) = process_ticks(p);
    let secs = (u + s) / 1_000_000_000;
    if secs >= hard {
        super::signal::send_process(p, super::signal::SIGKILL);
    } else if secs >= soft {
        {
            let mut rl = p.rlimits.lock();
            if rl[0].0 == soft && soft < rl[0].1 {
                rl[0].0 = soft + 1;
            }
        }
        super::signal::send_process(p, super::signal::SIGXCPU);
    }
}

/// (user, system) ticks, in ns, of all live and exited threads of `p`
/// (thread_group_cputime's).
pub fn process_ticks(p: &Process) -> (u64, u64) {
    let threads = p.threads.lock();
    let (mut u, mut s) = p.dead_times.get();
    for t in threads.iter() {
        let (a, b) = t.times.get();
        u += a;
        s += b;
    }
    (u, s)
}

/// How long the live and exited threads of `p` ran.
pub fn process_runtime(p: &Process) -> u64 {
    let threads = p.threads.lock();
    let dead = p.dead_runtime.load(Ordering::Relaxed);
    threads.iter().fold(dead, |n, t| n + t.runtime_ns())
}

/// That time as (user, system) (thread_group_cputime_adjusted).
pub fn process_times(p: &Process) -> (u64, u64) {
    adjust(&p.shown_times, process_ticks(p), process_runtime(p))
}

/// Split run time `ran` as the ticks were, neither part less than `shown`
/// before (cputime_adjust).
pub fn adjust(shown: &SpinLock<(u64, u64)>, ticks: (u64, u64), ran: u64) -> (u64, u64) {
    let mut shown = shown.lock();
    let (u0, s0) = *shown;
    if u0 + s0 >= ran {
        return (u0, s0);
    }
    let sys = match ticks {
        (_, 0) => 0,
        (0, _) => ran,
        (u, s) => (ran as u128 * s as u128 / (u + s) as u128) as u64,
    };
    let sys = sys.max(s0);
    let user = (ran - sys).max(u0);
    *shown = (user, ran - user);
    *shown
}

/// A thread exits: fold its time into the process.
pub fn thread_exited(t: &Task) {
    t.process.dead_times.add(t.times.get());
    t.process
        .dead_runtime
        .fetch_add(t.runtime_ns(), Ordering::Relaxed);
    t.process.dead_ctr.add(t.ctr.get());
}

/// A child is reaped: its time (and its children's) goes to the parent.
pub fn reaped(parent: &Process, child: &Process) {
    let (u, s) = process_times(child);
    let (cu, cs) = child.child_times.get();
    parent.child_times.add((u + cu, s + cs));
    parent.child_ctr.add(reaped_counters(child));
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
    p.hwm_kb.fetch_max(kb, Ordering::Relaxed);
    p.maxrss_kb.load(Ordering::Relaxed)
}

/// Fill a struct rusage.
pub fn rusage(times: (u64, u64), maxrss_kb: u64, ctr: [u64; N]) -> [u8; 144] {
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
    // ru_minflt, ru_majflt; ru_inblock, ru_oublock; ru_nvcsw, ru_nivcsw.
    for (off, i) in [
        (64, MINFLT),
        (72, MAJFLT),
        (88, INBLOCK),
        (96, OUBLOCK),
        (128, NVCSW),
        (136, NIVCSW),
    ] {
        b[off..off + 8].copy_from_slice(&ctr[i].to_le_bytes());
    }
    b
}

/// Clock ticks (USER_HZ = 100) from ns.
pub fn clock_t(ns: u64) -> u64 {
    ns / 10_000_000
}
