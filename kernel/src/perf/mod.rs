//! perf_event_open(2): software events in counting mode.
//!
//! An event counts for a task (and, with `inherit`, the tasks it creates
//! afterwards) or for a CPU. Values come from the scheduler and fault
//! accounting (`task::acct`): a target records the source's value when the
//! event starts counting, and the difference is added when it stops or the
//! target exits. Time enabled/running of a task event advance with the
//! task's CPU time, as Linux's per-task context time does.
//!
//! Sampling events write records to a ring buffer (`ring`) mapped by
//! the user: page-fault events on each fault, cpu-clock and task-clock on
//! the scheduler tick (1 ms resolution).
//!
//! There is no hardware PMU (hardware, cache and raw types: ENOENT), no
//! tracepoints or breakpoints.
mod ring;
use crate::errno::*;
use crate::fd::{File, O_RDWR};
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::{Task, acct, current};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use ring::{PAGE, Ring, RingMap};

pub const TYPE_SOFTWARE: u32 = 1;
const ATTR_SIZE_VER0: usize = 64;
const ATTR_SIZE: usize = 144;

const FLAG_FD_NO_GROUP: u64 = 1;
const FLAG_FD_OUTPUT: u64 = 2;
const FLAG_PID_CGROUP: u64 = 4;
const FLAG_FD_CLOEXEC: u64 = 8;

const FORMAT_TOTAL_TIME_ENABLED: u64 = 1;
const FORMAT_TOTAL_TIME_RUNNING: u64 = 2;
const FORMAT_ID: u64 = 4;
const FORMAT_GROUP: u64 = 8;
const FORMAT_LOST: u64 = 16;
const FORMAT_MAX: u64 = 32;

const SAMPLE_CALLCHAIN: u64 = 1 << 5;
const SAMPLE_READ: u64 = 1 << 4;
const SAMPLE_BRANCH_STACK: u64 = 1 << 11;
const SAMPLE_REGS_USER: u64 = 1 << 12;
const SAMPLE_STACK_USER: u64 = 1 << 13;
const SAMPLE_REGS_INTR: u64 = 1 << 18;
const SAMPLE_PHYS_ADDR: u64 = 1 << 19;
const SAMPLE_MAX: u64 = 1 << 26;
const BRANCH_PLM_ALL: u64 = 7;
const BRANCH_MAX: u64 = 1 << 20;

/// Software event ids (PERF_COUNT_SW_*).
const SW_CPU_CLOCK: u64 = 0;
const SW_TASK_CLOCK: u64 = 1;
const SW_PAGE_FAULTS: u64 = 2;
const SW_CONTEXT_SWITCHES: u64 = 3;
const SW_CPU_MIGRATIONS: u64 = 4;
const SW_PAGE_FAULTS_MIN: u64 = 5;
const SW_PAGE_FAULTS_MAJ: u64 = 6;
const SW_MAX: u64 = 12;

/// x86 perf register numbers from PERF_REG_X86_XMM0 need a PMU with
/// extended registers; below that, ds/es/fs/gs (bits 12-15) do not exist
/// in 64-bit mode.
const REG_EXTENDED: u64 = !0u64 << 32;
const REG_NOSUPPORT: u64 = 0xf << 12;

const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;
const CAP_IPC_LOCK: u32 = 14;

/// kernel.perf_event_paranoid (Linux default 2: no kernel profiling, no
/// CPU-wide events without CAP_PERFMON).
pub static PARANOID: AtomicI32 = AtomicI32::new(2);
pub static MAX_SAMPLE_RATE: AtomicU64 = AtomicU64::new(100_000);
pub static MAX_STACK: AtomicU64 = AtomicU64::new(127);
pub static MLOCK_KB: AtomicU64 = AtomicU64::new(516);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The perf_event_attr fields used here.
#[derive(Clone, Copy, Default)]
struct Attr {
    ty: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    bits: u64,
    clockid: i32,
    /// wakeup_events, or wakeup_watermark with `watermark`.
    wakeup: u32,
    regs_user: u64,
    regs_intr: u64,
}

impl Attr {
    fn bit(&self, n: u32) -> bool {
        self.bits >> n & 1 != 0
    }
    fn disabled(&self) -> bool {
        self.bit(0)
    }
    fn inherit(&self) -> bool {
        self.bit(1)
    }
    fn exclude_kernel(&self) -> bool {
        self.bit(5)
    }
    fn freq(&self) -> bool {
        self.bit(10)
    }
    fn enable_on_exec(&self) -> bool {
        self.bit(12)
    }
    fn sampling(&self) -> bool {
        self.sample_period != 0
    }
}

/// What an event counts.
enum Scope {
    Task,
    Cpu(u32),
}

/// A task the event counts for: its source value and CPU time when the
/// event last started counting.
struct Target {
    task: Arc<Task>,
    val: u64,
    time: u64,
    /// CPU time at the last clock-sampling check.
    sbase: u64,
}

struct State {
    /// Enabled by the user (attr.disabled, ioctls, prctl, enable_on_exec).
    enabled: bool,
    /// Counting: enabled, and its group leader too.
    active: bool,
    count: u64,
    enabled_ns: u64,
    running_ns: u64,
    targets: Vec<Target>,
    /// CPU event: source value and time when it started counting.
    cpu_base: (u64, u64),
    /// CPU event: time at the last clock-sampling check.
    cpu_sbase: u64,
    /// Time enabled-but-not-counting started (a member of a disabled group).
    waiting_since: Option<u64>,
    refresh: i64,
    closed: bool,
}

pub struct Event {
    id: u64,
    attr: Attr,
    scope: Scope,
    leader: Option<Arc<Event>>,
    siblings: SpinLock<Vec<Arc<Event>>>,
    st: SpinLock<State>,
    period: AtomicU64,
    /// Where records go: its own buffer, or another event's (SET_OUTPUT).
    rb: SpinLock<Option<Arc<Ring>>>,
    /// Its own buffer's mappings.
    map: SpinLock<Weak<RingMap>>,
    /// Samples lost (PERF_FORMAT_LOST).
    lost: AtomicU64,
    /// Events (or clock ns) left until the next sample.
    left: AtomicU64,
}

/// A task's own counters as event sources.
fn task_value(cfg: u64, t: &Task) -> u64 {
    let c = t.ctr.get();
    match cfg {
        SW_CPU_CLOCK | SW_TASK_CLOCK => t.runtime_ns(),
        SW_PAGE_FAULTS => c[acct::MINFLT] + c[acct::MAJFLT],
        SW_PAGE_FAULTS_MIN => c[acct::MINFLT],
        SW_PAGE_FAULTS_MAJ => c[acct::MAJFLT],
        SW_CONTEXT_SWITCHES => c[acct::NVCSW] + c[acct::NIVCSW],
        SW_CPU_MIGRATIONS => t.sched_stat.migrations.load(Relaxed),
        _ => 0,
    }
}

fn cpu_value(cfg: u64, cpu: u32) -> u64 {
    let ev = &crate::smp::cpu(cpu as usize).ev;
    let g = |i: usize| ev[i].load(Relaxed);
    match cfg {
        SW_CPU_CLOCK | SW_TASK_CLOCK => now(),
        SW_PAGE_FAULTS => g(crate::smp::EV_MINFLT) + g(crate::smp::EV_MAJFLT),
        SW_PAGE_FAULTS_MIN => g(crate::smp::EV_MINFLT),
        SW_PAGE_FAULTS_MAJ => g(crate::smp::EV_MAJFLT),
        SW_CONTEXT_SWITCHES => g(crate::smp::EV_CSW),
        SW_CPU_MIGRATIONS => g(crate::smp::EV_MIGRATIONS),
        _ => 0,
    }
}

fn now() -> u64 {
    crate::arch::time::monotonic_ns()
}

impl Event {
    fn cfg(&self) -> u64 {
        self.attr.config
    }

    /// Fold what the targets counted since they started, and restart them.
    fn fold(&self, s: &mut State) {
        if !s.active {
            return;
        }
        match self.scope {
            Scope::Task => {
                for t in s.targets.iter_mut() {
                    let v = task_value(self.cfg(), &t.task);
                    let time = t.task.runtime_ns();
                    s.count += v.wrapping_sub(t.val);
                    s.enabled_ns += time.wrapping_sub(t.time);
                    s.running_ns += time.wrapping_sub(t.time);
                    t.val = v;
                    t.time = time;
                }
            }
            Scope::Cpu(c) => {
                let v = cpu_value(self.cfg(), c);
                let time = now();
                s.count += v.wrapping_sub(s.cpu_base.0);
                s.enabled_ns += time.wrapping_sub(s.cpu_base.1);
                s.running_ns += time.wrapping_sub(s.cpu_base.1);
                s.cpu_base = (v, time);
            }
        }
    }

    fn start(&self, s: &mut State) {
        match self.scope {
            Scope::Task => {
                for t in s.targets.iter_mut() {
                    t.val = task_value(self.cfg(), &t.task);
                    t.time = t.task.runtime_ns();
                    t.sbase = t.time;
                }
            }
            Scope::Cpu(c) => {
                s.cpu_base = (cpu_value(self.cfg(), c), now());
                s.cpu_sbase = now();
            }
        }
    }

    /// CPU time of the targets (a disabled group's member: enabled, not running).
    fn target_time(&self, s: &State) -> u64 {
        match self.scope {
            Scope::Task => s.targets.iter().map(|t| t.task.runtime_ns()).sum(),
            Scope::Cpu(_) => now(),
        }
    }

    /// Recompute whether the event counts (after it or its leader changed).
    fn update(&self, s: &mut State) {
        let leader_on = self.leader.as_ref().is_none_or(|l| l.st.lock().enabled);
        let active = s.enabled && leader_on && !s.closed;
        if s.active && !active {
            self.fold(s);
            s.active = false;
        } else if !s.active && active {
            s.active = true;
            self.start(s);
        }
        // Enabled but waiting for its leader: time enabled still runs.
        let waiting = s.enabled && !active && !s.closed;
        match (waiting, s.waiting_since) {
            (true, None) => s.waiting_since = Some(self.target_time(s)),
            (false, Some(t0)) => {
                s.enabled_ns += self.target_time(s).wrapping_sub(t0);
                s.waiting_since = None;
            }
            _ => {}
        }
    }

    fn set_enabled(self: &Arc<Self>, on: bool) {
        {
            let mut s = self.st.lock();
            s.enabled = on;
            self.update(&mut s);
        }
        self.update_userpage();
        // The members of a group count only while their leader is enabled.
        if self.leader.is_none() {
            for m in self.siblings.lock().iter() {
                let mut s = m.st.lock();
                m.update(&mut s);
            }
        }
    }

    fn reset(&self) {
        let mut s = self.st.lock();
        self.fold(&mut s);
        s.count = 0;
    }

    /// (value, time enabled, time running) now.
    fn values(&self) -> (u64, u64, u64) {
        let mut s = self.st.lock();
        self.fold(&mut s);
        let mut en = s.enabled_ns;
        if let Some(t0) = s.waiting_since {
            en += self.target_time(&s).wrapping_sub(t0);
        }
        (s.count, en, s.running_ns)
    }

    fn group_leader(self: &Arc<Self>) -> Arc<Event> {
        self.leader.clone().unwrap_or_else(|| self.clone())
    }

    fn members(self: &Arc<Self>) -> Vec<Arc<Event>> {
        let l = self.group_leader();
        let mut v = alloc::vec![l.clone()];
        v.extend(l.siblings.lock().iter().cloned());
        v
    }

    fn read_size(self: &Arc<Self>) -> usize {
        read_size_for(self.attr.read_format, self.members().len())
    }

    fn read(self: &Arc<Self>) -> Vec<u64> {
        let f = self.attr.read_format;
        let mut out = Vec::new();
        let push_times = |out: &mut Vec<u64>, en: u64, run: u64| {
            if f & FORMAT_TOTAL_TIME_ENABLED != 0 {
                out.push(en);
            }
            if f & FORMAT_TOTAL_TIME_RUNNING != 0 {
                out.push(run);
            }
        };
        let push_value = |out: &mut Vec<u64>, e: &Event, v: u64| {
            out.push(v);
            if f & FORMAT_ID != 0 {
                out.push(e.id);
            }
            if f & FORMAT_LOST != 0 {
                out.push(e.lost.load(Relaxed));
            }
        };
        if f & FORMAT_GROUP != 0 {
            let members = self.members();
            out.push(members.len() as u64);
            let (_, en, run) = members[0].values();
            push_times(&mut out, en, run);
            for m in members.iter() {
                push_value(&mut out, m, m.values().0);
            }
        } else {
            // value, [time enabled], [time running], [id], [lost].
            let (v, en, run) = self.values();
            out.push(v);
            push_times(&mut out, en, run);
            if f & FORMAT_ID != 0 {
                out.push(self.id);
            }
            if f & FORMAT_LOST != 0 {
                out.push(self.lost.load(Relaxed));
            }
        }
        out
    }

    /// Stop counting for `t` (it exits, or its exec removes the event).
    fn detach(&self, t: &Task) {
        let mut s = self.st.lock();
        self.fold(&mut s);
        if let Some(t0) = s.waiting_since.take() {
            s.enabled_ns += self.target_time(&s).wrapping_sub(t0);
            s.targets.retain(|x| !core::ptr::eq(&*x.task, t));
            s.waiting_since = Some(self.target_time(&s));
        } else {
            s.targets.retain(|x| !core::ptr::eq(&*x.task, t));
        }
    }

    fn attach(&self, t: &Arc<Task>) {
        let mut s = self.st.lock();
        self.fold(&mut s);
        let val = task_value(self.cfg(), t);
        let time = t.runtime_ns();
        s.targets.push(Target {
            task: t.clone(),
            val,
            time,
            sbase: time,
        });
    }
}

/// The file of an event.
pub struct PerfFile {
    ev: Arc<Event>,
    ino: u64,
}

impl Node for PerfFile {
    fn stat(&self) -> Stat {
        Stat {
            dev: 10,
            ino: self.ino,
            mode: 0o600,
            nlink: 1,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let need = self.ev.read_size();
        if buf.len() < need {
            return Err(ENOSPC);
        }
        let v = self.ev.read();
        for (i, x) in v.iter().enumerate() {
            buf[i * 8..i * 8 + 8].copy_from_slice(&x.to_le_bytes());
        }
        Ok(v.len() * 8)
    }
    fn write_at(&self, _off: u64, _buf: &[u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn poll_takes(&self) -> bool {
        true
    }
    fn poll(&self) -> u16 {
        // perf_poll: POLLHUP without a buffer, else a pending wakeup.
        match &*self.ev.rb.lock() {
            Some(r) if !r.dead.load(Relaxed) => r.take_poll(),
            _ => POLLHUP,
        }
    }
    fn mmap_node(
        &self,
        off: u64,
        len: u64,
        prot: u32,
        shared: bool,
    ) -> KResult<Option<Arc<dyn Node>>> {
        use crate::mm::vm::{PROT_EXEC, PROT_WRITE};
        // anon_inode files are on a noexec mount.
        if prot & PROT_EXEC != 0 {
            return Err(EPERM);
        }
        if !shared || off != 0 {
            return Err(EINVAL);
        }
        let n = len.div_ceil(PAGE) - 1;
        if n != 0 && !n.is_power_of_two() {
            return Err(EINVAL);
        }
        let ev = &self.ev;
        let mut m = ev.map.lock();
        if let Some(rm) = m.upgrade() {
            if rm.ring.nr_pages != n {
                return Err(EINVAL);
            }
            return Ok(Some(rm));
        }
        if let Some(r) = ev.rb.lock().as_ref() {
            // Writing to another event's buffer.
            return Err(if r.nr_pages != n { EINVAL } else { EBUSY });
        }
        let wm = if ev.attr.bit(14) {
            ev.attr.wakeup as u64
        } else {
            0
        };
        // perf_mmap: perf_event_mlock_kb per CPU for the user, the rest
        // against RLIMIT_MEMLOCK unless CAP_IPC_LOCK or paranoid -1.
        let t = current();
        let uid = t.process.cred.lock().uid;
        let limit = (MLOCK_KB.load(Relaxed) / 4) * crate::smp::ncpus() as u64;
        let rlimit = t.process.rlimits.lock()[8].0 / PAGE;
        let exempt = PARANOID.load(Relaxed) < 0 || crate::task::cred::capable(CAP_IPC_LOCK);
        let mm = Arc::as_ptr(&t.mm()) as usize;
        let charge = ring::Charge::take(n + 1, uid, mm, limit, rlimit, exempt)?;
        let ring = Arc::new(Ring::new(n, prot & PROT_WRITE != 0, ev.attr.bit(27), wm)?);
        ring.users.lock().push(Arc::downgrade(ev));
        let rm = Arc::new(RingMap {
            ring: ring.clone(),
            st: self.stat(),
            _charge: charge,
        });
        *m = Arc::downgrade(&rm);
        *ev.rb.lock() = Some(ring);
        drop(m);
        ev.update_userpage();
        Ok(Some(rm))
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        ioctl(&self.ev, cmd, arg)
    }
    fn release(&self) {
        close(&self.ev);
    }
    fn seek(&self, _off: i64, _whence: u32) -> Option<KResult<u64>> {
        Some(Err(ESPIPE))
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

const IOC_ENABLE: u32 = 0x2400;
const IOC_DISABLE: u32 = 0x2401;
const IOC_REFRESH: u32 = 0x2402;
const IOC_RESET: u32 = 0x2403;
const IOC_PERIOD: u32 = 0x4008_2404;
const IOC_SET_OUTPUT: u32 = 0x2405;
const IOC_SET_FILTER: u32 = 0x4008_2406;
const IOC_ID: u32 = 0x8008_2407;
const IOC_SET_BPF: u32 = 0x4004_2408;
const IOC_PAUSE_OUTPUT: u32 = 0x4004_2409;
const IOC_QUERY_BPF: u32 = 0xc008_240a;
const IOC_MODIFY_ATTRIBUTES: u32 = 0x4008_240b;
const IOC_FLAG_GROUP: u64 = 1;

fn ioctl(ev: &Arc<Event>, cmd: u32, arg: u64) -> KResult<u64> {
    // ENABLE, DISABLE and RESET act on the whole group with
    // PERF_IOC_FLAG_GROUP (the event's leader and its members).
    let each = |f: &dyn Fn(&Arc<Event>)| {
        if arg & IOC_FLAG_GROUP != 0 {
            let l = ev.group_leader();
            f(&l);
            for m in l.siblings.lock().clone().iter() {
                f(m);
            }
        } else {
            f(ev);
        }
    };
    match cmd {
        IOC_ENABLE => each(&|e| e.set_enabled(true)),
        IOC_DISABLE => each(&|e| e.set_enabled(false)),
        IOC_RESET => each(&|e| e.reset()),
        IOC_REFRESH => {
            if ev.attr.inherit() || !ev.attr.sampling() || (arg as i64) <= 0 {
                return Err(EINVAL);
            }
            ev.st.lock().refresh += arg as i64;
            ev.set_enabled(true);
        }
        IOC_PERIOD => {
            let v: u64 = crate::uaccess::read(arg)?;
            if !ev.attr.sampling() || v == 0 {
                return Err(EINVAL);
            }
            if ev.attr.freq() && v > MAX_SAMPLE_RATE.load(Relaxed) {
                return Err(EINVAL);
            }
            if !ev.attr.freq() && v & 1 << 63 != 0 {
                return Err(EINVAL);
            }
            ev.period.store(v, Relaxed);
        }
        IOC_ID => crate::uaccess::write::<u64>(arg, ev.id)?,
        IOC_SET_OUTPUT => {
            if arg != u64::MAX {
                let f = current()
                    .files()
                    .lock()
                    .get(arg as u32 as i32)
                    .map_err(|_| EBADF)?;
                let other = f.node.as_any().downcast_ref::<PerfFile>().ok_or(EBADF)?;
                if !Arc::ptr_eq(&other.ev, ev) {
                    // perf_event_set_output: same CPU (or task), not while
                    // this event's own buffer is mapped; the other's buffer.
                    let same = match (&ev.scope, &other.ev.scope) {
                        (Scope::Cpu(a), Scope::Cpu(b)) => a == b,
                        (Scope::Task, Scope::Task) => {
                            let t = |e: &Event| {
                                e.st.lock().targets.first().map(|x| Arc::as_ptr(&x.task))
                            };
                            t(ev) == t(&other.ev)
                        }
                        _ => false,
                    };
                    let rb = other.ev.rb.lock().clone();
                    if !same
                        || ev.map.lock().strong_count() > 0
                        || ev.attr.clockid != other.ev.attr.clockid
                        || ev.attr.bit(27) != other.ev.attr.bit(27)
                    {
                        return Err(EINVAL);
                    }
                    match rb {
                        Some(r) if !r.dead.load(Relaxed) => {
                            let mut u = r.users.lock();
                            // Drop closed events and a repeat of this one.
                            u.retain(|w| {
                                w.strong_count() > 0 && !core::ptr::eq(w.as_ptr(), Arc::as_ptr(ev))
                            });
                            u.push(Arc::downgrade(ev));
                            drop(u);
                            *ev.rb.lock() = Some(r);
                        }
                        _ => return Err(EINVAL),
                    }
                }
            } else {
                if ev.map.lock().strong_count() > 0 {
                    return Err(EINVAL);
                }
                *ev.rb.lock() = None;
            }
        }
        IOC_SET_FILTER => {
            // Filters apply to tracepoints and address ranges of AUX PMUs.
            let _ = crate::uaccess::read_cstr(arg, 4096)?;
            return Err(EINVAL);
        }
        IOC_SET_BPF | IOC_QUERY_BPF => return Err(EINVAL),
        IOC_PAUSE_OUTPUT => return Err(EINVAL),
        IOC_MODIFY_ATTRIBUTES => return Err(EINVAL),
        _ => return Err(ENOTTY),
    }
    Ok(0)
}

/// The last descriptor of an event closed: it stops counting and leaves
/// its targets' lists and its group.
fn close(ev: &Arc<Event>) {
    if ev.attr.sampling() {
        SAMPLING.fetch_sub(1, Relaxed);
        CPU_SAMPLERS
            .lock()
            .retain(|w| w.strong_count() > 0 && !core::ptr::eq(w.as_ptr(), Arc::as_ptr(ev)));
    }
    let targets = {
        let mut s = ev.st.lock();
        ev.fold(&mut s);
        s.active = false;
        s.closed = true;
        core::mem::take(&mut s.targets)
    };
    for t in targets {
        t.task.perf.lock().retain(|e| !Arc::ptr_eq(e, ev));
    }
    if let Some(l) = &ev.leader {
        l.siblings.lock().retain(|e| !Arc::ptr_eq(e, ev));
    } else {
        // Members of a closed leader become singletons in Linux; here they
        // stop following it.
        for m in core::mem::take(&mut *ev.siblings.lock()) {
            let mut s = m.st.lock();
            m.update(&mut s);
        }
    }
}

/// A new task (`child`) of `parent`: inherited events count it too.
pub fn fork(parent: &Task, child: &Arc<Task>, thread: bool) {
    let evs: Vec<Arc<Event>> = parent
        .perf
        .lock()
        .iter()
        .filter(|e| e.attr.inherit() && (!e.attr.bit(35) || thread))
        .cloned()
        .collect();
    for e in evs.iter() {
        e.attach(child);
    }
    child.perf.lock().extend(evs);
}

/// The events of `t` stop counting it.
pub fn leave(t: &Task) {
    let evs = core::mem::take(&mut *t.perf.lock());
    for e in evs {
        e.detach(t);
    }
}

/// `t` exits.
pub fn exit(t: &Task) {
    leave(t);
    // Events it owns stay; prctl no longer reaches them.
    t.perf_owned.lock().clear();
}

/// `t` execs: enable_on_exec events start, remove_on_exec ones detach.
pub fn exec(t: &Task) {
    let evs = t.perf.lock().clone();
    for e in evs {
        if e.attr.bit(36) {
            e.detach(t);
            t.perf.lock().retain(|x| !Arc::ptr_eq(x, &e));
        } else if e.attr.enable_on_exec() && !e.st.lock().enabled {
            e.set_enabled(true);
        }
    }
}

/// prctl(PR_TASK_PERF_EVENTS_DISABLE/ENABLE): the events the caller created.
pub fn prctl_enable(on: bool) {
    let evs: Vec<Arc<Event>> = current()
        .perf_owned
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .collect();
    for e in evs {
        e.set_enabled(on);
    }
}

/// __perf_event_read_size: read(2)'s size with read_format `f` in a group
/// of `members`.
fn read_size_for(f: u64, members: usize) -> usize {
    let times = (f & FORMAT_TOTAL_TIME_ENABLED != 0) as usize
        + (f & FORMAT_TOTAL_TIME_RUNNING != 0) as usize;
    let each = 1 + (f & FORMAT_ID != 0) as usize + (f & FORMAT_LOST != 0) as usize;
    if f & FORMAT_GROUP != 0 {
        8 * (1 + times + each * members)
    } else {
        8 * (times + each)
    }
}

fn perfmon_capable() -> bool {
    let t = current();
    let c = *t.process.cred.lock();
    c.eff & (1 << CAP_PERFMON | 1 << CAP_SYS_ADMIN) != 0
}

fn allow_kernel() -> KResult<()> {
    if PARANOID.load(Relaxed) > 1 && !perfmon_capable() {
        return Err(EACCES);
    }
    Ok(())
}

/// Read and check struct perf_event_attr (perf_copy_attr).
fn copy_attr(uattr: u64) -> KResult<Attr> {
    let size = crate::uaccess::read::<u32>(uattr + 4)? as usize;
    let size = match size {
        0 => ATTR_SIZE_VER0,
        s if !(ATTR_SIZE_VER0..=4096).contains(&s) => {
            let _ = crate::uaccess::write::<u32>(uattr + 4, ATTR_SIZE as u32);
            return Err(E2BIG);
        }
        s => s,
    };
    let mut b = alloc::vec![0u8; size.max(ATTR_SIZE)];
    crate::uaccess::read_bytes(uattr, &mut b[..size])?;
    if b[ATTR_SIZE..].iter().any(|&x| x != 0) {
        let _ = crate::uaccess::write::<u32>(uattr + 4, ATTR_SIZE as u32);
        return Err(E2BIG);
    }
    let q = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let d = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let a = Attr {
        ty: d(0),
        config: q(8),
        sample_period: q(16),
        sample_type: q(24),
        read_format: q(32),
        bits: q(40),
        clockid: d(92) as i32,
        wakeup: d(48),
        regs_user: q(80),
        regs_intr: q(96),
    };
    let branch_sample_type = q(72);
    let sample_regs_user = q(80);
    let sample_stack_user = d(88);
    let sample_regs_intr = q(96);
    // __reserved_1 (bits 40-63 of the flags word): must be zero.
    if a.bits >> 40 != 0 {
        return Err(EINVAL);
    }
    if a.sample_type & !(SAMPLE_MAX - 1) != 0 {
        return Err(EINVAL);
    }
    if a.read_format & !(FORMAT_MAX - 1) != 0 {
        return Err(EINVAL);
    }
    if a.sample_type & SAMPLE_BRANCH_STACK != 0 {
        if branch_sample_type & !(BRANCH_MAX - 1) != 0 || branch_sample_type & !BRANCH_PLM_ALL == 0
        {
            return Err(EINVAL);
        }
    }
    let bad_regs = |m: u64| m == 0 || m & REG_NOSUPPORT != 0;
    if a.sample_type & SAMPLE_REGS_USER != 0 && bad_regs(sample_regs_user) {
        return Err(EINVAL);
    }
    if a.sample_type & SAMPLE_STACK_USER != 0
        && (sample_stack_user > u16::MAX as u32 || !sample_stack_user.is_multiple_of(8))
    {
        return Err(EINVAL);
    }
    if a.sample_type & SAMPLE_REGS_INTR != 0 && bad_regs(sample_regs_intr) {
        return Err(EINVAL);
    }
    // sigtrap needs remove_on_exec; inherit_thread needs inherit.
    if a.bit(37) && !a.bit(36) {
        return Err(EINVAL);
    }
    if a.bit(35) && !a.inherit() {
        return Err(EINVAL);
    }
    if a.inherit() && a.read_format & FORMAT_GROUP != 0 && a.sample_type & SAMPLE_READ != 0 {
        return Err(EINVAL);
    }
    let max_stack = u16::from_le_bytes(b[108..110].try_into().unwrap()) as u64;
    if a.sample_type & SAMPLE_CALLCHAIN != 0 && max_stack > MAX_STACK.load(Relaxed) {
        return Err(EOVERFLOW);
    }
    let _ = (sample_regs_user, sample_regs_intr);
    Ok(Attr {
        sample_type: a.sample_type,
        ..a
    })
}

pub fn sys_perf_event_open(
    uattr: u64,
    pid: i32,
    cpu: i32,
    group_fd: i32,
    flags: u64,
) -> KResult<u64> {
    if flags & !(FLAG_FD_NO_GROUP | FLAG_FD_OUTPUT | FLAG_PID_CGROUP | FLAG_FD_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let attr = copy_attr(uattr)?;
    if !attr.exclude_kernel() {
        allow_kernel()?;
    }
    // namespaces (bit 28), cgroup (bit 32): CAP_PERFMON.
    if (attr.bit(28) || attr.bit(32)) && !perfmon_capable() {
        return Err(EACCES);
    }
    if attr.freq() {
        if attr.sample_period > MAX_SAMPLE_RATE.load(Relaxed) {
            return Err(EINVAL);
        }
    } else if attr.sample_period & 1 << 63 != 0 {
        return Err(EINVAL);
    }
    if attr.sample_type & (SAMPLE_REGS_INTR | SAMPLE_PHYS_ADDR) != 0 {
        allow_kernel()?;
    }
    if flags & FLAG_PID_CGROUP != 0 && cpu == -1 {
        return Err(EINVAL);
    }
    let group = if group_fd != -1 {
        let f = current().files().lock().get(group_fd).map_err(|_| EBADF)?;
        let g = f.node.as_any().downcast_ref::<PerfFile>().ok_or(EBADF)?;
        if flags & FLAG_FD_NO_GROUP != 0 {
            None
        } else {
            Some(g.ev.clone())
        }
    } else {
        None
    };
    let task = if pid != -1 && flags & FLAG_PID_CGROUP == 0 {
        let t = if pid == 0 {
            crate::task::current_arc()
        } else {
            crate::pidns::find_task(pid as u32).ok_or(ESRCH)?
        };
        if t.process.zombie.lock().is_some() {
            return Err(ESRCH);
        }
        Some(t)
    } else {
        None
    };
    if let (Some(_), Some(g)) = (&task, &group)
        && g.attr.inherit() != attr.inherit()
    {
        return Err(EINVAL);
    }
    let ncpu = crate::smp::ncpus() as u32;
    if cpu < -1 || (cpu >= 0 && cpu as u32 >= ncpu) || (cpu == -1 && task.is_none()) {
        return Err(EINVAL);
    }
    if flags & FLAG_PID_CGROUP != 0 {
        // A cgroup directory: counted CPU-wide on that CPU here.
        let f = current().files().lock().get(pid).map_err(|_| EBADF)?;
        if f.node.kind() != Kind::Dir {
            return Err(EBADF);
        }
    }
    // The PMU: only software events.
    if attr.ty != TYPE_SOFTWARE || attr.config >= SW_MAX {
        return Err(ENOENT);
    }
    if attr.bit(31) {
        // aux_output: needs an AUX event as group leader.
        return Err(EOPNOTSUPP);
    }
    if attr.sample_type & SAMPLE_BRANCH_STACK != 0 {
        return Err(EOPNOTSUPP);
    }
    let a_regs = crate::uaccess::read::<u64>(uattr + 80).unwrap_or(0);
    let i_regs = crate::uaccess::read::<u64>(uattr + 96).unwrap_or(0);
    if (attr.sample_type & SAMPLE_REGS_USER != 0 && a_regs & REG_EXTENDED != 0)
        || (attr.sample_type & SAMPLE_REGS_INTR != 0 && i_regs & REG_EXTENDED != 0)
    {
        return Err(EOPNOTSUPP);
    }
    if attr.bit(25) && !matches!(attr.clockid, 0 | 1 | 4 | 7 | 11) {
        return Err(EINVAL);
    }
    if let Some(g) = &group {
        // A member joins a leader on the same task or CPU.
        let same = match (&g.scope, &task) {
            (Scope::Cpu(c), None) => *c as i32 == cpu,
            (Scope::Task, Some(t)) => {
                g.st.lock()
                    .targets
                    .first()
                    .is_some_and(|x| Arc::ptr_eq(&x.task, t))
            }
            _ => false,
        };
        if g.leader.is_some() || !same {
            return Err(EINVAL);
        }
        // perf_event_validate_size: every member's group read (and so a
        // sample's header size) stays within 16 KiB.
        let nr = 2 + g.siblings.lock().len();
        let too_big = |f: u64| read_size_for(f, nr) > 16 * 1024;
        if too_big(attr.read_format)
            || too_big(g.attr.read_format)
            || g.siblings
                .lock()
                .iter()
                .any(|m| too_big(m.attr.read_format))
        {
            return Err(E2BIG);
        }
    }
    let scope = match &task {
        Some(t) => {
            // PTRACE_MODE_READ_REALCREDS on another process.
            if !crate::task::cred::may_access(&current().process, &t.process) {
                return Err(EACCES);
            }
            Scope::Task
        }
        None => {
            if PARANOID.load(Relaxed) > 0 && !perfmon_capable() {
                return Err(EACCES);
            }
            Scope::Cpu(cpu as u32)
        }
    };
    let ev = Arc::new(Event {
        id: NEXT_ID.fetch_add(1, Relaxed),
        attr,
        scope,
        leader: group.clone(),
        siblings: SpinLock::new(Vec::new()),
        st: SpinLock::new(State {
            enabled: false,
            active: false,
            count: 0,
            enabled_ns: 0,
            running_ns: 0,
            targets: Vec::new(),
            cpu_base: (0, 0),
            cpu_sbase: 0,
            waiting_since: None,
            refresh: 0,
            closed: false,
        }),
        period: AtomicU64::new(attr.sample_period),
        rb: SpinLock::new(None),
        map: SpinLock::new(Weak::new()),
        lost: AtomicU64::new(0),
        left: AtomicU64::new(0),
    });
    ev.left.store(ev.cur_period(), Relaxed);
    if attr.sampling() {
        SAMPLING.fetch_add(1, Relaxed);
        if !matches!(ev.scope, Scope::Task) {
            CPU_SAMPLERS.lock().push(Arc::downgrade(&ev));
        }
    }
    if let Some(t) = &task {
        ev.attach(t);
        t.perf.lock().push(ev.clone());
        // An exec since the check may have let its events go before.
        use crate::task::cred;
        if cred::access_to(&t.process, cred::may_access, || ())?.is_none() {
            ev.detach(t);
            t.perf.lock().retain(|x| !Arc::ptr_eq(x, &ev));
            return Err(EACCES);
        }
    }
    if let Some(g) = &group {
        g.siblings.lock().push(ev.clone());
    }
    ev.set_enabled(!attr.disabled());
    current().perf_owned.lock().push(Arc::downgrade(&ev));
    let file = File::new(
        Arc::new(PerfFile {
            ev,
            ino: procfs_ino(),
        }),
        O_RDWR,
        "anon_inode:[perf_event]".into(),
    );
    crate::syscall::fs::install_fd(file, flags & FLAG_FD_CLOEXEC != 0)
}

/// Drop owned-event references that are gone (keeps the list short).
pub fn prune_owned(t: &Task) {
    t.perf_owned
        .lock()
        .retain(|w: &Weak<Event>| w.strong_count() > 0);
}

// ---- sampling ----

/// Sampling events open (fast exit for the fault and tick hooks).
static SAMPLING: AtomicUsize = AtomicUsize::new(0);
/// Sampling events counting a CPU.
static CPU_SAMPLERS: SpinLock<Vec<Weak<Event>>> = SpinLock::new(Vec::new());

const RECORD_LOST: u32 = 2;
const RECORD_SAMPLE: u32 = 9;
const MISC_KERNEL: u16 = 1;
const MISC_USER: u16 = 2;
const CONTEXT_KERNEL: u64 = -128i64 as u64;
const CONTEXT_USER: u64 = -512i64 as u64;
const REGS_ABI_NONE: u64 = 0;
const REGS_ABI_64: u64 = 2;
/// PERF_MEM_NA: op, level, snoop, lock and TLB not available.
const MEM_NA: u64 = 0x0508_0021;
/// Samples one tick or fault may produce for an event.
const MAX_BURST: u32 = 16;

const S_IP: u64 = 1 << 0;
const S_TID: u64 = 1 << 1;
const S_TIME: u64 = 1 << 2;
const S_ADDR: u64 = 1 << 3;
const S_ID: u64 = 1 << 6;
const S_CPU: u64 = 1 << 7;
const S_PERIOD: u64 = 1 << 8;
const S_STREAM_ID: u64 = 1 << 9;
const S_RAW: u64 = 1 << 10;
const S_WEIGHT: u64 = 1 << 14;
const S_DATA_SRC: u64 = 1 << 15;
const S_IDENTIFIER: u64 = 1 << 16;
const S_TRANSACTION: u64 = 1 << 17;
const S_AUX: u64 = 1 << 20;
const S_CGROUP: u64 = 1 << 21;
const S_DATA_PAGE_SIZE: u64 = 1 << 22;
const S_CODE_PAGE_SIZE: u64 = 1 << 23;
const S_WEIGHT_STRUCT: u64 = 1 << 24;

struct Rec(Vec<u8>);

impl Rec {
    fn new(ty: u32, misc: u16) -> Rec {
        let mut v = Vec::with_capacity(128);
        v.extend_from_slice(&ty.to_le_bytes());
        v.extend_from_slice(&misc.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        Rec(v)
    }
    fn q(&mut self, x: u64) {
        self.0.extend_from_slice(&x.to_le_bytes());
    }
    /// Sizes fit: perf_event_validate_size bounds the group read at 16 KiB.
    fn done(mut self) -> Vec<u8> {
        let n = self.0.len() as u16;
        self.0[6..8].copy_from_slice(&n.to_le_bytes());
        self.0
    }
}

/// x86 perf register `i` (enum perf_event_x86_regs) from a trap frame.
fn reg(tf: &crate::arch::TrapFrame, i: u32) -> u64 {
    match i {
        0 => tf.rax,
        1 => tf.rbx,
        2 => tf.rcx,
        3 => tf.rdx,
        4 => tf.rsi,
        5 => tf.rdi,
        6 => tf.rbp,
        7 => tf.rsp,
        8 => tf.rip,
        9 => tf.rflags,
        10 => tf.cs,
        11 => tf.ss,
        16 => tf.r8,
        17 => tf.r9,
        18 => tf.r10,
        19 => tf.r11,
        20 => tf.r12,
        21 => tf.r13,
        22 => tf.r14,
        23 => tf.r15,
        // ds, es, fs, gs: 0 in 64-bit mode.
        _ => 0,
    }
}

fn put_regs(r: &mut Rec, tf: Option<&crate::arch::TrapFrame>, mask: u64) {
    match tf {
        Some(tf) => {
            r.q(REGS_ABI_64);
            for i in 0..64 {
                if mask >> i & 1 != 0 {
                    r.q(reg(tf, i));
                }
            }
        }
        None => r.q(REGS_ABI_NONE),
    }
}

impl Event {
    /// The period of the next sample: sample_period, or for freq events
    /// 1e9/freq ns for the clocks (perf_swevent_init_hrtimer) and 1 else.
    fn cur_period(&self) -> u64 {
        if !self.attr.sampling() {
            return u64::MAX;
        }
        if self.attr.freq() {
            match self.cfg() {
                SW_CPU_CLOCK | SW_TASK_CLOCK => (1_000_000_000 / self.attr.sample_period).max(1),
                _ => 1,
            }
        } else {
            self.period.load(Relaxed).max(1)
        }
    }

    fn update_userpage(&self) {
        let rb = self.map.lock().upgrade();
        if let Some(rm) = rb {
            let (v, en, run) = self.values();
            rm.ring.update_user(v, en, run);
        }
    }

    fn time(&self) -> u64 {
        if self.attr.bit(25) {
            crate::syscall::time::clock_ns(self.attr.clockid).unwrap_or(0)
        } else {
            now()
        }
    }

    /// struct sample_id (sample_id_all) for the current task.
    fn sample_id(&self, r: &mut Rec) {
        if !self.attr.bit(18) {
            return;
        }
        let st = self.attr.sample_type;
        let t = current();
        if st & S_TID != 0 {
            r.q(t.process.pid as u64 | (t.tid() as u64) << 32);
        }
        if st & S_TIME != 0 {
            r.q(self.time());
        }
        if st & S_ID != 0 {
            r.q(self.id);
        }
        if st & S_STREAM_ID != 0 {
            r.q(self.id);
        }
        if st & S_CPU != 0 {
            r.q(crate::smp::cpu_id() as u64);
        }
        if st & S_IDENTIFIER != 0 {
            r.q(self.id);
        }
    }

    fn lost_record(&self, n: u64) -> Vec<u8> {
        let mut r = Rec::new(RECORD_LOST, 0);
        r.q(self.id);
        r.q(n);
        self.sample_id(&mut r);
        r.done()
    }

    /// PERF_RECORD_SAMPLE (perf_output_sample), fields in Linux's order.
    fn sample(self: &Arc<Self>, tf: &crate::arch::TrapFrame, addr: u64, period: u64) -> Vec<u8> {
        let st = self.attr.sample_type;
        let user = tf.from_user();
        let t = current();
        let mut r = Rec::new(RECORD_SAMPLE, if user { MISC_USER } else { MISC_KERNEL });
        if st & S_IDENTIFIER != 0 {
            r.q(self.id);
        }
        if st & S_IP != 0 {
            r.q(tf.rip);
        }
        if st & S_TID != 0 {
            r.q(t.process.pid as u64 | (t.tid() as u64) << 32);
        }
        if st & S_TIME != 0 {
            r.q(self.time());
        }
        if st & S_ADDR != 0 {
            r.q(addr);
        }
        if st & S_ID != 0 {
            r.q(self.id);
        }
        if st & S_STREAM_ID != 0 {
            r.q(self.id);
        }
        if st & S_CPU != 0 {
            r.q(crate::smp::cpu_id() as u64);
        }
        if st & S_PERIOD != 0 {
            r.q(period);
        }
        if st & SAMPLE_READ != 0 {
            for x in self.read() {
                r.q(x);
            }
        }
        if st & SAMPLE_CALLCHAIN != 0 {
            // The sampled frame only (no stack walk).
            let (ctx, skip) = if user {
                (CONTEXT_USER, self.attr.bit(22))
            } else {
                (CONTEXT_KERNEL, self.attr.bit(21))
            };
            if skip {
                r.q(0);
            } else {
                r.q(2);
                r.q(ctx);
                r.q(tf.rip);
            }
        }
        if st & S_RAW != 0 {
            // No raw data: a 4-byte size and 4 bytes of 0.
            r.0.extend_from_slice(&4u32.to_le_bytes());
            r.0.extend_from_slice(&0u32.to_le_bytes());
        }
        if st & SAMPLE_REGS_USER != 0 {
            put_regs(&mut r, user.then_some(tf), self.attr.regs_user);
        }
        if st & SAMPLE_STACK_USER != 0 {
            r.q(0);
        }
        if st & (S_WEIGHT | S_WEIGHT_STRUCT) != 0 {
            r.q(0);
        }
        if st & S_DATA_SRC != 0 {
            r.q(MEM_NA);
        }
        if st & S_TRANSACTION != 0 {
            r.q(0);
        }
        if st & SAMPLE_REGS_INTR != 0 {
            put_regs(&mut r, Some(tf), self.attr.regs_intr);
        }
        if st & SAMPLE_PHYS_ADDR != 0 {
            r.q(0);
        }
        if st & S_CGROUP != 0 {
            r.q(1);
        }
        if st & S_DATA_PAGE_SIZE != 0 {
            r.q(if addr != 0 { PAGE } else { 0 });
        }
        if st & S_CODE_PAGE_SIZE != 0 {
            r.q(PAGE);
        }
        if st & S_AUX != 0 {
            r.q(0);
        }
        r.done()
    }

    /// Clock events: CPU time (task) or time (CPU) since the last check.
    fn clock_delta(&self) -> u64 {
        let mut s = self.st.lock();
        match self.scope {
            Scope::Task => {
                let me = current();
                match s.targets.iter_mut().find(|x| core::ptr::eq(&*x.task, me)) {
                    Some(x) => {
                        let r = x.task.runtime_ns();
                        let d = r.saturating_sub(x.sbase);
                        x.sbase = r;
                        d
                    }
                    None => 0,
                }
            }
            Scope::Cpu(_) => {
                let n = now();
                let d = n.saturating_sub(s.cpu_sbase);
                s.cpu_sbase = n;
                d
            }
        }
    }

    /// Whether a sample in the context of `tf` is excluded.
    fn excluded(&self, tf: &crate::arch::TrapFrame) -> bool {
        let user = tf.from_user();
        (user && self.attr.bit(4))
            || (!user && self.attr.exclude_kernel())
            || (self.attr.bit(7) && current().tid() == 0)
    }

    /// `n` more events (or ns): a sample each time the period runs out.
    fn account(self: &Arc<Self>, n: u64, tf: &crate::arch::TrapFrame, addr: u64, emit: bool) {
        if !self.st.lock().active {
            return;
        }
        let mut n = n;
        let mut burst = 0;
        loop {
            let left = self.left.load(Relaxed);
            if n < left {
                self.left.store(left - n, Relaxed);
                return;
            }
            n -= left;
            let period = self.cur_period();
            self.left.store(period, Relaxed);
            if emit {
                self.overflow(tf, addr, period);
            }
            burst += 1;
            if burst >= MAX_BURST {
                return;
            }
        }
    }

    /// __perf_event_overflow: the IOC_REFRESH limit, then the record.
    fn overflow(self: &Arc<Self>, tf: &crate::arch::TrapFrame, addr: u64, period: u64) {
        let stop = {
            let mut s = self.st.lock();
            if s.refresh > 0 {
                s.refresh -= 1;
                s.refresh == 0
            } else {
                false
            }
        };
        let rb = self.rb.lock().clone();
        if let Some(rb) = rb {
            let rec = self.sample(tf, addr, period);
            let wake = if self.attr.bit(14) {
                0
            } else {
                self.attr.wakeup
            };
            if !rb.output(&rec, &|n| self.lost_record(n), wake) {
                self.lost.fetch_add(1, Relaxed);
            }
        }
        if stop {
            self.set_enabled(false);
        }
    }
}

/// The sampling events that count for the current task on this CPU.
fn samplers() -> Vec<Arc<Event>> {
    let t = current();
    let mut v: Vec<Arc<Event>> = t
        .perf
        .lock()
        .iter()
        .filter(|e| e.attr.sampling())
        .cloned()
        .collect();
    let cpu = crate::smp::cpu_id();
    for w in CPU_SAMPLERS.lock().iter() {
        if let Some(e) = w.upgrade()
            && matches!(e.scope, Scope::Cpu(c) if c == cpu)
        {
            v.push(e);
        }
    }
    v
}

/// A page fault was resolved (`tf`: the faulting context).
pub fn page_fault(tf: &crate::arch::TrapFrame, addr: u64, major: bool) {
    if SAMPLING.load(Relaxed) == 0 || !crate::task::has_current() {
        return;
    }
    let minmaj = if major {
        SW_PAGE_FAULTS_MAJ
    } else {
        SW_PAGE_FAULTS_MIN
    };
    for e in samplers() {
        let c = e.cfg();
        if (c == SW_PAGE_FAULTS || c == minmaj) && !e.excluded(tf) {
            e.account(1, tf, addr, true);
        }
    }
}

/// A scheduler tick on this CPU (`tf`: the interrupted context).
pub fn tick(tf: &crate::arch::TrapFrame) {
    if SAMPLING.load(Relaxed) == 0 || !crate::task::has_current() {
        return;
    }
    let idle = current().tid() == 0;
    for e in samplers() {
        let c = e.cfg();
        if c == SW_CPU_CLOCK || (c == SW_TASK_CLOCK && !idle) {
            // perf_swevent_hrtimer: the period runs; excluded contexts
            // just aren't sampled.
            let emit = !e.excluded(tf);
            let d = e.clock_delta();
            e.account(d, tf, 0, emit);
        }
    }
}
