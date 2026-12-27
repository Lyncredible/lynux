//! cgroup v2: one hierarchy (the `cgroup2` filesystem) with the cpu, memory
//! and pids controllers. Processes belong to one cgroup each, inherited at
//! fork and changed by writing cgroup.procs. pids.max is enforced at fork
//! and clone (EAGAIN); cpu and memory report usage (cpu.stat,
//! memory.current: pages charged where they were allocated).
use crate::errno::*;
use crate::fs::{
    DirEntry, Kind, Node, POLL_READ, POLL_WRITE, POLLERR, POLLPRI, Stat, StatFs, Timespec,
};
use crate::sync::SpinLock;
use crate::task::{self, Process};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};

pub const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
pub const DEV: u64 = 0x1e;
const MAX: u64 = u64::MAX;

/// Controllers, as bits of `subtree`.
const CTRL: [&str; 3] = ["cpu", "memory", "pids"];
const CPU: u32 = 1;
const MEMORY: u32 = 2;
const PIDS: u32 = 4;
/// Domain controllers (subject to "no internal processes").
const DOMAIN: u32 = MEMORY;

pub struct Cgroup {
    pub id: u64,
    name: String,
    /// Strong, so that pages still charged to a removed cgroup keep the
    /// chain to the root (Linux's offline memcgs pin their parents).
    parent: Option<Arc<Cgroup>>,
    me: Weak<Cgroup>,
    children: SpinLock<BTreeMap<String, Arc<Cgroup>>>,
    /// Controllers enabled for the children (cgroup.subtree_control).
    subtree: AtomicU32,
    removed: AtomicBool,
    max_depth: AtomicU64,
    max_descendants: AtomicU64,
    pids_max: AtomicU64,
    /// Forks refused by this cgroup's pids.max.
    pids_hits: AtomicU64,
    mem: [AtomicU64; 4], // max, high, low, min
    /// memory.events: max, oom, oom_kill (this cgroup and below).
    mem_events: [AtomicU64; 3],
    /// User pages allocated here or below since creation (when limited):
    /// memory.max is checked every CHARGE_BATCH of them.
    mem_charge: AtomicU64,
    /// Pages charged here or below (memory.current): user and shmem pages
    /// stay charged to the cgroup that allocated them until freed, as
    /// Linux's memcg (moving a process doesn't move its charges).
    mem_usage: AtomicU64,
    cpu_max: SpinLock<(u64, u64)>,
    cpu_weight: AtomicU64,
    /// CPU time (user, system ns) of everything that ran here or below,
    /// charged as it is used: kept across exits, migrations and removed
    /// children.
    cpu_ns: [AtomicU64; 2],
    born: Timespec,
    /// Whether it or one below has a process, and how often that changed
    /// (cgroup.events).
    populated: AtomicBool,
    events: AtomicU64,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static ROOT: SpinLock<Option<Arc<Cgroup>>> = SpinLock::new(None);

impl Cgroup {
    fn new(name: &str, parent: Option<Arc<Cgroup>>) -> Arc<Cgroup> {
        Arc::new_cyclic(|me| Cgroup {
            id: NEXT_ID.fetch_add(1, Relaxed),
            name: name.into(),
            parent,
            me: me.clone(),
            children: SpinLock::new(BTreeMap::new()),
            subtree: AtomicU32::new(0),
            removed: AtomicBool::new(false),
            max_depth: AtomicU64::new(MAX),
            max_descendants: AtomicU64::new(MAX),
            pids_max: AtomicU64::new(MAX),
            pids_hits: AtomicU64::new(0),
            mem: [
                AtomicU64::new(MAX),
                AtomicU64::new(MAX),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            mem_events: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            mem_charge: AtomicU64::new(0),
            mem_usage: AtomicU64::new(0),
            cpu_max: SpinLock::new((MAX, 100_000)),
            cpu_weight: AtomicU64::new(100),
            cpu_ns: [AtomicU64::new(0), AtomicU64::new(0)],
            born: Timespec::now(),
            populated: AtomicBool::new(false),
            events: AtomicU64::new(0),
        })
    }

    fn arc(&self) -> Arc<Cgroup> {
        self.me.upgrade().unwrap()
    }

    fn parent(&self) -> Option<Arc<Cgroup>> {
        self.parent.clone()
    }

    fn is_root(&self) -> bool {
        self.parent().is_none()
    }

    /// Path from the root: "/" or "/a/b".
    pub fn path(&self) -> String {
        let mut parts = Vec::new();
        let mut c = Some(self.arc());
        while let Some(g) = c {
            if g.is_root() {
                break;
            }
            parts.push(g.name.clone());
            c = g.parent();
        }
        parts.reverse();
        format!("/{}", parts.join("/"))
    }

    /// Whether `self` is `other` or below it.
    fn within(&self, other: &Cgroup) -> bool {
        let mut c = Some(self.arc());
        while let Some(g) = c {
            if g.id == other.id {
                return true;
            }
            c = g.parent();
        }
        false
    }

    /// Controllers available here: all at the root, else the parent's
    /// subtree_control.
    fn controllers(&self) -> u32 {
        self.parent()
            .map_or(CPU | MEMORY | PIDS, |p| p.subtree.load(Relaxed))
    }

    fn descendants(&self) -> u64 {
        self.children
            .lock()
            .values()
            .map(|c| 1 + c.descendants())
            .sum()
    }

    pub fn mem_max(&self) -> u64 {
        self.mem[0].load(Relaxed)
    }

    /// The innermost cgroup from here up whose memory.max is exceeded.
    pub fn over_mem_max(&self) -> Option<Arc<Cgroup>> {
        let mut cg = self.me.upgrade();
        while let Some(c) = cg {
            let max = c.mem_max();
            if max != MAX && !c.is_root() && mem_current(&c) > max {
                return Some(c);
            }
            cg = c.parent.clone();
        }
        None
    }

    /// A user page allocated by a process here: counted in each limited
    /// cgroup from here up; true if one of them completed a batch of 16
    /// (bounding each limited group's overshoot by its own allocations).
    pub fn charge_page(&self) -> bool {
        let mut due = false;
        let mut cg = self.me.upgrade();
        while let Some(c) = cg {
            if c.mem_max() != MAX && c.mem_charge.fetch_add(1, Relaxed) % 16 == 15 {
                due = true;
            }
            cg = c.parent.clone();
        }
        due
    }

    /// Whether any memory.max applies here (a cheap check before
    /// measuring usage).
    pub fn mem_limited(&self) -> bool {
        let mut cg = self.me.upgrade();
        while let Some(c) = cg {
            if c.mem_max() != MAX {
                return true;
            }
            cg = c.parent.clone();
        }
        false
    }

    /// An OOM in this cgroup (`kill`: and a process was killed), counted
    /// here and in every ancestor.
    pub fn oom_event(&self, kill: bool) {
        let mut cg = self.me.upgrade();
        while let Some(c) = cg {
            c.mem_events[0].fetch_add(1, Relaxed);
            c.mem_events[1].fetch_add(1, Relaxed);
            if kill {
                c.mem_events[2].fetch_add(1, Relaxed);
            }
            cg = c.parent.clone();
        }
    }

    /// Processes in this cgroup only (`all`: or below).
    pub fn procs(&self, all: bool) -> Vec<Arc<Process>> {
        task::all_processes()
            .into_iter()
            .filter(|p| !p.threads.lock().is_empty())
            .filter(|p| {
                let g = p.cgroup.lock().clone();
                if all { g.within(self) } else { g.id == self.id }
            })
            .collect()
    }

    /// A process came or went: note where that changed `populated`.
    pub fn update_populated(&self) {
        static ONE: SpinLock<()> = SpinLock::new(());
        if self.is_root() {
            return;
        }
        let mut changed = false;
        let one = ONE.lock();
        // Where there are processes, for all levels at once.
        let used: Vec<Arc<Cgroup>> = task::all_processes()
            .into_iter()
            .filter(|p| !p.threads.lock().is_empty())
            .map(|p| p.cgroup.lock().clone())
            .filter(|g| !g.is_root())
            .collect();
        let mut c = Some(self.arc());
        while let Some(g) = c.filter(|g| !g.is_root()) {
            let now = used.iter().any(|u| u.within(&g));
            if g.populated.swap(now, Relaxed) != now {
                g.events.fetch_add(1, Relaxed);
                changed = true;
            }
            c = g.parent();
        }
        drop(one);
        if changed {
            crate::task::wait::poll_wake();
        }
    }

    fn tasks(&self) -> u64 {
        self.procs(true)
            .iter()
            .map(|p| p.threads.lock().len() as u64)
            .sum()
    }
}

pub fn root() -> Arc<Cgroup> {
    ROOT.lock()
        .get_or_insert_with(|| Cgroup::new("", None))
        .clone()
}

/// Held while processes change cgroup.
static MOVES: SpinLock<()> = SpinLock::new(());

/// Move `p` to `to`; its former cgroup.
fn put_in(p: &Process, to: Arc<Cgroup>) -> Arc<Cgroup> {
    let _moves = MOVES.lock();
    core::mem::replace(&mut *p.cgroup.lock(), to)
}

/// `child`, that `parent` forked, has its first thread and is counted from
/// here on. It was put in `first`: the parent may have moved since, and it
/// goes along (cgroup_post_fork); or it was moved itself, uncounted.
pub fn forked(parent: &Process, child: &Process, first: &Arc<Cgroup>) {
    let cg = {
        let _moves = MOVES.lock();
        let now = parent.cgroup.lock().clone();
        let mut c = child.cgroup.lock();
        if c.id == first.id {
            if now.id == first.id {
                return;
            }
            *c = now;
        }
        c.clone()
    };
    cg.update_populated();
    first.update_populated();
}

/// The cgroup of directory `fd`, for a new process of the caller's
/// (CLONE_INTO_CGROUP; cgroup_css_set_fork).
pub fn to_enter(fd: i32) -> KResult<Arc<Cgroup>> {
    let f = crate::syscall::fs::file(fd)?;
    let cg = match f.node.as_any().downcast_ref::<Dir>() {
        Some(d) => d.cg.clone(),
        None => return Err(EBADF),
    };
    if cg.removed.load(Relaxed) {
        return Err(ENOENT);
    }
    // Its cgroup.procs is root's to write.
    let c = *task::current().process.cred.lock();
    if c.euid != 0 && !task::cred::capable(task::cred::CAP_DAC_OVERRIDE) {
        return Err(EACCES);
    }
    if !cg.is_root() && cg.subtree.load(Relaxed) & DOMAIN != 0 {
        return Err(EBUSY);
    }
    Ok(cg)
}

/// Before creating a task in `cg`: EAGAIN when that would pass a
/// pids.max on the way up (counted where the pids controller is on).
pub fn charge_fork(cg: &Arc<Cgroup>) -> KResult<()> {
    let mut c = Some(cg.clone());
    while let Some(g) = c {
        let max = g.pids_max.load(Relaxed);
        if max != MAX && g.controllers() & PIDS != 0 && g.tasks() + 1 > max {
            g.pids_hits.fetch_add(1, Relaxed);
            return Err(EAGAIN);
        }
        c = g.parent();
    }
    Ok(())
}

/// A tick of CPU time used by `p` (timer interrupt): charged to its cgroup
/// and every ancestor. Skipped if the membership is being changed.
pub fn charge_cpu(p: &Process, user: bool, ns: u64) {
    let Some(g) = p.cgroup.try_lock().map(|g| g.clone()) else {
        return;
    };
    let i = if user { 0 } else { 1 };
    let mut c = Some(g);
    while let Some(g) = c {
        g.cpu_ns[i].fetch_add(ns, Relaxed);
        c = g.parent();
    }
}

/// /proc/<pid>/cgroup.
pub fn proc_cgroup(p: &Process) -> String {
    format!("0::{}\n", p.cgroup.lock().path())
}

/// /proc/cgroups (the v1 table: every controller on hierarchy 0).
pub fn proc_cgroups() -> String {
    let n = 1 + root().descendants();
    let mut s = String::from("#subsys_name\thierarchy\tnum_cgroups\tenabled\n");
    for c in CTRL {
        s += &format!("{c}\t0\t{n}\t1\n");
    }
    s
}

/// The filesystem root (every mount shows the one hierarchy).
pub fn mount_root() -> Arc<dyn Node> {
    Arc::new(Dir { cg: root() })
}

fn names(bits: u32) -> String {
    CTRL.iter()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(" ")
}

fn max_str(v: u64) -> String {
    if v == MAX {
        "max".into()
    } else {
        v.to_string()
    }
}

/// "max" or a number (with a K/M/G/T suffix when `mem`).
fn parse_max(s: &str, mem: bool) -> KResult<u64> {
    let s = s.trim();
    if s == "max" {
        return Ok(MAX);
    }
    let (num, mul) = match s.as_bytes().last() {
        Some(b'k' | b'K') if mem => (&s[..s.len() - 1], 1u64 << 10),
        Some(b'm' | b'M') if mem => (&s[..s.len() - 1], 1 << 20),
        Some(b'g' | b'G') if mem => (&s[..s.len() - 1], 1 << 30),
        Some(b't' | b'T') if mem => (&s[..s.len() - 1], 1 << 40),
        _ => (s, 1),
    };
    let v: u64 = num.parse().map_err(|_| EINVAL)?;
    let v = v.checked_mul(mul).ok_or(EINVAL)?;
    // Memory limits are kept in whole pages.
    Ok(if mem { v & !0xfff } else { v })
}

/// The interface files of `cg`: (name, writable).
fn files(cg: &Cgroup) -> Vec<(&'static str, bool)> {
    let mut v = alloc::vec![
        ("cgroup.controllers", false),
        ("cgroup.max.depth", true),
        ("cgroup.max.descendants", true),
        ("cgroup.procs", true),
        ("cgroup.stat", false),
        ("cgroup.subtree_control", true),
        ("cgroup.threads", false),
        ("cpu.stat", false),
    ];
    if !cg.is_root() {
        v.push(("cgroup.events", false));
        v.push(("cgroup.type", false));
        let c = cg.controllers();
        if c & CPU != 0 {
            v.extend([("cpu.max", true), ("cpu.weight", true)]);
        }
        if c & MEMORY != 0 {
            v.extend([
                ("memory.current", false),
                ("memory.events", false),
                ("memory.high", true),
                ("memory.low", true),
                ("memory.max", true),
                ("memory.min", true),
                ("memory.stat", false),
                ("memory.swap.current", false),
                ("memory.swap.max", true),
            ]);
        }
        if c & PIDS != 0 {
            v.extend([
                ("pids.current", false),
                ("pids.events", false),
                ("pids.max", true),
            ]);
        }
    }
    v
}

fn read(cg: &Cgroup, name: &str) -> String {
    let mem_idx = |n: &str| {
        ["memory.max", "memory.high", "memory.low", "memory.min"]
            .iter()
            .position(|x| *x == n)
    };
    match name {
        "cgroup.controllers" => format!("{}\n", names(cg.controllers())),
        "cgroup.subtree_control" => format!("{}\n", names(cg.subtree.load(Relaxed))),
        "cgroup.max.depth" => format!("{}\n", max_str(cg.max_depth.load(Relaxed))),
        "cgroup.max.descendants" => format!("{}\n", max_str(cg.max_descendants.load(Relaxed))),
        "cgroup.procs" | "cgroup.threads" => {
            let mut ids: Vec<u32> = Vec::new();
            for p in cg.procs(false) {
                if name == "cgroup.procs" {
                    ids.push(crate::pidns::vnr(p.pid));
                } else {
                    ids.extend(p.threads.lock().iter().map(|t| crate::pidns::vnr(t.tid())));
                }
            }
            ids.retain(|&i| i != 0); // not visible from here
            ids.iter().map(|i| format!("{i}\n")).collect()
        }
        "cgroup.stat" => format!(
            "nr_descendants {}\nnr_dying_descendants 0\n",
            cg.descendants()
        ),
        "cgroup.events" => format!("populated {}\nfrozen 0\n", !cg.procs(true).is_empty() as u8),
        "cgroup.type" => "domain\n".into(),
        "cpu.stat" => {
            let u = cg.cpu_ns[0].load(Relaxed) / 1000;
            let s = cg.cpu_ns[1].load(Relaxed) / 1000;
            let mut out = format!("usage_usec {}\nuser_usec {u}\nsystem_usec {s}\n", u + s);
            if cg.subtree.load(Relaxed) & CPU != 0 || cg.controllers() & CPU != 0 {
                out +=
                    "nr_periods 0\nnr_throttled 0\nthrottled_usec 0\nnr_bursts 0\nburst_usec 0\n";
            }
            out
        }
        "cpu.max" => {
            let (q, p) = *cg.cpu_max.lock();
            format!("{} {p}\n", max_str(q))
        }
        "cpu.weight" => format!("{}\n", cg.cpu_weight.load(Relaxed)),
        "memory.current" => format!("{}\n", mem_current(cg)),
        "memory.stat" => format!("anon {}\nfile 0\nkernel 0\nshmem 0\n", mem_current(cg)),
        "memory.events" => {
            let e = |i: usize| cg.mem_events[i].load(Relaxed);
            format!(
                "low 0\nhigh 0\nmax {}\noom {}\noom_kill {}\noom_group_kill 0\n",
                e(0),
                e(1),
                e(2)
            )
        }
        "memory.swap.current" => "0\n".into(),
        "memory.swap.max" => "max\n".into(),
        n if mem_idx(n).is_some() => {
            format!("{}\n", max_str(cg.mem[mem_idx(n).unwrap()].load(Relaxed)))
        }
        "pids.current" => format!("{}\n", cg.tasks()),
        "pids.events" => format!("max {}\n", cg.pids_hits.load(Relaxed)),
        "pids.max" => format!("{}\n", max_str(cg.pids_max.load(Relaxed))),
        _ => String::new(),
    }
}

/// Resident memory of the processes below `cg` (each address space once).
fn mem_current(cg: &Cgroup) -> u64 {
    cg.mem_usage.load(Relaxed) * 4096
}

/// Charge frame `p`, just allocated for user memory or shmem, to the
/// current task's cgroup and its ancestors. The frame holds a reference
/// to the cgroup until it is freed (`uncharge_frame`).
pub fn charge_frame(p: u64) {
    if !task::has_current() {
        return;
    }
    let cg = task::current().process.cgroup.lock().clone();
    let mut c = Some(cg.clone());
    while let Some(g) = c {
        g.mem_usage.fetch_add(1, Relaxed);
        c = g.parent.clone();
    }
    crate::mm::frame::set_owner(p, Arc::into_raw(cg) as usize);
}

/// The directory inode of the cgroup `owner` (what `charge_frame` stored
/// for a frame still charged) names.
pub fn owner_ino(owner: usize) -> u64 {
    // SAFETY: the frame's charge holds a reference to it.
    unsafe { (*(owner as *const Cgroup)).id << 6 }
}

/// A charged frame was freed: `owner` is what `charge_frame` stored.
pub fn uncharge_frame(owner: usize) {
    // SAFETY: `owner` came from Arc::into_raw in charge_frame, once.
    let cg = unsafe { Arc::from_raw(owner as *const Cgroup) };
    let mut c = Some(cg);
    while let Some(g) = c {
        g.mem_usage.fetch_sub(1, Relaxed);
        c = g.parent.clone();
    }
}

fn write(cg: &Cgroup, name: &str, buf: &[u8]) -> KResult<()> {
    let s = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    match name {
        "cgroup.procs" => {
            let n: u32 = s.trim().parse().map_err(|_| EINVAL)?;
            let p = if n == 0 {
                task::current().process.clone()
            } else {
                crate::pidns::find_process(n).ok_or(ESRCH)?
            };
            if cg.removed.load(Relaxed) {
                return Err(ENOENT);
            }
            // No internal processes: a non-root cgroup that hands domain
            // controllers (memory; cpu and pids are threaded) to its
            // children holds none itself.
            if !cg.is_root() && cg.subtree.load(Relaxed) & DOMAIN != 0 {
                return Err(EBUSY);
            }
            let me = task::current().process.clone();
            let c = *me.cred.lock();
            let o = *p.cred.lock();
            if c.euid != 0 && c.euid != o.uid && c.euid != o.suid {
                return Err(EACCES);
            }
            let old = put_in(&p, cg.arc());
            cg.update_populated();
            old.update_populated();
            Ok(())
        }
        "cgroup.subtree_control" => {
            let have = cg.controllers();
            let mut bits = cg.subtree.load(Relaxed);
            for tok in s.split_whitespace() {
                let (on, n) = match tok.as_bytes()[0] {
                    b'+' => (true, &tok[1..]),
                    b'-' => (false, &tok[1..]),
                    _ => return Err(EINVAL),
                };
                let i = CTRL.iter().position(|c| *c == n).ok_or(EINVAL)?;
                let b = 1 << i;
                if on {
                    if have & b == 0 {
                        return Err(ENOENT);
                    }
                    bits |= b;
                } else {
                    // Still handed further down by a child.
                    if cg
                        .children
                        .lock()
                        .values()
                        .any(|c| c.subtree.load(Relaxed) & b != 0)
                    {
                        return Err(EBUSY);
                    }
                    bits &= !b;
                }
            }
            if bits & !cg.subtree.load(Relaxed) & DOMAIN != 0
                && !cg.is_root()
                && !cg.procs(false).is_empty()
            {
                return Err(EBUSY);
            }
            cg.subtree.store(bits, Relaxed);
            Ok(())
        }
        "cgroup.max.depth" => {
            cg.max_depth.store(parse_max(s, false)?, Relaxed);
            Ok(())
        }
        "cgroup.max.descendants" => {
            cg.max_descendants.store(parse_max(s, false)?, Relaxed);
            Ok(())
        }
        "pids.max" => {
            cg.pids_max.store(parse_max(s, false)?, Relaxed);
            Ok(())
        }
        "memory.max" | "memory.high" | "memory.low" | "memory.min" => {
            let i = ["memory.max", "memory.high", "memory.low", "memory.min"]
                .iter()
                .position(|x| *x == name)
                .unwrap();
            let v = parse_max(s, true)?;
            if i >= 2 && v == MAX {
                return Err(EINVAL);
            }
            cg.mem[i].store(v, Relaxed);
            Ok(())
        }
        "memory.swap.max" => parse_max(s, true).map(|_| ()),
        "cpu.max" => {
            let mut it = s.split_whitespace();
            let q = parse_max(it.next().ok_or(EINVAL)?, false)?;
            let mut m = cg.cpu_max.lock();
            let p = match it.next() {
                Some(p) => p.parse().map_err(|_| EINVAL)?,
                None => m.1,
            };
            if !(1000..=1_000_000).contains(&p) || (q != MAX && q < 1000) {
                return Err(EINVAL);
            }
            *m = (q, p);
            Ok(())
        }
        "cpu.weight" => {
            let w: u64 = s.trim().parse().map_err(|_| EINVAL)?;
            if !(1..=10000).contains(&w) {
                return Err(ERANGE);
            }
            cg.cpu_weight.store(w, Relaxed);
            Ok(())
        }
        _ => Err(EINVAL),
    }
}

fn stat(ino: u64, mode: u32, t: Timespec) -> Stat {
    Stat {
        dev: DEV,
        ino,
        mode,
        nlink: 1,
        atime: t,
        mtime: t,
        ctime: t,
        ..Default::default()
    }
}

fn file_ino(cg: &Cgroup, name: &str) -> u64 {
    let i = files(cg).iter().position(|(n, _)| *n == name).unwrap_or(63) as u64;
    (cg.id << 6) | (i + 1)
}

struct Dir {
    cg: Arc<Cgroup>,
}

impl Node for Dir {
    fn stat(&self) -> Stat {
        Stat {
            nlink: 2 + self.cg.children.lock().len() as u32,
            ..stat(self.cg.id << 6, 0o40755, self.cg.born)
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn statfs(&self) -> Option<StatFs> {
        Some(StatFs {
            magic: CGROUP2_SUPER_MAGIC,
            bsize: 4096,
            namelen: 255,
            ..Default::default()
        })
    }
    fn lookup(&self, name: &str) -> KResult<Arc<dyn Node>> {
        if name == ".." {
            let cg = self.cg.parent().unwrap_or_else(|| self.cg.clone());
            return Ok(Arc::new(Dir { cg }));
        }
        if let Some(c) = self.cg.children.lock().get(name) {
            return Ok(Arc::new(Dir { cg: c.clone() }));
        }
        let (n, w) = *files(&self.cg)
            .iter()
            .find(|(n, _)| *n == name)
            .ok_or(ENOENT)?;
        Ok(Arc::new(File {
            cg: self.cg.clone(),
            name: n,
            writable: w,
            text: None,
            seen: false.into(),
            events: 0.into(),
        }))
    }
    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        let mut v: Vec<DirEntry> = files(&self.cg)
            .iter()
            .map(|(n, _)| DirEntry {
                name: n.to_string(),
                ino: file_ino(&self.cg, n),
                kind: Kind::File,
                cookie: 0,
            })
            .collect();
        for (n, c) in self.cg.children.lock().iter() {
            v.push(DirEntry {
                name: n.clone(),
                ino: c.id << 6,
                kind: Kind::Dir,
                cookie: 0,
            });
        }
        Ok(v)
    }
    fn create(&self, name: &str, kind: Kind, _mode: u32, _rdev: u64) -> KResult<Arc<dyn Node>> {
        if kind != Kind::Dir {
            return Err(EPERM);
        }
        if self.cg.removed.load(Relaxed) {
            return Err(ENOENT);
        }
        if name.contains('/') || files(&self.cg).iter().any(|(n, _)| *n == name) {
            return Err(EEXIST);
        }
        // cgroup.max.depth / max.descendants on the way up.
        let mut c = Some(self.cg.clone());
        let mut below = 1;
        while let Some(g) = c {
            if below > g.max_depth.load(Relaxed)
                || g.descendants() + 1 > g.max_descendants.load(Relaxed)
            {
                return Err(EAGAIN);
            }
            below += 1;
            c = g.parent();
        }
        let mut ch = self.cg.children.lock();
        if ch.contains_key(name) {
            return Err(EEXIST);
        }
        let g = Cgroup::new(name, Some(self.cg.clone()));
        ch.insert(name.into(), g.clone());
        Ok(Arc::new(Dir { cg: g }))
    }
    fn unlink(&self, name: &str, dir: bool) -> KResult<()> {
        let c = match self.cg.children.lock().get(name) {
            Some(c) => c.clone(),
            None if files(&self.cg).iter().any(|(n, _)| *n == name) => return Err(EPERM),
            None => return Err(ENOENT),
        };
        if !dir {
            return Err(EISDIR);
        }
        if !c.children.lock().is_empty() || !c.procs(true).is_empty() {
            return Err(EBUSY);
        }
        c.removed.store(true, Relaxed);
        self.cg.children.lock().remove(name);
        Ok(())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct File {
    cg: Arc<Cgroup>,
    name: &'static str,
    writable: bool,
    /// An open file's text (seq_file): made by a read at offset 0, so
    /// reads that continue it see one consistent version.
    text: Option<SpinLock<String>>,
    /// Something of it was read: an empty list was not (kernfs_seq_show).
    seen: core::sync::atomic::AtomicBool,
    /// The cgroup's `events` when it was read.
    events: AtomicU64,
}

impl Node for File {
    fn stat(&self) -> Stat {
        let mode = if self.writable { 0o100644 } else { 0o100444 };
        stat(file_ino(&self.cg, self.name), mode, self.cg.born)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(Arc::new(File {
            cg: self.cg.clone(),
            name: self.name,
            writable: self.writable,
            text: Some(SpinLock::new(read(&self.cg, self.name))),
            seen: false.into(),
            events: 0.into(),
        }))
    }
    fn can_poll(&self) -> bool {
        true
    }
    /// kernfs_generic_poll: changed since it was read, or never read. Only
    /// cgroup.events tells of changes.
    fn poll(&self) -> u16 {
        let changed = || {
            self.name == "cgroup.events"
                && self.events.load(Relaxed) != self.cg.events.load(Relaxed)
        };
        match !self.seen.load(Relaxed) || changed() {
            true => POLL_READ | POLL_WRITE | POLLERR | POLLPRI,
            false => POLL_READ | POLL_WRITE,
        }
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let s = match &self.text {
            Some(t) => {
                let mut t = t.lock();
                if off == 0 {
                    // First: a change meanwhile is told again.
                    self.events.store(self.cg.events.load(Relaxed), Relaxed);
                    *t = read(&self.cg, self.name);
                }
                t.clone()
            }
            None => read(&self.cg, self.name),
        };
        if !s.is_empty() {
            self.seen.store(true, Relaxed);
        }
        let b = s.as_bytes();
        let o = (off as usize).min(b.len());
        let n = buf.len().min(b.len() - o);
        buf[..n].copy_from_slice(&b[o..o + n]);
        Ok(n)
    }
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if !self.writable {
            return Err(EACCES);
        }
        write(&self.cg, self.name, buf)?;
        Ok(buf.len())
    }
    fn truncate(&self, _len: u64) -> KResult<()> {
        Ok(())
    }
    fn statfs(&self) -> Option<StatFs> {
        Some(StatFs {
            magic: CGROUP2_SUPER_MAGIC,
            bsize: 4096,
            namelen: 255,
            ..Default::default()
        })
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
