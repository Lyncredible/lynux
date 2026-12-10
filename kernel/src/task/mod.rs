//! Tasks (threads), processes (thread groups) and the round-robin scheduler.
pub mod acct;
pub mod coredump;
pub mod cred;
pub mod exit;
pub mod itimer;
pub mod ptrace;
pub mod signal;
pub mod switch;
pub mod wait;

use crate::arch::{TrapFrame, gdt, msr};
use crate::fd::FdTable;
use crate::fs::path::Base;
use crate::mm::vm::Mm;
use crate::sync::SpinLock;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};
use signal::{SigAction, SigSet};
use switch::FpuState;
use wait::WaitQueue;

pub const KSTACK_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum State {
    Running = 0,
    Runnable = 1,
    Interruptible = 2,
    Uninterruptible = 3,
    Stopped = 4,
    Dead = 5,
}

/// Filesystem context (CLONE_FS shares it).
#[derive(Clone)]
pub struct FsCtx {
    pub root: Arc<dyn crate::fs::Node>,
    /// Where `root` is in the mount namespace's path space ("/" unless
    /// chrooted): mount targets are kept in that space.
    pub root_path: alloc::string::String,
    pub cwd: Base,
    pub umask: u32,
}

/// Per-thread mutable state.
pub struct TaskInner {
    pub mm: Arc<Mm>,
    pub files: Arc<SpinLock<FdTable>>,
    pub fs: Arc<SpinLock<FsCtx>>,
    pub sigmask: SigSet,
    /// Pending signals: `plain | signals of notes` (see signal::set_bits).
    pub pending: SigSet,
    /// Ordinary (non-timer) pending signals.
    pub plain: SigSet,
    /// Queued POSIX timer notifications directed at this thread.
    pub notes: alloc::vec::Vec<signal::Note>,
    /// Mask to restore after a signal handler runs (sigsuspend/pselect).
    pub saved_mask: Option<SigSet>,
    pub clear_child_tid: u64,
    pub robust_list: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub altstack: signal::AltStack,
    pub comm: String,
    /// Details of a pending synchronous fault signal (si_code, si_addr).
    pub fault: Option<signal::Fault>,
    pub seccomp: crate::seccomp::State,
}

pub struct Task {
    pub tid: u32,
    pub process: Arc<Process>,
    state: AtomicU8,
    kstack: usize,
    ctx_rsp: UnsafeCell<u64>,
    fpu: UnsafeCell<FpuState>,
    pub inner: SpinLock<TaskInner>,
    /// Set when a vfork child execs or exits.
    pub vfork_done: AtomicBool,
    /// A limited cgroup crossed a charge batch: check memory.max before
    /// returning to user mode.
    pub oom_check: AtomicBool,
    /// Scheduling policy (with SCHED_RESET_ON_FORK) and RT priority, per
    /// thread. The scheduler itself is round-robin; these are bookkeeping.
    pub sched: SpinLock<(u32, u32)>,
    /// access(2) in progress: (uid, gid, caps) used instead of the fs ids.
    pub access_cred: SpinLock<Option<(u32, u32, u64)>>,
    pub ptrace: ptrace::PtraceTask,
    pub times: acct::Times,
}

unsafe impl Sync for Task {}
unsafe impl Send for Task {}

impl Drop for Task {
    fn drop(&mut self) {
        unsafe {
            alloc::alloc::dealloc(
                self.kstack as *mut u8,
                core::alloc::Layout::from_size_align(KSTACK_SIZE, 4096).unwrap(),
            )
        };
    }
}

impl Task {
    pub fn state(&self) -> State {
        unsafe { core::mem::transmute(self.state.load(Ordering::Relaxed)) }
    }
    pub fn set_state(&self, s: State) {
        self.state.store(s as u8, Ordering::Relaxed);
    }
    pub fn kstack_top(&self) -> u64 {
        (self.kstack + KSTACK_SIZE) as u64
    }
    /// The user trap frame at the top of the kernel stack (only touched by the
    /// task itself or while it is not running).
    #[allow(clippy::mut_from_ref)]
    pub fn trap_frame(&self) -> &mut TrapFrame {
        unsafe {
            &mut *((self.kstack_top() as usize - core::mem::size_of::<TrapFrame>())
                as *mut TrapFrame)
        }
    }
    /// Saved FPU state (only touched by the task itself or while it is not
    /// running).
    #[allow(clippy::mut_from_ref)]
    pub fn fpu_state(&self) -> &mut FpuState {
        unsafe { &mut *self.fpu.get() }
    }
    pub fn mm(&self) -> Arc<Mm> {
        self.inner.lock().mm.clone()
    }
    pub fn files(&self) -> Arc<SpinLock<FdTable>> {
        self.inner.lock().files.clone()
    }
    pub fn fs(&self) -> Arc<SpinLock<FsCtx>> {
        self.inner.lock().fs.clone()
    }
    pub fn pid(&self) -> u32 {
        self.process.pid
    }
    pub fn signal_pending(&self) -> bool {
        let i = self.inner.lock();
        let shared = self.process.sig.lock().shared_pending;
        ((i.pending | shared) & !i.sigmask) != 0
            || (i.pending | shared) & signal::UNBLOCKABLE != 0
            || self.ptrace.interrupt.load(Ordering::Relaxed)
    }
}

pub struct SigState {
    pub actions: [SigAction; 65],
    pub shared_pending: SigSet,
    pub shared_plain: SigSet,
    pub shared_notes: alloc::vec::Vec<signal::Note>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildEvent {
    None,
    Exited(i32),
    Stopped(i32),
    Continued,
}

pub struct Process {
    pub pid: u32,
    pub parent: SpinLock<Weak<Process>>,
    pub children: SpinLock<Vec<Arc<Process>>>,
    pub threads: SpinLock<Vec<Arc<Task>>>,
    pub pgid: AtomicU32,
    pub sid: AtomicU32,
    pub sig: SpinLock<SigState>,
    /// Wait status once all threads have exited (zombie).
    pub zombie: SpinLock<Option<i32>>,
    /// Pending stop/continue notification for the parent's wait4.
    pub event: SpinLock<ChildEvent>,
    /// Woken when a child changes state.
    pub child_wait: WaitQueue,
    pub exit_code: AtomicI32,
    pub group_exiting: AtomicBool,
    pub stopped: AtomicBool,
    pub exe: SpinLock<String>,
    pub rlimits: SpinLock<[(u64, u64); 16]>,
    /// Nice value (recorded for get/setpriority; the scheduler ignores it).
    pub nice: AtomicI32,
    /// Threads traced by this process (kept until their exit is waited for).
    pub tracees: SpinLock<Vec<Arc<Task>>>,
    /// CPU time of exited threads, and of reaped children (ns).
    pub dead_times: acct::Times,
    pub child_times: acct::Times,
    pub maxrss_kb: AtomicU64,
    pub cmaxrss_kb: AtomicU64,
    /// Monotonic time of creation.
    pub start_ns: u64,
    pub cred: SpinLock<cred::Cred>,
    /// PR_SET_DUMPABLE; cleared by credential changes, set by exec.
    pub dumpable: AtomicBool,
    /// cgroup v2 membership (inherited from the forking process).
    pub cgroup: SpinLock<Arc<crate::cgroup::Cgroup>>,
    /// Supplementary groups (setgroups).
    pub groups: SpinLock<Vec<u32>>,
    pub ns: SpinLock<crate::ns::Namespaces>,
    /// ioprio_set value (class << 13 | level).
    pub ioprio: core::sync::atomic::AtomicU32,
    /// personality(2) value; recorded only (no ASLR to disable).
    pub personality: core::sync::atomic::AtomicU32,
    /// /proc/<pid>/oom_score_adj and the floor an unprivileged write may
    /// not go below.
    pub oom_score_adj: core::sync::atomic::AtomicI32,
    pub oom_score_adj_min: core::sync::atomic::AtomicI32,
    /// Chosen by the OOM killer and not yet gone.
    pub oom_victim: core::sync::atomic::AtomicBool,
}

impl Process {
    pub fn new(pid: u32, parent: Weak<Process>, pgid: u32, sid: u32) -> Arc<Process> {
        let inf = u64::MAX;
        let mut rl = [(inf, inf); 16];
        rl[3] = (8 << 20, inf); // RLIMIT_STACK
        rl[7] = (1024, 4096); // RLIMIT_NOFILE
        rl[6] = (4096, 4096); // RLIMIT_NPROC
        rl[4] = (0, inf); // RLIMIT_CORE
        rl[11] = (15_000, 15_000); // RLIMIT_SIGPENDING
        rl[12] = (819_200, 819_200); // RLIMIT_MSGQUEUE
        Arc::new(Process {
            pid,
            parent: SpinLock::new(parent),
            children: SpinLock::new(Vec::new()),
            threads: SpinLock::new(Vec::new()),
            pgid: AtomicU32::new(pgid),
            sid: AtomicU32::new(sid),
            sig: SpinLock::new(SigState {
                actions: [SigAction::default(); 65],
                shared_pending: 0,
                shared_plain: 0,
                shared_notes: alloc::vec::Vec::new(),
            }),
            zombie: SpinLock::new(None),
            event: SpinLock::new(ChildEvent::None),
            child_wait: WaitQueue::new(),
            nice: AtomicI32::new(0),
            exit_code: AtomicI32::new(0),
            group_exiting: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            exe: SpinLock::new(String::new()),
            rlimits: SpinLock::new(rl),
            tracees: SpinLock::new(Vec::new()),
            dead_times: acct::Times::default(),
            child_times: acct::Times::default(),
            maxrss_kb: AtomicU64::new(0),
            cmaxrss_kb: AtomicU64::new(0),
            start_ns: crate::arch::time::monotonic_ns(),
            cred: SpinLock::new(cred::Cred::default()),
            dumpable: AtomicBool::new(true),
            cgroup: SpinLock::new(crate::cgroup::root()),
            groups: SpinLock::new(Vec::new()),
            ns: SpinLock::new(crate::ns::init()),
            ioprio: core::sync::atomic::AtomicU32::new(0),
            personality: core::sync::atomic::AtomicU32::new(0),
            oom_score_adj: core::sync::atomic::AtomicI32::new(0),
            oom_score_adj_min: core::sync::atomic::AtomicI32::new(0),
            oom_victim: core::sync::atomic::AtomicBool::new(false),
        })
    }
    pub fn pgid(&self) -> u32 {
        self.pgid.load(Ordering::Relaxed)
    }
    pub fn sid(&self) -> u32 {
        self.sid.load(Ordering::Relaxed)
    }
    pub fn parent(&self) -> Option<Arc<Process>> {
        self.parent.lock().upgrade()
    }
    pub fn main_thread(&self) -> Option<Arc<Task>> {
        self.threads.lock().first().cloned()
    }
}

// ---------------------------------------------------------------- scheduler

struct Sched {
    runq: VecDeque<Arc<Task>>,
    idle: Option<Arc<Task>>,
    dead: Option<Arc<Task>>,
}

static SCHED: SpinLock<Sched> = SpinLock::new(Sched {
    runq: VecDeque::new(),
    idle: None,
    dead: None,
});
static mut CURRENT: *const Task = core::ptr::null();
pub static NEED_RESCHED: AtomicBool = AtomicBool::new(false);
static TASKS: SpinLock<BTreeMap<u32, Weak<Task>>> = SpinLock::new(BTreeMap::new());
static PROCS: SpinLock<BTreeMap<u32, Weak<Process>>> = SpinLock::new(BTreeMap::new());
static NEXT_TID: AtomicU32 = AtomicU32::new(1);

/// Per-CPU block addressed through GS in kernel mode.
#[repr(C)]
pub struct PerCpu {
    pub user_rsp: u64,
    pub kstack_top: u64,
}
pub static mut PERCPU: PerCpu = PerCpu {
    user_rsp: 0,
    kstack_top: 0,
};

pub fn current() -> &'static Task {
    unsafe { &*CURRENT }
}

pub fn current_arc() -> Arc<Task> {
    unsafe {
        Arc::increment_strong_count(CURRENT);
        Arc::from_raw(CURRENT)
    }
}

pub fn has_current() -> bool {
    unsafe { !CURRENT.is_null() }
}

pub fn alloc_tid() -> u32 {
    NEXT_TID.fetch_add(1, Ordering::Relaxed)
}

pub fn find_task(tid: u32) -> Option<Arc<Task>> {
    TASKS.lock().get(&tid).and_then(|w| w.upgrade())
}

pub fn find_process(pid: u32) -> Option<Arc<Process>> {
    PROCS.lock().get(&pid).and_then(|w| w.upgrade())
}

pub fn all_processes() -> Vec<Arc<Process>> {
    PROCS.lock().values().filter_map(|w| w.upgrade()).collect()
}

pub fn register_process(p: &Arc<Process>) {
    PROCS.lock().insert(p.pid, Arc::downgrade(p));
}

/// Forget a reaped process, releasing its PID-namespace numbers.
pub fn unregister_process(pid: u32) {
    let p = PROCS.lock().remove(&pid).and_then(|w| w.upgrade());
    if let Some(p) = p {
        let ns = p.ns.lock().pid.clone();
        crate::pidns::detach(&ns, pid);
    }
}

/// Allocate a task whose kernel stack holds `tf`; it starts in `task_start`.
pub fn new_task(
    tid: u32,
    process: Arc<Process>,
    inner: TaskInner,
    tf: &TrapFrame,
    fpu: FpuState,
) -> Arc<Task> {
    let kstack = unsafe {
        alloc::alloc::alloc(core::alloc::Layout::from_size_align(KSTACK_SIZE, 4096).unwrap())
            as usize
    };
    assert!(kstack != 0, "out of memory for kernel stack");
    let t = Arc::new(Task {
        tid,
        process,
        state: AtomicU8::new(State::Runnable as u8),
        kstack,
        ctx_rsp: UnsafeCell::new(0),
        fpu: UnsafeCell::new(fpu),
        inner: SpinLock::new(inner),
        vfork_done: AtomicBool::new(false),
        oom_check: AtomicBool::new(false),
        access_cred: SpinLock::new(None),
        sched: SpinLock::new((0, 0)),
        ptrace: ptrace::PtraceTask::new(),
        times: acct::Times::default(),
    });
    *t.trap_frame() = *tf;
    // Switch frame: r15 r14 r13 r12 rbx rbp, return address.
    let tfp = t.kstack_top() - core::mem::size_of::<TrapFrame>() as u64;
    let sp = tfp - 7 * 8;
    unsafe {
        let s = sp as *mut u64;
        for i in 0..6 {
            *s.add(i) = 0;
        }
        *s.add(6) = switch::task_start as *const () as u64;
        *t.ctx_rsp.get() = sp;
    }
    TASKS.lock().insert(tid, Arc::downgrade(&t));
    t
}

/// Forget an exited thread; a non-leader's PID-namespace numbers go too (a
/// leader's stay with its zombie until it is reaped).
pub fn unregister_task(tid: u32) {
    let t = TASKS.lock().remove(&tid).and_then(|w| w.upgrade());
    if let Some(t) = t.filter(|t| t.tid != t.process.pid) {
        let ns = t.process.ns.lock().pid.clone();
        crate::pidns::detach(&ns, tid);
    }
}

/// Make the boot context the idle task.
pub fn init_idle() {
    let p = Process::new(0, Weak::new(), 0, 0);
    let root = crate::fs::path::root();
    let inner = TaskInner {
        mm: Mm::new().unwrap(),
        files: Arc::new(SpinLock::new(FdTable::default())),
        fs: Arc::new(SpinLock::new(FsCtx {
            root: root.clone(),
            root_path: "/".into(),
            cwd: Base {
                node: root,
                path: "/".into(),
            },
            umask: 0o022,
        })),
        sigmask: 0,
        pending: 0,
        plain: 0,
        notes: alloc::vec::Vec::new(),
        saved_mask: None,
        clear_child_tid: 0,
        robust_list: 0,
        fs_base: 0,
        gs_base: 0,
        altstack: Default::default(),
        comm: "idle".into(),
        fault: None,
        seccomp: Default::default(),
    };
    let t = new_task(0, p, inner, &TrapFrame::default(), FpuState::new());
    t.set_state(State::Running);
    unsafe {
        CURRENT = Arc::into_raw(t.clone());
        PERCPU.kstack_top = t.kstack_top();
        msr::wrmsr(msr::GS_BASE, (&raw const PERCPU) as u64);
        msr::wrmsr(msr::KERNEL_GS_BASE, 0);
    }
    SCHED.lock().idle = Some(t);
}

pub fn wake(t: &Arc<Task>) {
    let mut s = SCHED.lock();
    match t.state() {
        State::Interruptible | State::Uninterruptible => {
            t.set_state(State::Runnable);
            s.runq.push_back(t.clone());
        }
        _ => {}
    }
}

/// Add a new runnable task.
pub fn spawn(t: Arc<Task>) {
    t.set_state(State::Runnable);
    SCHED.lock().runq.push_back(t);
}

/// Pick the next task and switch to it. May be called with interrupts disabled.
pub fn schedule() {
    let irq = crate::sync::irq_save();
    NEED_RESCHED.store(false, Ordering::Relaxed);
    let prev = current_arc();
    let next = {
        let mut s = SCHED.lock();
        let is_idle = prev.tid == 0;
        if prev.state() == State::Running && !is_idle {
            prev.set_state(State::Runnable);
            s.runq.push_back(prev.clone());
        }
        // Skip entries for tasks that were woken twice or died.
        let mut n = None;
        while let Some(t) = s.runq.pop_front() {
            if t.state() == State::Runnable {
                n = Some(t);
                break;
            }
        }
        n.unwrap_or_else(|| s.idle.clone().unwrap())
    };
    if Arc::ptr_eq(&prev, &next) {
        next.set_state(State::Running);
        drop(prev);
        crate::sync::irq_restore(irq);
        return;
    }
    next.set_state(State::Running);
    acct::CTXT.fetch_add(1, Ordering::Relaxed);
    unsafe {
        (*prev.fpu.get()).save();
        (*next.fpu.get()).restore();
        ptrace::switch_debugregs(&prev, &next);
        PERCPU.kstack_top = next.kstack_top();
        gdt::set_kernel_stack(next.kstack_top());
        let (nroot, fs_base, gs_base) = {
            let i = next.inner.lock();
            (i.mm.root(), i.fs_base, i.gs_base)
        };
        if crate::mm::paging::read_cr3() != nroot && next.tid != 0 {
            crate::mm::paging::write_cr3(nroot);
        }
        msr::wrmsr(msr::FS_BASE, fs_base);
        msr::wrmsr(msr::KERNEL_GS_BASE, gs_base);
        let prev_rsp = prev.ctx_rsp.get();
        let next_rsp = *next.ctx_rsp.get();
        // Transfer the CURRENT reference.
        let old = CURRENT;
        CURRENT = Arc::into_raw(next);
        if prev.state() == State::Dead {
            SCHED.lock().dead = Some(Arc::from_raw(old));
        } else {
            drop(Arc::from_raw(old));
        }
        drop(prev);
        switch::switch_context(prev_rsp, next_rsp);
    }
    finish_switch();
    crate::sync::irq_restore(irq);
}

fn finish_switch() {
    let dead = SCHED.lock().dead.take();
    drop(dead);
}

#[unsafe(no_mangle)]
extern "C" fn schedule_tail() {
    finish_switch();
    // A traced new task stops before its first user instruction.
    let t = current();
    if t.ptrace.traced.load(Ordering::Relaxed) {
        crate::arch::enable_interrupts();
        crate::return_to_user(t.trap_frame());
        unsafe { core::arch::asm!("cli") };
    }
}

pub fn yield_now() {
    schedule();
}

/// Idle loop run by the boot context.
pub fn idle_loop() -> ! {
    loop {
        schedule();
        unsafe { core::arch::asm!("sti; hlt; cli") };
    }
}

/// Timer tick: request preemption every 10ms.
pub fn tick(ticks: u64) {
    wait::run_timers(crate::arch::time::monotonic_ns());
    if ticks.is_multiple_of(10) {
        NEED_RESCHED.store(true, Ordering::Relaxed);
    }
}

pub fn runnable_count() -> usize {
    SCHED.lock().runq.len()
}
