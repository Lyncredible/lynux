//! Tasks (threads), processes (thread groups) and the scheduler.
pub mod acct;
pub mod coredump;
pub mod cred;
pub mod exit;
pub mod itimer;
pub mod ptrace;
pub mod rt;
pub mod signal;
pub mod switch;
pub mod wait;

use crate::arch::{TrapFrame, gdt};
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

pub const KSTACK_SIZE: usize = crate::mm::kstack::SIZE;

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
    /// The flags of the mount `root` is on.
    pub root_mnt: Arc<crate::fs::path::MntFlags>,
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
    /// The mask while sigtimedwait has the signals it waits for open.
    pub real_blocked: SigSet,
    pub clear_child_tid: u64,
    pub robust_list: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    /// User ds/es/fs/gs selectors, saved when switched out.
    pub segs: gdt::Segs,
    pub altstack: signal::AltStack,
    pub comm: String,
    /// Details of a pending synchronous fault signal (si_code, si_addr).
    pub fault: Option<signal::Fault>,
    pub seccomp: crate::seccomp::State,
    /// Port access (inherited by clone, kept across exec): the ioperm
    /// bitmap, the iopl level, and what user mode gets (all ports at iopl 3).
    pub io: IoPerm,
    /// What restart_syscall(2) resumes after ERESTART_RESTARTBLOCK.
    pub restart: Option<Restart>,
    /// set_mempolicy(2) policy, inherited by clone.
    pub mempolicy: crate::mm::vm::MemPolicy,
    /// Restartable sequence area (rseq(2)), per thread.
    pub rseq: Option<crate::syscall::rseq::Rseq>,
    /// Per-thread keyring (KEY_SPEC_THREAD_KEYRING).
    pub thread_keyring: Option<i32>,
    /// arch_prctl state: inherited by clone, reset by exec.
    pub arch: ArchState,
}

#[derive(Clone, Copy, Default)]
pub struct ArchState {
    /// ARCH_SET_CPUID 0: CPUID faults (#GP, SIGSEGV).
    pub nocpuid: bool,
    /// ARCH_SHSTK_LOCK'ed shadow-stack features.
    pub shstk_locked: u64,
}

pub type Restart = alloc::boxed::Box<dyn FnOnce() -> crate::errno::KResult<u64> + Send>;

#[derive(Clone, Default)]
pub struct IoPerm {
    pub bitmap: Option<Arc<gdt::IoBitmap>>,
    pub iopl: u8,
    pub active: Option<Arc<gdt::IoBitmap>>,
}

impl IoPerm {
    pub fn update(&mut self) {
        self.active = if self.iopl == 3 {
            Some(gdt::all_ports())
        } else {
            self.bitmap.clone()
        };
    }

    /// Set or clear `[from, from + num)` in the per-task I/O permission bitmap.
    pub fn set_range(&mut self, from: usize, num: usize, on: bool) {
        if !on && self.bitmap.is_none() {
            return;
        }
        let mut v = match &self.bitmap {
            Some(b) => b.to_vec(),
            None => alloc::vec![0xffu8; 8192],
        };
        for p in from..from + num {
            if on {
                v[p / 8] &= !(1 << (p % 8));
            } else {
                v[p / 8] |= 1 << (p % 8);
            }
        }
        self.bitmap = if !on && v.iter().all(|&x| x == 0xff) {
            None
        } else {
            let b: alloc::boxed::Box<gdt::IoBitmap> = v.into_boxed_slice().try_into().unwrap();
            Some(Arc::from(b))
        };
        self.update();
    }
}

pub struct Task {
    /// See `tid`.
    number: AtomicU32,
    pub process: Arc<Process>,
    state: AtomicU8,
    /// On a CPU (running, or still switching away): not to be picked.
    pub on_cpu: AtomicBool,
    /// CPUs it may run on (sched_setaffinity).
    pub affinity: AtomicU64,
    /// The CPU it last ran on.
    pub cpu: AtomicU32,
    kstack: usize,
    ctx_rsp: UnsafeCell<u64>,
    fpu: UnsafeCell<FpuState>,
    pub inner: SpinLock<TaskInner>,
    /// False for a vfork child, until it execs or exits.
    pub vfork_done: AtomicBool,
    /// Ending, before all but its PTRACE_EVENT_EXIT stop: it runs no more of
    /// its program.
    pub parked: AtomicBool,
    /// Who polls its own pidfds (PIDFD_THREAD).
    pub pid_head: Arc<crate::epoll::PollHead>,
    /// Its file operations do not wait, whatever O_NONBLOCK says: it tries
    /// one for io_uring.
    pub nowait: AtomicBool,
    /// What an io_uring request it runs copied when it was submitted.
    pub kept: crate::uaccess::KeptSlot,
    /// Files made for an io_uring table: not to become descriptors.
    pub direct: SpinLock<Option<Vec<Arc<crate::fd::File>>>>,
    /// Path-event generation at syscall entry (fs::live).
    pub live_gen: AtomicU64,
    /// In an uninterruptible sleep that SIGKILL ends (TASK_KILLABLE).
    pub killable: AtomicBool,
    /// Woken for a signal it hasn't looked at (TIF_SIGPENDING).
    pub told: AtomicBool,
    /// Its process stops: it is to take part (JOBCTL_STOP_PENDING).
    pub stop: AtomicBool,
    /// It took a stop signal, and no SIGCONT came since (JOBCTL_STOP_DEQUEUED).
    pub stop_taken: AtomicBool,
    /// It sleeps in its process's stop; changed under `Process::stopping`.
    pub in_stop: AtomicBool,
    /// Set once the thread enters exit and will never run user code again.
    pub exiting: AtomicBool,
    /// Pending rseq update/abort before resuming user mode.
    pub rseq_notify: AtomicBool,
    /// Linux TIF_NOTIFY_SIGNAL: io_uring work is ready for this thread.
    /// Counts as a pending signal (interruptible waits end; the syscall
    /// restarts, or gives EINTR where Linux does) until the work runs on
    /// the way back to user mode.
    pub notify: AtomicBool,
    /// Inside io_uring_enter's wait or io_uring task work: waits aren't
    /// interrupted for io_uring work.
    pub in_uring: AtomicBool,
    /// Used io_uring: its rings are looked for.
    pub uses_uring: AtomicBool,
    /// Ending: past `io_uring::exit`'s start.
    pub left_uring: AtomicBool,
    /// Checking what a ring waits for, with its lock held.
    pub uring_check: AtomicBool,
    /// A limited cgroup crossed a charge batch: check memory.max before
    /// returning to user mode.
    pub oom_check: AtomicBool,
    /// Scheduling policy (with SCHED_RESET_ON_FORK) and RT priority, per
    /// thread. All non-RT policies have priority zero.
    pub sched: SpinLock<(u32, u32)>,
    /// A SCHED_RR task keeps the remainder of its slice across preemption.
    rr_ticks: AtomicU32,
    /// access(2) in progress: (uid, gid, caps) used instead of the fs ids.
    pub access_cred: SpinLock<Option<(u32, u32, u64)>>,
    pub ptrace: ptrace::PtraceTask,
    /// In ticks.
    pub times: acct::Times,
    /// The last `cputime` told: neither part goes back.
    pub shown_times: SpinLock<(u64, u64)>,
    pub ctr: acct::Counters,
    /// The syscall being run, plus one (0: none): kept through the stops on
    /// the way back to user mode, cleared on entry from user mode by an
    /// interrupt or exception (Linux orig_ax), for /proc/PID/syscall, wchan.
    pub sysno: AtomicU64,
    /// Scheduler statistics (/proc/pid/schedstat): ns on a CPU and waiting
    /// on the run queue, times run; when it last got a CPU or was queued.
    pub sched_stat: SchedStat,
    /// perf events counting this task, and those it created (prctl).
    pub perf: SpinLock<Vec<Arc<crate::perf::Event>>>,
    pub perf_owned: SpinLock<Vec<alloc::sync::Weak<crate::perf::Event>>>,
    /// Landlock domain (inherited by clone, kept across execve).
    pub landlock: SpinLock<Option<Arc<crate::landlock::Domain>>>,
    /// Created by fork/clone and not yet exec'ed (PF_FORKNOEXEC).
    pub forked: AtomicBool,
    pub attrs: TaskAttrs,
    /// Nice value (recorded for get/setpriority; the scheduler ignores it).
    pub nice: AtomicI32,
    /// ioprio_set value (class << 13 | level), shared by CLONE_IO.
    pub ioprio: SpinLock<Arc<AtomicU32>>,
}

/// Of a thread, what its process keeps of the first one.
#[derive(Clone)]
pub struct Facts {
    pub comm: String,
    pub slack_ns: u64,
    pub loginuid: u32,
    pub sessionid: u32,
    pub runtime: u64,
    pub run_delay: u64,
    pub pcount: u64,
    pub ran_at: u64,
    pub times: (u64, u64),
    pub ctr: [u64; acct::N],
    pub nice: i32,
    pub sched: (u32, u32),
    /// Created by fork/clone and not yet exec'ed.
    pub forked: bool,
}

/// Per-thread attributes a clone inherits: timer slack (PR_SET_TIMERSLACK,
/// /proc/PID/timerslack_ns; the default is the parent's slack at clone)
/// and the audit login uid and session id (/proc/PID/loginuid, sessionid).
pub struct TaskAttrs {
    pub slack_ns: AtomicU64,
    pub default_slack_ns: AtomicU64,
    pub loginuid: AtomicU32,
    pub sessionid: AtomicU32,
    /// PR_SET_PDEATHSIG: sent when the parent thread exits (not inherited).
    pub pdeathsig: AtomicU32,
    /// prctl state bits (syscall::prctl::MCE_PROCESS, NOTSC, SSB_*, ...).
    pub flags: AtomicU32,
    /// PR_SET_SYSCALL_USER_DISPATCH (not inherited, ends at exec).
    pub dispatch: crate::syscall::prctl::DispatchSlot,
}

impl TaskAttrs {
    fn new() -> Self {
        TaskAttrs {
            slack_ns: AtomicU64::new(50_000),
            default_slack_ns: AtomicU64::new(50_000),
            loginuid: AtomicU32::new(u32::MAX),
            sessionid: AtomicU32::new(u32::MAX),
            pdeathsig: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            dispatch: crate::syscall::prctl::new_dispatch(),
        }
    }
    pub fn inherit(&self, from: &TaskAttrs) {
        let r = Ordering::Relaxed;
        let s = from.slack_ns.load(r);
        self.slack_ns.store(s, r);
        self.default_slack_ns.store(s, r);
        self.loginuid.store(from.loginuid.load(r), r);
        self.sessionid.store(from.sessionid.load(r), r);
        self.flags.store(from.flags.load(r), r);
    }
}

#[derive(Default)]
pub struct SchedStat {
    pub runtime: AtomicU64,
    /// Since when it runs, 0 if it doesn't: that time isn't in `runtime` yet.
    on_at: AtomicU64,
    /// Odd while the two change.
    seq: AtomicU32,
    pub run_delay: AtomicU64,
    pub pcount: AtomicU64,
    pub ran_at: AtomicU64,
    pub queued_at: AtomicU64,
    pub migrations: AtomicU64,
}

impl Task {
    /// Its number is gone: tell who polls pidfds of it, if any were made.
    fn hang_up(&self) {
        if Arc::strong_count(&self.pid_head) > 1 {
            self.pid_head.wake(0);
        }
    }

    /// Its global id. A thread that execs takes its process's (`take_over`).
    pub fn tid(&self) -> u32 {
        self.number.load(Ordering::Relaxed)
    }

    /// SCHED_FIFO, SCHED_RR or SCHED_DEADLINE: such threads have no timer
    /// slack (Linux's rt_or_dl_task_policy).
    pub fn rt_policy(&self) -> bool {
        matches!(self.sched.lock().0 & 0xff, 1 | 2 | 6)
    }

    /// CPU time consumed, in ns, including the current stretch on a CPU.
    pub fn runtime_ns(&self) -> u64 {
        let s = &self.sched_stat;
        loop {
            let seq = s.seq.load(Ordering::Acquire);
            let (ran, at) = (
                s.runtime.load(Ordering::Acquire),
                s.on_at.load(Ordering::Acquire),
            );
            // The time is read between the two looks at `seq`.
            unsafe { core::arch::x86_64::_mm_lfence() };
            let now = crate::arch::time::monotonic_ns();
            unsafe { core::arch::x86_64::_mm_lfence() };
            if seq & 1 == 0 && s.seq.load(Ordering::Acquire) == seq {
                return match at {
                    0 => ran,
                    _ => ran + now.saturating_sub(at),
                };
            }
            core::hint::spin_loop();
        }
    }
    fn queued(&self) {
        self.sched_stat
            .queued_at
            .store(crate::arch::time::monotonic_ns(), Ordering::Relaxed);
    }
}

unsafe impl Sync for Task {}
unsafe impl Send for Task {}

impl Drop for Task {
    fn drop(&mut self) {
        crate::mm::kstack::free(self.kstack);
    }
}

impl Task {
    pub fn state(&self) -> State {
        unsafe { core::mem::transmute(self.state.load(Ordering::Relaxed)) }
    }
    pub fn set_state(&self, s: State) {
        self.state.store(s as u8, Ordering::SeqCst);
    }
    /// Spin until the task is off every CPU (its registers and FPU state
    /// saved), e.g. before a tracer reads them.
    pub fn wait_inactive(&self) {
        while self.on_cpu.load(Ordering::Acquire) && !core::ptr::eq(self, current()) {
            crate::smp::handle_tlb();
            core::hint::spin_loop();
        }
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
    /// (user, system) time it ran: exact, split as the ticks were
    /// (task_cputime_adjusted).
    pub fn cputime(&self) -> (u64, u64) {
        acct::adjust(&self.shown_times, self.times.get(), self.runtime_ns())
    }
    pub fn facts(&self) -> Facts {
        use Ordering::Relaxed;
        let s = &self.sched_stat;
        let comm = self.inner.lock().comm.clone();
        Facts {
            comm,
            slack_ns: self.attrs.slack_ns.load(Relaxed),
            loginuid: self.attrs.loginuid.load(Relaxed),
            sessionid: self.attrs.sessionid.load(Relaxed),
            runtime: self.runtime_ns(),
            run_delay: s.run_delay.load(Relaxed),
            pcount: s.pcount.load(Relaxed),
            ran_at: s.ran_at.load(Relaxed),
            times: self.cputime(),
            ctr: self.ctr.get(),
            nice: self.nice.load(Relaxed),
            sched: *self.sched.lock(),
            forked: self.forked.load(Relaxed),
        }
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
        let shared = self.process.sig.lock().shared_for(self);
        ((i.pending | shared) & !i.sigmask) != 0
            || (i.pending | shared) & signal::UNBLOCKABLE != 0
            || ptrace::interrupted(self)
            || self.notify.load(Ordering::Relaxed)
            || self.stop.load(Ordering::SeqCst)
    }
}

pub struct SigState {
    pub actions: [SigAction; 65],
    pub shared_pending: SigSet,
    pub shared_plain: SigSet,
    pub shared_notes: alloc::vec::Vec<signal::Note>,
    /// The thread picked for each of the shared signals: 0 if none was,
    /// `signal::UNPICKED` until that is known.
    pub takers: [u32; 65],
    /// The last one picked, asked first the next time (curr_target).
    pub picked: u32,
}

impl SigState {
    /// The shared signals `t` looks at: those it was picked for, or all when
    /// it was told to look (TIF_SIGPENDING).
    pub fn shared_for(&self, t: &Task) -> SigSet {
        if self.shared_pending == 0 || t.told.load(Ordering::Relaxed) {
            return self.shared_pending;
        }
        let mine = |&s: &usize| self.takers[s] == 0 || self.takers[s] == t.tid();
        let set = (1..65).filter(mine).fold(0, |m, s| m | 1 << (s - 1));
        self.shared_pending & (set | signal::UNBLOCKABLE)
    }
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
    /// Who polls a signalfd as this process (signalfd_wqh).
    pub sig_head: crate::epoll::PollHead,
    /// Who polls its pidfds.
    pub pid_head: Arc<crate::epoll::PollHead>,
    /// Wait status once all threads have exited (zombie).
    pub zombie: SpinLock<Option<i32>>,
    /// What /proc still shows of its first thread, once that has ended.
    pub ended: SpinLock<Option<Facts>>,
    /// The signal its parent gets when it ends (0, or past 64: none).
    pub exit_signal: AtomicU32,
    /// How often it execed, and its parent's count when it was made: a
    /// parent that execed since gets SIGCHLD. 64 bits, never to wrap.
    pub exec_id: AtomicU64,
    pub parent_exec_id: AtomicU64,
    /// Pending stop/continue notification for the parent's wait4.
    pub event: SpinLock<ChildEvent>,
    /// Woken when a child changes state.
    pub child_wait: WaitQueue,
    pub exit_code: AtomicI32,
    pub group_exiting: AtomicBool,
    /// The signal it dies of, once one was sent that is sure to end it.
    pub fatal: AtomicU32,
    /// Tid of the thread running exec; while set, the process's other
    /// threads exit thread-only at their next signal check (Linux:
    /// signal->group_exec_task).
    pub exec_task: AtomicU32,
    /// From an exec's change of memory until its credentials are in place
    /// (Linux's exec_update_lock): see `cred::access_to`.
    pub exec_update: AtomicBool,
    /// Serialize ptrace attach with the final exec authorization check.
    pub exec_guard: SpinLock<()>,
    pub stopped: AtomicBool,
    /// Held while a stop begins, a thread joins it, or SIGCONT ends it: the
    /// signal, and whether the parent was told (once every thread stopped).
    pub stopping: SpinLock<(u32, bool)>,
    pub exe: SpinLock<String>,
    /// The executable's path now (renames; deletion).
    pub exe_live: SpinLock<Option<Arc<crate::fs::live::LivePath>>>,
    pub rlimits: SpinLock<[(u64, u64); 16]>,
    /// The first thread's nice value and I/O priority, once it has ended.
    pub nice: AtomicI32,
    pub ioprio: AtomicU32,
    /// Threads traced by this process (kept until their exit is waited for).
    pub tracees: SpinLock<Vec<Arc<Task>>>,
    /// It has ended, and takes no more of them (set under their lock).
    pub traces_no_more: AtomicBool,
    /// CPU time of exited threads, and of reaped children (ns).
    pub dead_times: acct::Times,
    /// Exact run time of those threads.
    pub dead_runtime: AtomicU64,
    pub shown_times: SpinLock<(u64, u64)>,
    pub child_times: acct::Times,
    /// Event counts of exited threads, and of reaped children.
    pub dead_ctr: acct::Counters,
    pub child_ctr: acct::Counters,
    pub maxrss_kb: AtomicU64,
    /// VmHWM (Linux's mm hiwater_rss; clear_refs 5 resets it).
    pub hwm_kb: AtomicU64,
    pub cmaxrss_kb: AtomicU64,
    /// Monotonic time of creation.
    pub start_ns: u64,
    /// The parent thread that created it (/proc/PID/task/TID/children).
    pub parent_tid: AtomicU32,
    pub cred: SpinLock<cred::Cred>,
    /// Of all processes that share its memory.
    pub mem_attrs: SpinLock<Arc<cred::MemAttrs>>,
    /// cgroup v2 membership (inherited from the forking process).
    pub cgroup: SpinLock<Arc<crate::cgroup::Cgroup>>,
    /// Supplementary groups (setgroups).
    pub groups: SpinLock<Vec<u32>>,
    pub ns: SpinLock<crate::ns::Namespaces>,
    /// Used SEM_UNDO: Linux then allocates its undo list (kcmp KCMP_SYSVSEM).
    pub sem_undo: AtomicBool,
    /// personality(2) value; recorded only (no ASLR to disable).
    pub personality: core::sync::atomic::AtomicU32,
    /// /proc/<pid>/oom_score_adj and the floor an unprivileged write may
    /// not go below.
    pub oom_score_adj: core::sync::atomic::AtomicI32,
    pub oom_score_adj_min: core::sync::atomic::AtomicI32,
    /// Chosen by the OOM killer and not yet gone.
    pub oom_victim: core::sync::atomic::AtomicBool,
    /// Its memory was taken from it as it ended (MMF_OOM_SKIP).
    pub oom_reaped: AtomicBool,
    /// Ended, but known only to the tracer of its first thread until that has
    /// waited for it (or is gone): then its parent is told.
    pub held: AtomicBool,
    /// A thread writes its core dump.
    pub dumping: AtomicBool,
    /// Its first thread, traced, that ended before the others: its end is told
    /// with the process's.
    pub first: SpinLock<Option<Arc<Task>>>,
    /// Process and session keyrings.
    pub keys: SpinLock<crate::keys::ProcKeys>,
    /// PR_SET_CHILD_SUBREAPER: adopts orphaned descendants (not inherited).
    pub subreaper: AtomicBool,
    /// PR_TIMER_CREATE_RESTORE_IDS: timer_create takes the id asked for.
    pub timer_restore_ids: AtomicBool,
    /// PR_FUTEX_HASH slots (0: the global hash).
    pub futex_slots: AtomicU32,
}

impl Process {
    pub fn mem_attrs(&self) -> Arc<cred::MemAttrs> {
        self.mem_attrs.lock().clone()
    }
    pub fn dumpable(&self) -> bool {
        self.mem_attrs().dumpable.load(Ordering::Acquire)
    }
    pub fn set_dumpable(&self, on: bool) {
        self.mem_attrs().dumpable.store(on, Ordering::Release);
    }
    /// Whether it is sure to end (SIGNAL_GROUP_EXIT).
    pub fn ending(&self) -> bool {
        self.fatal.load(Ordering::SeqCst) != 0 || self.group_exiting.load(Ordering::SeqCst)
    }

    /// A child's state changed: wait4 and io_uring's WAITID look again.
    pub fn child_changed(&self) {
        self.child_wait.wake_all();
        wait::poll_wake();
    }

    pub fn new(pid: u32, parent: Weak<Process>, pgid: u32, sid: u32) -> Arc<Process> {
        let inf = u64::MAX;
        let mut rl = [(inf, inf); 16];
        // As Linux's init: NPROC and SIGPENDING are half of max_threads
        // (RAM / 128 KiB: a 16 KiB stack per 8).
        let max_threads = (crate::mm::frame::stats().1 as u64 / 32).clamp(20, 0x3fff_ffff);
        let tasks = max_threads / 2;
        rl[3] = (8 << 20, inf); // RLIMIT_STACK
        rl[7] = (1024, 4096); // RLIMIT_NOFILE
        rl[6] = (tasks, tasks); // RLIMIT_NPROC
        rl[4] = (0, inf); // RLIMIT_CORE
        rl[8] = (8 << 20, 8 << 20); // RLIMIT_MEMLOCK
        rl[11] = (tasks, tasks); // RLIMIT_SIGPENDING
        rl[12] = (819_200, 819_200); // RLIMIT_MSGQUEUE
        rl[13] = (0, 0); // RLIMIT_NICE
        rl[14] = (0, 0); // RLIMIT_RTPRIO
        Arc::new(Process {
            pid,
            parent: SpinLock::new(parent),
            children: SpinLock::new(Vec::new()),
            threads: SpinLock::new(Vec::new()),
            pgid: AtomicU32::new(pgid),
            sid: AtomicU32::new(sid),
            sig_head: crate::epoll::PollHead::new(),
            pid_head: Arc::new(crate::epoll::PollHead::new()),
            sig: SpinLock::new(SigState {
                actions: [SigAction::default(); 65],
                shared_pending: 0,
                shared_plain: 0,
                shared_notes: alloc::vec::Vec::new(),
                takers: [0; 65],
                picked: 0,
            }),
            zombie: SpinLock::new(None),
            ended: SpinLock::new(None),
            exit_signal: AtomicU32::new(signal::SIGCHLD),
            exec_id: AtomicU64::new(0),
            parent_exec_id: AtomicU64::new(0),
            event: SpinLock::new(ChildEvent::None),
            child_wait: WaitQueue::new(),
            nice: AtomicI32::new(0),
            ioprio: AtomicU32::new(0),
            exit_code: AtomicI32::new(0),
            group_exiting: AtomicBool::new(false),
            fatal: AtomicU32::new(0),
            exec_task: AtomicU32::new(0),
            exec_update: AtomicBool::new(false),
            exec_guard: SpinLock::new(()),
            stopped: AtomicBool::new(false),
            stopping: SpinLock::new((0, false)),
            exe: SpinLock::new(String::new()),
            exe_live: SpinLock::new(None),
            rlimits: SpinLock::new(rl),
            tracees: SpinLock::new(Vec::new()),
            traces_no_more: AtomicBool::new(false),
            dead_times: acct::Times::default(),
            dead_runtime: AtomicU64::new(0),
            shown_times: SpinLock::new((0, 0)),
            child_times: acct::Times::default(),
            dead_ctr: acct::Counters::default(),
            child_ctr: acct::Counters::default(),
            maxrss_kb: AtomicU64::new(0),
            hwm_kb: AtomicU64::new(0),
            cmaxrss_kb: AtomicU64::new(0),
            start_ns: crate::arch::time::monotonic_ns(),
            parent_tid: AtomicU32::new(0),
            cred: SpinLock::new(cred::Cred::default()),
            mem_attrs: SpinLock::new(cred::MemAttrs::first()),
            cgroup: SpinLock::new(crate::cgroup::root()),
            groups: SpinLock::new(Vec::new()),
            ns: SpinLock::new(crate::ns::init()),
            sem_undo: AtomicBool::new(false),
            personality: core::sync::atomic::AtomicU32::new(0),
            oom_score_adj: core::sync::atomic::AtomicI32::new(0),
            oom_score_adj_min: core::sync::atomic::AtomicI32::new(0),
            oom_victim: core::sync::atomic::AtomicBool::new(false),
            oom_reaped: AtomicBool::new(false),
            held: AtomicBool::new(false),
            dumping: AtomicBool::new(false),
            first: SpinLock::new(None),
            keys: SpinLock::new(crate::keys::ProcKeys::default()),
            subreaper: AtomicBool::new(false),
            timer_restore_ids: AtomicBool::new(false),
            futex_slots: AtomicU32::new(0),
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
    /// Its first thread, unless that has ended (others may go on).
    pub fn first_thread(&self) -> Option<Arc<Task>> {
        self.main_thread().filter(|t| t.tid() == self.pid)
    }
    /// Its threads, with the first one until the process is waited for.
    pub fn nr_threads(&self) -> usize {
        let v = self.threads.lock();
        let kept = v.first().is_none_or(|t| t.tid() != self.pid);
        v.len() + kept as usize
    }
}

// ---------------------------------------------------------------- scheduler

/// The run queue, shared by all CPUs.
struct Sched {
    runq: VecDeque<Arc<Task>>,
}

impl Sched {
    /// Highest RT priority first, then the ordinary round-robin queue.
    /// Preemption by a higher priority preserves a task's place among
    /// peers. A wakeup, yield or expired RR interval goes to the back.
    fn enqueue(&mut self, t: Arc<Task>, front: bool) -> u32 {
        let priority = t.sched.lock().1;
        if priority == 0 {
            self.runq.push_back(t);
        } else {
            let pos = self.runq.partition_point(|other| {
                let p = other.sched.lock().1;
                p > priority || (p == priority && !front)
            });
            self.runq.insert(pos, t);
        }
        priority
    }
}

/// Ids given to new tasks that aren't registered yet.
static CHOSEN: SpinLock<Vec<u32>> = SpinLock::new(Vec::new());

/// A new task's id, nobody else's until its task is registered.
pub struct NewTid {
    pub id: u32,
}

impl NewTid {
    pub fn any() -> NewTid {
        let mut next = NEXT_TID.lock();
        let id = next_free(&mut next);
        CHOSEN.lock().push(id);
        NewTid { id }
    }

    /// Id `id` itself; EEXIST if it is in use.
    pub fn exactly(id: u32) -> crate::errno::KResult<NewTid> {
        let mut next = NEXT_TID.lock();
        if id_in_use(id) {
            return Err(crate::errno::EEXIST);
        }
        // Ids past the cursor may be live from now on.
        next.1 = true;
        CHOSEN.lock().push(id);
        Ok(NewTid { id })
    }
}

impl Drop for NewTid {
    fn drop(&mut self) {
        CHOSEN.lock().retain(|&i| i != self.id);
    }
}

static SCHED: SpinLock<Sched> = SpinLock::new(Sched {
    runq: VecDeque::new(),
});
static TASKS: SpinLock<BTreeMap<u32, Weak<Task>>> = SpinLock::new(BTreeMap::new());
static PROCS: SpinLock<BTreeMap<u32, Weak<Process>>> = SpinLock::new(BTreeMap::new());
/// The next id to try, and whether ids have wrapped past pid_max (after
/// which a candidate may still be in use).
static NEXT_TID: SpinLock<(u32, bool)> = SpinLock::new((1, false));

/// kernel.pid_max: ids are handed out up to it, then again from 300
/// (RESERVED_PIDS), skipping those in use, as Linux's alloc_pid. Linux's
/// default is 32768 (or 1024 per possible CPU, if more).
pub static PID_MAX: AtomicU32 = AtomicU32::new(32768);

/// kernel.threads-max: Linux's default is a thread per 32 pages of RAM.
pub static THREADS_MAX: AtomicU32 = AtomicU32::new(0);

/// kernel.threads-max, defaulting to a thread per 32 pages (Linux
/// set_max_threads: RAM / (8 * THREAD_SIZE), at least 20).
pub fn threads_max() -> u32 {
    match THREADS_MAX.load(Ordering::Relaxed) {
        0 => ((crate::mm::frame::stats().1 / 32) as u32).clamp(20, 0x3fff_ffff),
        n => n,
    }
}

/// Live threads, kernel ones included (Linux's nr_threads, though
/// Linux also counts zombie leaders until they are reaped).
pub fn nr_threads() -> usize {
    TASKS.lock().len()
}

/// An id still names a task, a zombie, a process group or a session.
fn id_in_use(n: u32) -> bool {
    if CHOSEN.lock().contains(&n) {
        return true;
    }
    if TASKS.lock().contains_key(&n) || PROCS.lock().contains_key(&n) {
        return true;
    }
    all_processes()
        .iter()
        .any(|p| p.pgid() == n || p.sid() == n)
}

/// This CPU's preemption request.
pub fn need_resched() -> bool {
    crate::smp::this_cpu().need_resched.load(Ordering::Relaxed)
}

pub fn set_need_resched() {
    crate::smp::this_cpu()
        .need_resched
        .store(true, Ordering::Relaxed);
}

pub fn current() -> &'static Task {
    unsafe { &*crate::smp::this_cpu().current.get() }
}

pub fn current_arc() -> Arc<Task> {
    let p = crate::smp::this_cpu().current.get();
    unsafe {
        Arc::increment_strong_count(p);
        Arc::from_raw(p)
    }
}

pub fn has_current() -> bool {
    !crate::smp::this_cpu().current.get().is_null()
}

/// kernel.ns_last_pid: the last id handed out.
pub fn last_tid() -> u32 {
    NEXT_TID.lock().0.saturating_sub(1)
}

/// Writing kernel.ns_last_pid: the next id handed out is the first free
/// one after `last`. Ids below the old cursor may be live, so from now on
/// every candidate is checked, as after a wraparound.
pub fn set_last_tid(last: u32) {
    *NEXT_TID.lock() = (last + 1, true);
}

pub fn alloc_tid() -> u32 {
    next_free(&mut NEXT_TID.lock())
}

fn next_free(next: &mut (u32, bool)) -> u32 {
    let max = PID_MAX.load(Ordering::Relaxed).max(301);
    for _ in 0..max {
        if next.0 >= max {
            *next = (300, true);
        }
        let n = next.0;
        next.0 += 1;
        if !next.1 || !id_in_use(n) {
            return n;
        }
    }
    // Every id below pid_max is taken: go past it rather than fail.
    let n = next.0.max(max);
    next.0 = n + 1;
    n
}

pub fn find_task(tid: u32) -> Option<Arc<Task>> {
    TASKS.lock().get(&tid).and_then(|w| w.upgrade())
}

pub fn find_process(pid: u32) -> Option<Arc<Process>> {
    PROCS.lock().get(&pid).and_then(|w| w.upgrade())
}

/// One change of oom_score_adj, for all that share memory, at a time.
pub static OOM_ADJ: SpinLock<()> = SpinLock::new(());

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
        // Its pidfds hang up.
        p.pid_head.wake(0);
    }
}

/// Allocate a task whose kernel stack holds `tf`; it starts in `task_start`.
pub fn new_task(
    stack: crate::mm::kstack::Stack,
    tid: u32,
    process: Arc<Process>,
    inner: TaskInner,
    tf: &TrapFrame,
    fpu: FpuState,
) -> Arc<Task> {
    let t = Arc::new(Task {
        number: AtomicU32::new(tid),
        process,
        state: AtomicU8::new(State::Runnable as u8),
        on_cpu: AtomicBool::new(false),
        affinity: AtomicU64::new(u64::MAX),
        cpu: AtomicU32::new(0),
        kstack: stack.take(),
        ctx_rsp: UnsafeCell::new(0),
        fpu: UnsafeCell::new(fpu),
        inner: SpinLock::new(inner),
        vfork_done: AtomicBool::new(true),
        parked: AtomicBool::new(false),
        pid_head: Arc::new(crate::epoll::PollHead::new()),
        nowait: AtomicBool::new(false),
        kept: Default::default(),
        direct: SpinLock::new(None),
        live_gen: AtomicU64::new(0),
        killable: AtomicBool::new(false),
        told: AtomicBool::new(false),
        stop: AtomicBool::new(false),
        stop_taken: AtomicBool::new(false),
        in_stop: AtomicBool::new(false),
        exiting: AtomicBool::new(false),
        rseq_notify: AtomicBool::new(false),
        notify: AtomicBool::new(false),
        in_uring: AtomicBool::new(false),
        uses_uring: AtomicBool::new(false),
        left_uring: AtomicBool::new(false),
        uring_check: AtomicBool::new(false),
        oom_check: AtomicBool::new(false),
        access_cred: SpinLock::new(None),
        sched: SpinLock::new((0, 0)),
        rr_ticks: AtomicU32::new(0),
        ptrace: ptrace::PtraceTask::new(),
        times: acct::Times::default(),
        shown_times: SpinLock::new((0, 0)),
        ctr: acct::Counters::default(),
        sysno: AtomicU64::new(0),
        sched_stat: SchedStat::default(),
        perf: SpinLock::new(Vec::new()),
        perf_owned: SpinLock::new(Vec::new()),
        landlock: SpinLock::new(None),
        forked: AtomicBool::new(true),
        attrs: TaskAttrs::new(),
        nice: AtomicI32::new(0),
        ioprio: SpinLock::new(Arc::new(AtomicU32::new(0))),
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

/// Forget an exited thread, releasing its PID-namespace numbers (its
/// process's are kept until that is reaped).
pub fn unregister_task(t: &Task) {
    let tid = t.tid();
    {
        let mut tasks = TASKS.lock();
        // The number may have a new holder (`take_over`).
        if tasks
            .get(&tid)
            .is_some_and(|w| core::ptr::eq(w.as_ptr(), t))
        {
            tasks.remove(&tid);
        }
    }
    if tid != t.process.pid {
        let ns = t.process.ns.lock().pid.clone();
        crate::pidns::detach(&ns, tid);
        t.hang_up();
    }
}

/// `t`, the last thread of its process, execs: it is the first from here on
/// and has the process's number (de_thread). Its own goes.
pub fn take_over(t: &Arc<Task>) {
    let p = &t.process;
    let old = t.tid();
    if old == p.pid {
        return;
    }
    ptrace::take_over(t, old);
    {
        let mut tasks = TASKS.lock();
        tasks.remove(&old);
        t.number.store(p.pid, Ordering::Relaxed);
        tasks.insert(p.pid, Arc::downgrade(t));
    }
    // The first thread is this one now.
    *p.ended.lock() = None;
    p.sig.lock().takers = [0; 65];
    p.exec_task.store(p.pid, Ordering::Release);
    for c in p.children.lock().iter() {
        let _ = c
            .parent_tid
            .compare_exchange(old, p.pid, Ordering::Relaxed, Ordering::Relaxed);
    }
    let ns = p.ns.lock().pid.clone();
    crate::pidns::detach(&ns, old);
    t.hang_up();
}

/// An idle task for this CPU, made current.
fn make_idle() {
    let p = Process::new(0, Weak::new(), 0, 0);
    let root = crate::fs::path::root();
    let inner = TaskInner {
        mm: Mm::new().unwrap(),
        files: Arc::new(SpinLock::new(FdTable::default())),
        fs: Arc::new(SpinLock::new(FsCtx {
            root: root.clone(),
            root_path: "/".into(),
            root_mnt: crate::fs::path::flags_abs("/"),
            cwd: Base::new(root, "/".into()),
            umask: 0o022,
        })),
        sigmask: 0,
        pending: 0,
        plain: 0,
        notes: alloc::vec::Vec::new(),
        saved_mask: None,
        real_blocked: 0,
        clear_child_tid: 0,
        robust_list: 0,
        fs_base: 0,
        gs_base: 0,
        segs: Default::default(),
        altstack: Default::default(),
        comm: "idle".into(),
        fault: None,
        seccomp: Default::default(),
        io: Default::default(),
        restart: None,
        mempolicy: Default::default(),
        rseq: None,
        thread_keyring: None,
        arch: Default::default(),
    };
    let stack = crate::mm::kstack::Stack::new().expect("no memory for an idle task");
    let t = new_task(stack, 0, p, inner, &TrapFrame::default(), FpuState::new());
    t.set_state(State::Running);
    t.on_cpu.store(true, Ordering::Relaxed);
    let c = crate::smp::this_cpu();
    c.kstack_top.set(t.kstack_top());
    gdt::set_kernel_stack(t.kstack_top());
    crate::mm::vm::activate(&t.inner.lock().mm);
    c.current.set(Arc::into_raw(t.clone()));
    c.idle_now.store(true, Ordering::Relaxed);
    c.sched().idle = Some(t);
}

/// Make the boot context the idle task.
pub fn init_idle() {
    make_idle();
}

/// The idle task of an application processor.
pub fn init_idle_ap() {
    make_idle();
}

/// Prefer an idle CPU, otherwise preempt a lower-priority task on an
/// allowed CPU. The run queue and affinity are checked again on dispatch.
fn kick(cpus: u64, priority: u32) {
    if priority == 0 {
        crate::smp::kick_idle(cpus);
        return;
    }
    let mut lowest = priority;
    let mut target = None;
    for i in 0..crate::smp::ncpus() {
        if cpus & (1 << i) == 0 {
            continue;
        }
        let cpu = crate::smp::cpu(i);
        if cpu.rt_throttled.load(Ordering::Relaxed) {
            continue;
        }
        if cpu.idle_now.load(Ordering::SeqCst) {
            target = Some(cpu.id);
            break;
        }
        let p = cpu.rt_priority.load(Ordering::Relaxed);
        if p < lowest {
            lowest = p;
            target = Some(cpu.id);
        }
    }
    if let Some(id) = target {
        if id == crate::smp::cpu_id() {
            set_need_resched();
        } else {
            crate::smp::send_resched(id);
        }
    }
}

/// Keep policy updates and the resulting queue order atomic. The queue
/// lock always nests outside the thread policy lock.
pub fn update_sched(
    t: &Task,
    update: impl FnOnce((u32, u32)) -> crate::errno::KResult<(u32, u32)>,
) -> crate::errno::KResult<()> {
    let mut s = SCHED.lock();
    let mut policy = t.sched.lock();
    let old = *policy;
    *policy = update(old)?;
    if old.0 & 0xff != policy.0 & 0xff {
        t.rr_ticks.store(0, Ordering::Relaxed);
    }
    if policy.1 == old.1 {
        return Ok(());
    }
    let lowered = policy.1 < old.1;
    drop(policy);
    if let Some(i) = s.runq.iter().position(|x| core::ptr::eq(&**x, t)) {
        let queued = s.runq.remove(i).unwrap();
        let priority = s.enqueue(queued, lowered);
        drop(s);
        kick(t.affinity.load(Ordering::Relaxed), priority);
    } else if t.on_cpu.load(Ordering::Relaxed) {
        let c = t.cpu.load(Ordering::Relaxed);
        drop(s);
        if c == crate::smp::cpu_id() {
            set_need_resched();
        } else {
            crate::smp::send_resched(c);
        }
    }
    Ok(())
}

pub fn wake(t: &Arc<Task>) {
    let priority = {
        let mut s = SCHED.lock();
        match t.state() {
            State::Interruptible | State::Uninterruptible => {
                t.set_state(State::Runnable);
                // Still on its CPU (checking its wait condition, or switching
                // away): schedule() keeps it, or finish_switch() queues it.
                // Queueing it here too would pile up an entry per wakeup.
                t.queued();
                if t.on_cpu.load(Ordering::Acquire) {
                    return;
                }
                s.enqueue(t.clone(), false)
            }
            _ => return,
        }
    };
    kick(t.affinity.load(Ordering::Relaxed), priority);
}

/// Make a task running on another CPU enter the kernel soon (to notice a
/// signal): a reschedule IPI to its CPU.
pub fn kick_running(t: &Task) {
    let c = t.cpu.load(Ordering::Relaxed);
    if t.state() == State::Running && t.on_cpu.load(Ordering::Relaxed) && c != crate::smp::cpu_id()
    {
        crate::smp::send_resched(c);
    }
}

/// Add a new runnable task.
pub fn spawn(t: Arc<Task>) {
    t.set_state(State::Runnable);
    t.queued();
    let cpus = t.affinity.load(Ordering::Relaxed);
    let priority = SCHED.lock().enqueue(t, false);
    kick(cpus, priority);
}

/// The current task stays on the CPU after deciding not to sleep (its
/// state was set to a sleeping one first, so that wakeups aren't lost). A
/// wakeup that came in meanwhile may have queued it: that entry is
/// dropped when it is reached.
pub fn set_running() {
    let _s = SCHED.lock();
    current().set_state(State::Running);
}

/// Pick the next task and switch to it. May be called with interrupts disabled.
pub fn schedule() {
    dispatch(false);
}

fn dispatch(yielding: bool) {
    let irq = crate::sync::irq_save();
    let cpu = crate::smp::this_cpu();
    cpu.need_resched.store(false, Ordering::Relaxed);
    let prev = current_arc();
    let is_idle = prev.tid() == 0;
    let (next, requeue, requeue_any) = {
        let mut s = SCHED.lock();
        // Running (preempted), or Runnable: woken on this CPU before it
        // could sleep (not queued then, see wake()).
        let requeue = matches!(prev.state(), State::Running | State::Runnable) && !is_idle;
        if requeue {
            prev.set_state(State::Runnable);
        }
        let bit = 1u64 << cpu.id;
        let (policy, priority) = *prev.sched.lock();
        let was_rt = cpu.rt_priority.load(Ordering::Relaxed) != 0;
        let throttled = cpu
            .sched()
            .rt_budget
            .charge(was_rt, crate::arch::time::monotonic_ns());
        cpu.rt_throttled.store(throttled, Ordering::Relaxed);
        let stay = requeue
            && prev.affinity.load(Ordering::Relaxed) & bit != 0
            && (!throttled || priority == 0);
        let expired = policy & 0xff == 2
            && prev.rr_ticks.load(Ordering::Relaxed) >= rt::SLICE_MS.load(Ordering::Relaxed);
        if expired {
            prev.rr_ticks.store(0, Ordering::Relaxed);
        }
        let front = priority != 0 && !yielding && !expired;
        cpu.sched().requeue_front = front;
        // Skip entries for tasks that were woken twice or died, and leave
        // ones still switching away on another CPU.
        let mut n = None;
        let mut i = 0;
        while i < s.runq.len() {
            let t = &s.runq[i];
            if t.state() != State::Runnable {
                s.runq.remove(i);
                continue;
            }
            if (t.on_cpu.load(Ordering::Acquire) && !Arc::ptr_eq(t, &prev))
                || t.affinity.load(Ordering::Relaxed) & bit == 0
                || (throttled && t.sched.lock().1 != 0)
            {
                i += 1;
                continue;
            }
            if stay && priority != 0 {
                let candidate = t.sched.lock().1;
                if candidate < priority || (candidate == priority && front) {
                    break;
                }
            }
            n = s.runq.remove(i);
            break;
        }
        let n = match n {
            Some(t) => t,
            None if stay => prev.clone(),
            None => cpu.sched().idle.clone().unwrap(),
        };
        n.set_state(State::Running);
        n.on_cpu.store(true, Ordering::Relaxed);
        let from = n.cpu.swap(cpu.id, Ordering::Relaxed);
        if from != cpu.id && n.tid() != 0 && n.sched_stat.pcount.load(Ordering::Relaxed) != 0 {
            n.sched_stat.migrations.fetch_add(1, Ordering::Relaxed);
            cpu.ev[crate::smp::EV_MIGRATIONS].fetch_add(1, Ordering::Relaxed);
        }
        cpu.idle_now.store(n.tid() == 0, Ordering::SeqCst);
        cpu.rt_priority.store(n.sched.lock().1, Ordering::Relaxed);
        let requeue_any = requeue;
        let requeue = requeue && !Arc::ptr_eq(&n, &prev);
        (n, requeue, requeue_any)
    };
    next.rseq_notify.store(true, Ordering::Release);
    if Arc::ptr_eq(&prev, &next) {
        drop(prev);
        drop(next);
        crate::sync::irq_restore(irq);
        return;
    }
    acct::CTXT.fetch_add(1, Ordering::Relaxed);
    cpu.ev[crate::smp::EV_CSW].fetch_add(1, Ordering::Relaxed);
    {
        // Voluntary: it sleeps; involuntary: preempted or yielding.
        // `seq` is odd before the time is read: who reads a later one retries.
        if !is_idle {
            prev.sched_stat.seq.fetch_add(1, Ordering::SeqCst);
            unsafe { core::arch::x86_64::_mm_lfence() };
        }
        let now = crate::arch::time::monotonic_ns();
        if !is_idle {
            let st = &prev.sched_stat;
            let at = st.ran_at.load(Ordering::Relaxed);
            st.on_at.store(0, Ordering::Release);
            st.runtime
                .fetch_add(now.saturating_sub(at), Ordering::Release);
            st.seq.fetch_add(1, Ordering::Release);
            prev.ctr.inc(
                if requeue_any {
                    acct::NIVCSW
                } else {
                    acct::NVCSW
                },
                1,
            );
            if requeue_any {
                prev.queued();
            }
        }
        let st = &next.sched_stat;
        let q = st.queued_at.swap(0, Ordering::Relaxed);
        if q != 0 {
            st.run_delay
                .fetch_add(now.saturating_sub(q), Ordering::Relaxed);
        }
        st.pcount.fetch_add(1, Ordering::Relaxed);
        st.ran_at.store(now, Ordering::Relaxed);
        st.on_at.store(now, Ordering::Release);
    }
    unsafe {
        (*prev.fpu.get()).save();
        (*next.fpu.get()).restore();
        ptrace::switch_debugregs(&prev, &next);
        cpu.kstack_top.set(next.kstack_top());
        gdt::set_kernel_stack(next.kstack_top());
        let psegs = gdt::save_segs();
        {
            let mut i = prev.inner.lock();
            i.segs = psegs;
            save_bases(&mut i);
        }
        let (nmm, fs_base, gs_base, nsegs, nocpuid) = {
            let i = next.inner.lock();
            gdt::set_io_bitmap(i.io.active.as_ref());
            (i.mm.clone(), i.fs_base, i.gs_base, i.segs, i.arch.nocpuid)
        };
        // The CPU's CPUID-faulting bit follows the running task.
        if nocpuid != prev.inner.lock().arch.nocpuid {
            crate::arch::set_cpuid_fault(nocpuid);
        }
        // The LDT first: the selectors may refer to it.
        crate::mm::vm::activate(&nmm);
        drop(nmm);
        gdt::load_segs(psegs, nsegs, fs_base, gs_base);
        // PR_SET_TSC: CR4.TSD follows the running thread.
        let notsc = |t: &Task| t.attrs.flags.load(Ordering::Relaxed) & crate::syscall::prctl::NOTSC;
        if notsc(&prev) != notsc(&next) {
            crate::arch::set_tsc_disabled(notsc(&next) != 0);
        }
        let prev_rsp = prev.ctx_rsp.get();
        let next_rsp = *next.ctx_rsp.get();
        // Transfer the current reference; the old one is released on the
        // next task's stack (finish_switch).
        let old = cpu.current.get();
        cpu.current.set(Arc::into_raw(next));
        let sc = cpu.sched();
        sc.prev = Some(Arc::from_raw(old));
        sc.requeue = requeue;
        drop(prev);
        switch::switch_context(prev_rsp, next_rsp);
    }
    finish_switch();
    crate::sync::irq_restore(irq);
}

/// On the new task's stack: the previous task is off the CPU now.
fn finish_switch() {
    let sc = crate::smp::this_cpu().sched();
    let Some(prev) = sc.prev.take() else {
        return;
    };
    let requeue = core::mem::take(&mut sc.requeue);
    let front = requeue && sc.requeue_front;
    let mut s = SCHED.lock();
    // Off the CPU and queued (if runnable) under the lock, so a concurrent
    // wake() queues it itself or sees it queued here, never neither.
    prev.on_cpu.store(false, Ordering::Release);
    if requeue || prev.state() == State::Runnable {
        // Preempted, or woken while switching away.
        let cpus = prev.affinity.load(Ordering::Relaxed);
        let priority = s.enqueue(prev, front);
        drop(s);
        kick(cpus, priority);
    }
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
    dispatch(true);
}

/// Idle loop of each CPU.
pub fn idle_loop() -> ! {
    loop {
        schedule();
        crate::aio::kick();
        unsafe { core::arch::asm!("sti; hlt; cli") };
    }
}

/// Scheduler tick on this CPU: request preemption every 10ms. The BSP's
/// tick also runs the timers.
/// `taskdump=SECS` boot option: when (in seconds of uptime) to print every
/// task (dump_tasks), for debugging hangs. 0: never.
pub static TASKDUMP_AT: AtomicU64 = AtomicU64::new(0);

/// Print each task's state, CPU, user rip and the kernel text addresses on
/// its kernel stack (symbolize with addr2line -e the kernel ELF).
pub fn dump_tasks() {
    unsafe extern "C" {
        static __text_start: u8;
        static __text_end: u8;
    }
    let (lo, hi) = (&raw const __text_start as u64, &raw const __text_end as u64);
    let tasks: Vec<Arc<Task>> = TASKS.lock().values().filter_map(|w| w.upgrade()).collect();
    let queued: Vec<Arc<Task>> = SCHED.lock().runq.iter().cloned().collect();
    for t in tasks {
        let comm = t
            .inner
            .try_lock()
            .map(|i| i.comm.clone())
            .unwrap_or_default();
        crate::kprintln!(
            "task {} pid {} {:?} {} on_cpu={} cpu={} affinity={:#x} queued={} rip={:#x}",
            t.tid(),
            t.process.pid,
            t.state(),
            comm,
            t.on_cpu.load(Ordering::Relaxed),
            t.cpu.load(Ordering::Relaxed),
            t.affinity.load(Ordering::Relaxed),
            queued.iter().filter(|q| q.tid() == t.tid()).count(),
            t.trap_frame().rip
        );
        let mut sp = unsafe { *t.ctx_rsp.get() };
        let top = t.kstack_top();
        let mut line = String::new();
        while sp >= t.kstack as u64 && sp + 8 <= top && line.len() < 400 {
            let v = unsafe { *(sp as *const u64) };
            if (lo..hi).contains(&v) {
                line += &alloc::format!(" {v:x}");
            }
            sp += 8;
        }
        crate::kprintln!("  stack:{}", line);
    }
}

pub fn tick(bsp: bool) {
    if bsp {
        wait::run_timers(crate::arch::time::monotonic_ns());
        let at = TASKDUMP_AT.load(Ordering::Relaxed);
        if at != 0 && crate::arch::time::monotonic_ns() >= at * 1_000_000_000 {
            TASKDUMP_AT.store(0, Ordering::Relaxed);
            dump_tasks();
        }
    }
    let c = crate::smp::this_cpu();
    let n = c.ticks.fetch_add(1, Ordering::Relaxed) + 1;
    let running_rt = c.rt_priority.load(Ordering::Relaxed) != 0;
    let throttled = c.rt_throttled.load(Ordering::Relaxed);
    let budget_changed = (running_rt || throttled)
        && c.sched()
            .rt_budget
            .charge(running_rt, crate::arch::time::monotonic_ns())
            != throttled;
    let expired = running_rt
        && current().sched.lock().0 & 0xff == 2
        && current().rr_ticks.fetch_add(1, Ordering::Relaxed) + 1
            >= rt::SLICE_MS.load(Ordering::Relaxed);
    if n.is_multiple_of(10) || expired || budget_changed {
        c.need_resched.store(true, Ordering::Relaxed);
    }
}

pub fn runnable_count() -> usize {
    SCHED.lock().runq.len()
}

/// With FSGSBASE, the running task's fs and gs bases live in the CPU: user
/// mode may have changed them, also under a loaded selector. Copy both into
/// its saved state, whatever the selectors (Linux save_fsgs); load_segs
/// writes them back over the selectors' descriptor bases. Interrupts off,
/// on the task's own CPU.
fn save_bases(i: &mut TaskInner) {
    use crate::arch::msr;
    if !crate::arch::fsgsbase() {
        return;
    }
    i.fs_base = msr::rdmsr(msr::FS_BASE);
    i.gs_base = msr::rdmsr(msr::KERNEL_GS_BASE);
}

/// Bring the current task's saved fs and gs bases up to date (clone, its
/// own registers): user mode may have moved them with FSGSBASE.
pub fn sync_bases() {
    if !crate::arch::fsgsbase() || !has_current() {
        return;
    }
    let irq = crate::sync::irq_save();
    save_bases(&mut current().inner.lock());
    crate::sync::irq_restore(irq);
}
