//! Process file descriptors (pidfd_open(2)): readable once the process has
//! exited; usable with waitid(P_PIDFD), pidfd_send_signal, pidfd_getfd.
//! With PIDFD_THREAD it stands for one thread.
use crate::errno::*;
use crate::fs::*;
use crate::task::{Process, Task};
use alloc::sync::{Arc, Weak};

pub struct PidFd {
    of: PidRef,
    ino: u64,
}

impl PidFd {
    /// The process, until it (or the thread) is waited for.
    fn unreaped(&self) -> Option<Arc<Process>> {
        if self.of.task.is_some() {
            return self.task().map(|t| t.process.clone());
        }
        self.of
            .proc
            .upgrade()
            .filter(|p| crate::task::find_process(p.pid).is_some_and(|q| Arc::ptr_eq(&q, p)))
    }
    /// The process, unless it (or the thread) has exited.
    pub fn live(&self) -> Option<Arc<Process>> {
        if self.of.task.is_some() {
            return self.unreaped();
        }
        self.of.proc.upgrade().filter(|p| p.zombie.lock().is_none())
    }
    /// Its live process, and the thread it stands for if not the first.
    pub fn target(&self) -> Option<(Arc<Process>, Option<Arc<Task>>)> {
        if self.of.task.is_some() {
            return self.task().map(|t| (t.process.clone(), Some(t)));
        }
        self.live().map(|p| (p, None))
    }
    /// The thread it stands for, if not a process's first; None once that
    /// has exited, or has its process's number by an exec.
    pub fn task(&self) -> Option<Arc<Task>> {
        let t = self.of.task.as_ref()?.upgrade()?;
        crate::task::find_task(self.of.id).filter(|q| Arc::ptr_eq(q, &t))
    }
    /// The number of its process or thread.
    pub fn id(&self) -> u32 {
        self.of.id
    }
    /// Made with PIDFD_THREAD.
    pub fn by_thread(&self) -> bool {
        self.of.thread
    }
}

/// A process or thread a pidfd can be made for later, even once it has
/// exited.
#[derive(Clone)]
pub struct PidRef {
    proc: Weak<Process>,
    /// A thread that isn't its process's first.
    task: Option<Weak<Task>>,
    id: u32,
    /// PIDFD_THREAD
    thread: bool,
    /// The process's or thread's, which it may outlive.
    head: Arc<crate::epoll::PollHead>,
}

impl Default for PidRef {
    /// Of a process that is gone.
    fn default() -> PidRef {
        PidRef {
            proc: Weak::new(),
            task: None,
            id: 0,
            thread: false,
            head: Arc::new(crate::epoll::PollHead::new()),
        }
    }
}

impl PidRef {
    pub fn of(p: &Arc<Process>) -> PidRef {
        PidRef {
            proc: Arc::downgrade(p),
            task: None,
            id: p.pid,
            thread: false,
            head: p.pid_head.clone(),
        }
    }
    /// PIDFD_THREAD for a process's first thread, which ends with it.
    pub fn first_of(p: &Arc<Process>) -> PidRef {
        PidRef {
            thread: true,
            ..PidRef::of(p)
        }
    }
    /// PIDFD_THREAD
    pub fn of_thread(t: &Arc<Task>) -> PidRef {
        if t.tid() == t.process.pid {
            return PidRef::first_of(&t.process);
        }
        PidRef {
            proc: Arc::downgrade(&t.process),
            task: Some(Arc::downgrade(t)),
            id: t.tid(),
            thread: true,
            head: t.pid_head.clone(),
        }
    }
    /// `flags`: more for the file.
    pub fn file(&self, flags: u32) -> Arc<crate::fd::File> {
        let node = Arc::new(PidFd {
            of: self.clone(),
            ino: procfs_ino(),
        });
        let excl = if self.thread { crate::fd::O_EXCL } else { 0 };
        let flags = crate::fd::O_RDWR | excl | flags;
        crate::fd::File::new(node, flags, "anon_inode:[pidfd]".into())
    }
    /// A pidfd, installed with O_CLOEXEC.
    pub fn install(&self) -> KResult<i32> {
        crate::syscall::fs::install_fd(self.file(0), true).map(|fd| fd as i32)
    }
}

fn of(fd: i32) -> KResult<Arc<crate::fd::File>> {
    let f = crate::syscall::fs::file(fd)?;
    if f.node.as_any().downcast_ref::<PidFd>().is_none() {
        return Err(EBADF);
    }
    Ok(f)
}

/// The pidfd behind descriptor `fd` (EBADF if it isn't one).
pub fn with<R>(fd: i32, g: impl FnOnce(&PidFd) -> R) -> KResult<R> {
    let f = of(fd)?;
    Ok(g(f.node.as_any().downcast_ref::<PidFd>().unwrap()))
}

/// The number of its process or thread, for waiting: ECHILD once that is reaped, as
/// the number may be another's by then.
pub fn waitable(fd: i32) -> KResult<u32> {
    with(fd, |p| p.unreaped().map(|_| p.id()))?.ok_or(ECHILD)
}

impl Node for PidFd {
    /// Pid and NSpid as the reader sees them: -1 once reaped, 0 when not
    /// visible in the reader's namespace.
    fn fdinfo(&self) -> alloc::string::String {
        let Some(p) = self.unreaped() else {
            return "Pid:\t-1\nNSpid:\t-1\n".into();
        };
        if crate::pidns::current().nr(self.id()) == 0 {
            return "Pid:\t0\nNSpid:\t0\n".into();
        }
        let ns = crate::fs::procfs::ns_ids(&p, self.id());
        alloc::format!(
            "Pid:\t{}\nNSpid:\t{}\n",
            ns.split('\t').next().unwrap_or("0"),
            ns
        )
    }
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
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.of.head)
    }
    fn poll(&self) -> u16 {
        // pidfd_poll: POLLHUP once it was waited for.
        if self.of.task.is_some() {
            return self.task().map_or(POLL_READ | POLLHUP, |_| 0);
        }
        match self.of.proc.upgrade() {
            Some(p) if p.zombie.lock().is_none() => 0,
            Some(_) if self.unreaped().is_some() => POLL_READ,
            _ => POLL_READ | POLLHUP,
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
