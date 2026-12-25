//! Process file descriptors (pidfd_open(2)): readable once the process has
//! exited; usable with waitid(P_PIDFD), pidfd_send_signal, pidfd_getfd.
use crate::errno::*;
use crate::fs::*;
use crate::task::Process;
use alloc::sync::{Arc, Weak};

pub struct PidFd {
    proc: Weak<Process>,
    pid: u32,
    ino: u64,
}

impl PidFd {
    pub fn new(p: &Arc<Process>) -> Arc<PidFd> {
        PidRef::of(p).pidfd()
    }
    /// The process, unless it has exited.
    pub fn live(&self) -> Option<Arc<Process>> {
        self.proc.upgrade().filter(|p| p.zombie.lock().is_none())
    }
}

/// A process a pidfd can be made for later, even once it has exited.
#[derive(Clone, Default)]
pub struct PidRef {
    proc: Weak<Process>,
    pid: u32,
}

impl PidRef {
    pub fn of(p: &Arc<Process>) -> PidRef {
        PidRef {
            proc: Arc::downgrade(p),
            pid: p.pid,
        }
    }
    fn pidfd(&self) -> Arc<PidFd> {
        Arc::new(PidFd {
            proc: self.proc.clone(),
            pid: self.pid,
            ino: procfs_ino(),
        })
    }
    /// A pidfd, installed with O_CLOEXEC.
    pub fn install(&self) -> KResult<i32> {
        let f = crate::fd::File::new(self.pidfd(), crate::fd::O_RDWR, "anon_inode:[pidfd]".into());
        crate::syscall::fs::install_fd(f, true).map(|fd| fd as i32)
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

pub fn pid_of(fd: i32) -> KResult<u32> {
    with(fd, |p| p.pid)
}

impl Node for PidFd {
    /// Pid and NSpid as the reader sees them: -1 once reaped, 0 when not
    /// visible in the reader's namespace.
    fn fdinfo(&self) -> alloc::string::String {
        let p = self
            .proc
            .upgrade()
            .filter(|p| crate::task::find_process(p.pid).is_some_and(|q| Arc::ptr_eq(&q, p)));
        let Some(p) = p else {
            return "Pid:\t-1\nNSpid:\t-1\n".into();
        };
        if crate::pidns::current().nr(p.pid) == 0 {
            return "Pid:\t0\nNSpid:\t0\n".into();
        }
        let ns = crate::fs::procfs::ns_ids(&p, p.pid);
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
    fn poll(&self) -> u16 {
        if self.live().is_none() { POLLIN } else { 0 }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
