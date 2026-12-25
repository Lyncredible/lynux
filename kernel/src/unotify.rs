//! seccomp user-space notification (SECCOMP_RET_USER_NOTIF): the listener
//! fd a supervisor reads notifications from and answers, and the waiting
//! filtered task's side.
use crate::errno::*;
use crate::fd::{File, O_CLOEXEC};
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::current;
use crate::task::wait::{WaitQueue, poll_wake, wait_event, wait_killable};
use crate::uaccess;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

const IOCTL_RECV: u32 = 0xc050_2100;
const IOCTL_SEND: u32 = 0xc018_2101;
const IOCTL_ID_VALID: u32 = 0x4008_2102;
/// The old, wrongly-directioned ID_VALID number, still accepted.
const IOCTL_ID_VALID_WRONG_DIR: u32 = 0x8008_2102;
const IOCTL_ADDFD: u32 = 0x4000_2103; // size bits vary
const IOCTL_SET_FLAGS: u32 = 0x4008_2104;
const IOC_SIZE: u32 = 0x3fff << 16;

const FLAG_CONTINUE: u32 = 1;
const ADDFD_SETFD: u32 = 1;
const ADDFD_SEND: u32 = 2;
const ADDFD_SIZE_VER0: usize = 24;

#[derive(Clone, Copy, PartialEq)]
enum St {
    Init,
    Sent,
    Replied,
}

struct AddFd {
    seq: u64,
    file: Arc<File>,
    fd: u32,
    setfd: bool,
    cloexec: bool,
    send: bool,
}

struct Notif {
    id: u64,
    tid: u32,
    data: [u8; 64],
    state: St,
    /// The syscall's return value once replied, or CONTINUE.
    ret: u64,
    cont: bool,
    addfd: Vec<AddFd>,
}

struct Inner {
    next_id: u64,
    next_seq: u64,
    notifs: Vec<Notif>,
    /// Finished ADDFD requests: sequence number and result.
    done: Vec<(u64, KResult<u64>)>,
    /// The listener file was closed: new notifications fail with ENOSYS.
    closed: bool,
}

pub struct Listener {
    inner: SpinLock<Inner>,
    wq: WaitQueue,
    /// No task uses the filter any more (POLLHUP; RECV fails).
    orphaned: AtomicBool,
    ino: u64,
}

/// What the filtered syscall does after the supervisor's answer.
pub enum Outcome {
    Run,
    Ret(u64),
}

fn err(e: Errno) -> u64 {
    (-(e.0 as i64)) as u64
}

impl Listener {
    pub fn new() -> Arc<Listener> {
        Arc::new(Listener {
            inner: SpinLock::new(Inner {
                next_id: crate::dev::random_u64(),
                next_seq: 0,
                notifs: Vec::new(),
                done: Vec::new(),
                closed: false,
            }),
            wq: WaitQueue::new(),
            orphaned: AtomicBool::new(false),
            ino: procfs_ino(),
        })
    }

    fn changed(&self) {
        self.wq.wake_all();
        poll_wake();
    }

    /// The filter holding this listener is gone (its last task exited).
    pub fn orphan(&self) {
        self.orphaned.store(true, Ordering::SeqCst);
        self.changed();
    }

    /// The filtered task's side: queue a notification for `data` and wait
    /// for the supervisor's answer, installing descriptors it adds.
    pub fn notify(&self, data: [u8; 64], killable: bool) -> Outcome {
        let id = {
            let mut i = self.inner.lock();
            if i.closed {
                return Outcome::Ret(err(ENOSYS));
            }
            let id = i.next_id;
            i.next_id = i.next_id.wrapping_add(1);
            i.notifs.push(Notif {
                id,
                tid: current().tid,
                data,
                state: St::Init,
                ret: 0,
                cont: false,
                addfd: Vec::new(),
            });
            id
        };
        self.changed();
        enum Ev {
            Add(AddFd),
            Done(bool, u64),
            /// Received by the supervisor: wait killably from now on.
            Sent,
        }
        let mut sent = false;
        loop {
            let cond = || {
                let mut i = self.inner.lock();
                let pos = i.notifs.iter().position(|n| n.id == id)?;
                let n = &mut i.notifs[pos];
                if !n.addfd.is_empty() {
                    return Some(Ev::Add(n.addfd.remove(0)));
                }
                if n.state == St::Replied {
                    let r = Ev::Done(n.cont, n.ret);
                    i.notifs.remove(pos);
                    return Some(r);
                }
                if killable && !sent && n.state == St::Sent {
                    return Some(Ev::Sent);
                }
                None
            };
            let r = if killable && sent {
                wait_killable(&[&self.wq], cond)
            } else {
                wait_event(&[&self.wq], None, true, cond)
            };
            match r {
                Ok(Ev::Sent) => sent = true,
                Ok(Ev::Add(a)) => {
                    let res = install(&a);
                    let mut i = self.inner.lock();
                    if a.send
                        && let Some(n) = i.notifs.iter_mut().find(|n| n.id == id)
                    {
                        n.ret = match res {
                            Ok(fd) => fd,
                            Err(e) => err(e),
                        };
                    }
                    i.done.push((a.seq, res));
                    drop(i);
                    self.changed();
                }
                Ok(Ev::Done(cont, ret)) => {
                    self.changed();
                    return if cont {
                        Outcome::Run
                    } else {
                        Outcome::Ret(ret)
                    };
                }
                Err(_) => {
                    // Interrupted: withdrawn; the syscall restarts.
                    let mut i = self.inner.lock();
                    if let Some(pos) = i.notifs.iter().position(|n| n.id == id) {
                        let n = i.notifs.remove(pos);
                        for a in n.addfd {
                            i.done.push((a.seq, Err(ESRCH)));
                        }
                    }
                    drop(i);
                    self.changed();
                    return Outcome::Ret(err(ERESTARTSYS));
                }
            }
        }
    }

    fn recv(&self, arg: u64) -> KResult<u64> {
        let buf: [u8; 80] = uaccess::read(arg)?;
        if buf.iter().any(|&b| b != 0) {
            return Err(EINVAL);
        }
        let (id, tid, data) = wait_event(&[&self.wq], None, true, || {
            let mut i = self.inner.lock();
            if let Some(n) = i.notifs.iter_mut().find(|n| n.state == St::Init) {
                n.state = St::Sent;
                return Some(Ok((n.id, n.tid, n.data)));
            }
            if self.orphaned.load(Ordering::SeqCst) {
                return Some(Err(ENOENT));
            }
            None
        })
        .map_err(|_| ERESTARTSYS)??;
        let mut out = [0u8; 80];
        out[0..8].copy_from_slice(&id.to_le_bytes());
        out[8..12].copy_from_slice(&crate::pidns::vnr(tid).to_le_bytes());
        out[16..80].copy_from_slice(&data);
        if let Err(e) = uaccess::write(arg, out) {
            // Not delivered: back to the queue.
            if let Some(n) = self.inner.lock().notifs.iter_mut().find(|n| n.id == id)
                && n.state == St::Sent
            {
                n.state = St::Init;
            }
            self.changed();
            return Err(e);
        }
        self.changed();
        Ok(0)
    }

    fn send(&self, arg: u64) -> KResult<u64> {
        let b: [u8; 24] = uaccess::read(arg)?;
        let id = u64::from_le_bytes(b[0..8].try_into().unwrap());
        let val = i64::from_le_bytes(b[8..16].try_into().unwrap());
        let error = i32::from_le_bytes(b[16..20].try_into().unwrap());
        let flags = u32::from_le_bytes(b[20..24].try_into().unwrap());
        if flags & !FLAG_CONTINUE != 0 || (flags & FLAG_CONTINUE != 0 && (error != 0 || val != 0)) {
            return Err(EINVAL);
        }
        let mut i = self.inner.lock();
        let n = i.notifs.iter_mut().find(|n| n.id == id).ok_or(ENOENT)?;
        if n.state != St::Sent {
            return Err(EINPROGRESS);
        }
        n.state = St::Replied;
        n.cont = flags & FLAG_CONTINUE != 0;
        n.ret = if error != 0 {
            error as i64 as u64
        } else {
            val as u64
        };
        drop(i);
        self.changed();
        Ok(0)
    }

    fn id_valid(&self, arg: u64) -> KResult<u64> {
        let id: u64 = uaccess::read(arg)?;
        let i = self.inner.lock();
        match i.notifs.iter().find(|n| n.id == id) {
            Some(n) if n.state == St::Sent => Ok(0),
            _ => Err(ENOENT),
        }
    }

    fn addfd(&self, arg: u64, size: usize) -> KResult<u64> {
        if !(ADDFD_SIZE_VER0..4096).contains(&size) {
            return Err(EINVAL);
        }
        let b = uaccess::read_vec(arg, size)?;
        if b[ADDFD_SIZE_VER0..].iter().any(|&x| x != 0) {
            return Err(E2BIG);
        }
        let u32at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let id = u64::from_le_bytes(b[0..8].try_into().unwrap());
        let (flags, srcfd, newfd, newfd_flags) = (u32at(8), u32at(12), u32at(16), u32at(20));
        if newfd_flags & !O_CLOEXEC != 0
            || flags & !(ADDFD_SETFD | ADDFD_SEND) != 0
            || (newfd != 0 && flags & ADDFD_SETFD == 0)
        {
            return Err(EINVAL);
        }
        let file = crate::syscall::fs::file(srcfd as i32)?;
        let seq = {
            let mut i = self.inner.lock();
            let seq = i.next_seq;
            i.next_seq += 1;
            let n = i.notifs.iter_mut().find(|n| n.id == id).ok_or(ENOENT)?;
            if n.state != St::Sent {
                return Err(EINPROGRESS);
            }
            if flags & ADDFD_SEND != 0 {
                if !n.addfd.is_empty() {
                    return Err(EBUSY);
                }
                n.state = St::Replied;
            }
            n.addfd.push(AddFd {
                seq,
                file,
                fd: newfd,
                setfd: flags & ADDFD_SETFD != 0,
                cloexec: newfd_flags & O_CLOEXEC != 0,
                send: flags & ADDFD_SEND != 0,
            });
            seq
        };
        self.changed();
        let r = wait_event(&[&self.wq], None, true, || {
            let mut i = self.inner.lock();
            let pos = i.done.iter().position(|d| d.0 == seq)?;
            Some(i.done.remove(pos).1)
        });
        match r {
            Ok(r) => r,
            Err(_) => {
                // Withdraw it if the task has not taken it yet.
                let mut i = self.inner.lock();
                for n in i.notifs.iter_mut() {
                    n.addfd.retain(|a| a.seq != seq);
                }
                i.done.retain(|d| d.0 != seq);
                Err(ERESTARTSYS)
            }
        }
    }
}

/// Install a supervisor's descriptor in the current (notifying) task.
fn install(a: &AddFd) -> KResult<u64> {
    let limit = current().process.rlimits.lock()[7].0 as usize;
    let files = current().files();
    if a.setfd {
        if a.fd as usize >= limit.min(crate::fd::MAX_FDS) {
            return Err(EBADF);
        }
        let old = files
            .lock()
            .replace(a.fd as i32, a.file.clone(), a.cloexec)?;
        drop(old);
        Ok(a.fd as u64)
    } else {
        Ok(files.lock().alloc(a.file.clone(), a.cloexec, 0, limit)? as u64)
    }
}

impl Node for Listener {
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
    fn poll(&self) -> u16 {
        let i = self.inner.lock();
        let mut r = 0;
        if i.notifs.iter().any(|n| n.state == St::Init) {
            r |= POLLIN | POLLRDNORM;
        }
        if i.notifs.iter().any(|n| n.state == St::Sent) {
            r |= POLLOUT | POLLWRNORM;
        }
        if self.orphaned.load(Ordering::SeqCst) {
            r |= POLLHUP;
        }
        r
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        match cmd {
            IOCTL_RECV => self.recv(arg),
            IOCTL_SEND => self.send(arg),
            IOCTL_ID_VALID | IOCTL_ID_VALID_WRONG_DIR => self.id_valid(arg),
            IOCTL_SET_FLAGS => {
                // SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP: a scheduling hint.
                if arg & !1 != 0 { Err(EINVAL) } else { Ok(0) }
            }
            c if c & !IOC_SIZE == IOCTL_ADDFD => self.addfd(arg, ((c & IOC_SIZE) >> 16) as usize),
            _ => Err(EINVAL),
        }
    }
    /// Closing the listener answers every pending notification ENOSYS;
    /// replies already sent stand.
    fn release(&self) {
        let mut i = self.inner.lock();
        i.closed = true;
        for n in i.notifs.iter_mut().filter(|n| n.state != St::Replied) {
            n.state = St::Replied;
            n.cont = false;
            n.ret = err(ENOSYS);
        }
        drop(i);
        self.changed();
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
