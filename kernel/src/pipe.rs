//! Pipes and FIFOs.
use crate::errno::*;
use crate::fd::{O_ACCMODE, O_NONBLOCK, O_RDONLY, O_WRONLY};
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitError, WaitQueue, poll_wake, wait_event};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

pub const PIPE_BUF_SIZE: usize = 65536;
static PIPE_INO: AtomicU64 = AtomicU64::new(1);

struct State {
    buf: VecDeque<u8>,
    readers: usize,
    writers: usize,
    /// Total opens per side: a blocked FIFO open succeeds once the other side
    /// was opened, even if it already closed again (as Linux's r/w_counter).
    r_opens: u64,
    w_opens: u64,
}

pub struct Pipe {
    st: SpinLock<State>,
    rq: WaitQueue,
    wq: WaitQueue,
    ino: u64,
    uid: u32,
    gid: u32,
}

impl Pipe {
    fn new() -> Arc<Pipe> {
        // Reopening /proc/self/fd/N checks the original pipe owner's permissions.
        let cred = *crate::task::current().process.cred.lock();
        Arc::new(Pipe {
            uid: cred.fsuid,
            gid: cred.fsgid,
            st: SpinLock::new(State {
                buf: VecDeque::new(),
                readers: 0,
                writers: 0,
                r_opens: 0,
                w_opens: 0,
            }),
            rq: WaitQueue::new(),
            wq: WaitQueue::new(),
            ino: PIPE_INO.fetch_add(1, Ordering::Relaxed),
        })
    }
    fn changed(&self) {
        self.rq.wake_all();
        self.wq.wake_all();
        poll_wake();
    }
}

/// One end of a pipe (a FIFO opened O_RDWR is both).
pub struct End {
    pipe: Arc<Pipe>,
    read: bool,
    write: bool,
}

impl End {
    fn new(pipe: Arc<Pipe>, read: bool, write: bool) -> Arc<End> {
        {
            let mut s = pipe.st.lock();
            s.readers += read as usize;
            s.writers += write as usize;
            s.r_opens += read as u64;
            s.w_opens += write as u64;
        }
        pipe.changed();
        Arc::new(End { pipe, read, write })
    }
}

impl Node for End {
    fn stat(&self) -> Stat {
        Stat {
            dev: 9,
            ino: self.pipe.ino,
            uid: self.pipe.uid,
            gid: self.pipe.gid,
            mode: S_IFIFO | 0o600,
            nlink: 1,
            size: self.pipe.st.lock().buf.len() as u64,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nonblock: bool) -> KResult<usize> {
        if !self.read {
            return Err(EBADF);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let p = &self.pipe;
        let r = wait_event(&[&p.rq], None, true, || {
            let mut s = p.st.lock();
            if !s.buf.is_empty() {
                let n = buf.len().min(s.buf.len());
                for (i, b) in s.buf.drain(..n).enumerate() {
                    buf[i] = b;
                }
                Some(Ok(n))
            } else if s.writers == 0 {
                Some(Ok(0))
            } else if nonblock {
                Some(Err(EAGAIN))
            } else {
                None
            }
        });
        let r = match r {
            Ok(r) => r,
            Err(WaitError::Interrupted) => Err(ERESTARTSYS),
            Err(_) => Err(EINTR),
        };
        p.changed();
        r
    }
    fn write_at(&self, _off: u64, buf: &[u8], nonblock: bool) -> KResult<usize> {
        if !self.write {
            return Err(EBADF);
        }
        let p = &self.pipe;
        let mut done = 0;
        while done < buf.len() {
            let r = wait_event(&[&p.wq], None, true, || {
                let mut s = p.st.lock();
                if s.readers == 0 {
                    return Some(Err(EPIPE));
                }
                let space = PIPE_BUF_SIZE - s.buf.len();
                let left = buf.len() - done;
                // Writes up to PIPE_BUF (4096) are atomic.
                if space > 0 && (left > 4096 || space >= left) {
                    let n = space.min(left);
                    s.buf.extend(&buf[done..done + n]);
                    return Some(Ok(n));
                }
                if nonblock { Some(Err(EAGAIN)) } else { None }
            });
            match r {
                Ok(Ok(n)) => {
                    done += n;
                    p.changed();
                }
                Ok(Err(e)) => {
                    return if done > 0 && e == EAGAIN {
                        Ok(done)
                    } else {
                        Err(e)
                    };
                }
                Err(WaitError::Interrupted) => {
                    return if done > 0 { Ok(done) } else { Err(ERESTARTSYS) };
                }
                Err(_) => return Err(EINTR),
            }
        }
        Ok(done)
    }
    fn poll(&self) -> u16 {
        let s = self.pipe.st.lock();
        let mut m = 0;
        if self.write {
            if s.readers == 0 {
                m |= POLLERR | POLLOUT;
            } else if s.buf.len() < PIPE_BUF_SIZE {
                m |= POLLOUT;
            }
        }
        if self.read {
            if !s.buf.is_empty() {
                m |= POLLIN;
            }
            if s.writers == 0 {
                m |= POLLHUP;
            }
        }
        m
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        if cmd == 0x541b {
            crate::uaccess::write::<i32>(arg, self.pipe.st.lock().buf.len() as i32)?;
            return Ok(0);
        }
        Err(ENOTTY)
    }
    fn release(&self) {}
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl Drop for End {
    fn drop(&mut self) {
        {
            let mut s = self.pipe.st.lock();
            s.readers -= self.read as usize;
            s.writers -= self.write as usize;
        }
        self.pipe.changed();
    }
}

pub fn new_pair() -> (Arc<dyn Node>, Arc<dyn Node>) {
    let p = Pipe::new();
    (End::new(p.clone(), true, false), End::new(p, false, true))
}

/// Open named FIFOs by (dev, ino) of their inode.
static FIFOS: SpinLock<alloc::vec::Vec<((u64, u64), Arc<Pipe>)>> =
    SpinLock::new(alloc::vec::Vec::new());

/// Open a named FIFO: blocks until the other side is opened (unless O_NONBLOCK).
pub fn open_fifo(n: &dyn Node, flags: u32) -> KResult<Arc<dyn Node>> {
    let st = n.stat();
    let ino = (st.dev, st.ino);
    let pipe = {
        let mut f = FIFOS.lock();
        f.retain(|(_, p)| Arc::strong_count(p) > 1);
        match f.iter().find(|(i, _)| *i == ino) {
            Some((_, p)) => p.clone(),
            None => {
                let p = Pipe::new();
                f.push((ino, p.clone()));
                p
            }
        }
    };
    let mode = flags & O_ACCMODE;
    let (read, write) = (mode != O_WRONLY, mode != O_RDONLY);
    if mode == O_WRONLY && flags & O_NONBLOCK != 0 && pipe.st.lock().readers == 0 {
        return Err(ENXIO);
    }
    let (r0, w0) = {
        let s = pipe.st.lock();
        (s.r_opens, s.w_opens)
    };
    let end = End::new(pipe.clone(), read, write);
    // O_RDWR never blocks: the opener is both reader and writer.
    if flags & O_NONBLOCK == 0 && !(read && write) {
        wait_event(&[&pipe.rq, &pipe.wq], None, true, || {
            let s = pipe.st.lock();
            let other_opened = if write {
                s.r_opens != r0
            } else {
                s.w_opens != w0
            };
            if (write && s.readers > 0) || (read && s.writers > 0) || other_opened {
                Some(())
            } else {
                None
            }
        })
        .map_err(|_| EINTR)?;
    }
    Ok(end)
}
