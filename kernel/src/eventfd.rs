//! eventfd(2).
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitError, WaitQueue, wait_event};
use alloc::sync::Arc;

pub const EFD_SEMAPHORE: u32 = 1;
const MAX: u64 = u64::MAX - 1;

pub struct EventFd {
    count: SpinLock<u64>,
    semaphore: bool,
    wq: WaitQueue,
    head: crate::epoll::PollHead,
    ino: u64,
    /// fdinfo eventfd-id: the smallest unused, as Linux's IDA.
    id: u32,
}

static IDS: SpinLock<alloc::collections::BTreeSet<u32>> =
    SpinLock::new(alloc::collections::BTreeSet::new());

fn alloc_id() -> u32 {
    let mut s = IDS.lock();
    let id = (0..).find(|i| !s.contains(i)).unwrap();
    s.insert(id);
    id
}

impl Drop for EventFd {
    fn drop(&mut self) {
        IDS.lock().remove(&self.id);
    }
}

impl EventFd {
    pub fn new(init: u64, flags: u32) -> Arc<EventFd> {
        Arc::new(EventFd {
            count: SpinLock::new(init),
            semaphore: flags & EFD_SEMAPHORE != 0,
            wq: WaitQueue::new(),
            head: crate::epoll::PollHead::new(),
            ino: procfs_ino(),
            id: alloc_id(),
        })
    }
    fn changed(&self, key: u16) {
        self.wq.wake_all();
        self.head.wake(key);
    }
    /// Non-blocking increment from kernel context (AIO `IOCB_FLAG_RESFD`).
    pub fn signal(&self, v: u64) {
        self.add(v);
        self.changed(POLLIN);
    }
    /// The same, by a ring's completions.
    pub fn signal_by_ring(&self) {
        self.add(1);
        self.wq.wake_all();
        self.head.tell_by_ring(POLLIN);
        crate::task::wait::poll_wake();
    }
    fn add(&self, v: u64) {
        let mut c = self.count.lock();
        if MAX - *c >= v {
            *c += v;
        }
    }
}

fn map(r: Result<KResult<usize>, WaitError>) -> KResult<usize> {
    match r {
        Ok(r) => r,
        Err(_) => Err(ERESTARTSYS),
    }
}

impl Node for EventFd {
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        let _ = w;
        Some("do_wait_intr_irq")
    }
    fn fdinfo(&self) -> alloc::string::String {
        alloc::format!(
            "eventfd-count: {:16x}\neventfd-id: {}\neventfd-semaphore: {}\n",
            *self.count.lock(),
            self.id,
            self.semaphore as u8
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
    fn io_min(&self) -> usize {
        8
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        let r = map(wait_event(&[&self.wq], None, true, || {
            let mut c = self.count.lock();
            if *c == 0 {
                return if nb { Some(Err(EAGAIN)) } else { None };
            }
            let v = if self.semaphore { 1 } else { *c };
            *c -= v;
            buf[..8].copy_from_slice(&v.to_le_bytes());
            Some(Ok(8))
        }));
        if r.is_ok() {
            self.changed(POLLOUT);
        }
        r
    }
    fn write_at(&self, _off: u64, buf: &[u8], nb: bool) -> KResult<usize> {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        let v = u64::from_le_bytes(buf[..8].try_into().unwrap());
        if v == u64::MAX {
            return Err(EINVAL);
        }
        let r = map(wait_event(&[&self.wq], None, true, || {
            let mut c = self.count.lock();
            if MAX - *c < v {
                return if nb { Some(Err(EAGAIN)) } else { None };
            }
            *c += v;
            Some(Ok(8))
        }));
        if r.is_ok() {
            self.changed(POLLIN);
        }
        r
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.head)
    }
    fn poll(&self) -> u16 {
        let c = *self.count.lock();
        (if c > 0 { POLLIN } else { 0 }) | if c < MAX { POLLOUT } else { 0 }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
