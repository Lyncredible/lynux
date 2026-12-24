//! epoll(7). Readiness comes from `Node::poll` (re-checked on every global
//! poll wake, like poll/select). Interest entries are keyed by (fd, open
//! file) and hold the file weakly: closing its last descriptor drops them.
//!
//! Edge-triggered entries report again only after some pollable object
//! changed state since their last report (global poll generation), so an
//! event is never missed, though an unrelated change may repeat one.
use crate::errno::*;
use crate::fd::File;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{POLL_WAIT, WaitError, poll_generation, wait_event};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

pub const EPOLLIN: u32 = 0x1;
pub const EPOLLOUT: u32 = 0x4;
pub const EPOLLERR: u32 = 0x8;
pub const EPOLLHUP: u32 = 0x10;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLEXCLUSIVE: u32 = 1 << 28;
pub const EPOLLWAKEUP: u32 = 1 << 29;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;
const FLAGS: u32 = EPOLLEXCLUSIVE | EPOLLWAKEUP | EPOLLONESHOT | EPOLLET;

pub const CTL_ADD: i32 = 1;
pub const CTL_DEL: i32 = 2;
pub const CTL_MOD: i32 = 3;

struct Item {
    fd: i32,
    file: Weak<File>,
    events: u32,
    data: u64,
    /// ONESHOT entry already reported: disabled until EPOLL_CTL_MOD.
    disabled: bool,
    /// ET: poll generation at the last report.
    reported: Option<u64>,
}

impl Item {
    fn same(&self, fd: i32, f: &Arc<File>) -> bool {
        self.fd == fd && core::ptr::eq(self.file.as_ptr(), Arc::as_ptr(f))
    }
}

pub struct Epoll {
    items: SpinLock<Vec<Item>>,
    /// Round-robin scan start (index into `items`).
    cursor: AtomicUsize,
    ino: u64,
    /// EPIOCSPARAMS: kept, but there is no busy polling.
    params: SpinLock<[u8; 8]>,
}

impl Epoll {
    /// The address of the `off`-th file registered under descriptor `fd`,
    /// in Linux's (file, fd) order (kcmp KCMP_EPOLL_TFD).
    pub fn target(&self, fd: i32, off: usize) -> Option<usize> {
        let mut v: Vec<usize> = self
            .items
            .lock()
            .iter()
            .filter(|i| i.fd == fd && i.file.strong_count() > 0)
            .map(|i| i.file.as_ptr() as usize)
            .collect();
        v.sort_unstable();
        v.get(off).copied()
    }
}

/// Readiness of `f` for epoll: poll bits widened to epoll's u32 (same values).
fn ready(f: &File, events: u32) -> u32 {
    f.node.poll() as u32 & (events | EPOLLERR | EPOLLHUP)
}

impl Epoll {
    pub fn new() -> Arc<Epoll> {
        Arc::new(Epoll {
            items: SpinLock::new(Vec::new()),
            params: SpinLock::new([0; 8]),
            cursor: AtomicUsize::new(0),
            ino: procfs_ino(),
        })
    }

    pub fn ctl(
        self: &Arc<Self>,
        op: i32,
        fd: i32,
        f: &Arc<File>,
        ev: u32,
        data: u64,
    ) -> KResult<()> {
        if core::ptr::eq(
            Arc::as_ptr(&f.node) as *const u8,
            Arc::as_ptr(self) as *const u8,
        ) {
            return Err(EINVAL);
        }
        // Regular files, directories and block devices don't support epoll.
        if !f.node.is_stream() {
            return Err(EPERM);
        }
        if let Some(e) = f.node.as_any().downcast_ref::<Epoll>() {
            // Nested epoll: refuse loops (direct or via a chain).
            if e.reaches(self, 0) {
                return Err(ELOOP);
            }
        }
        let mut v = self.items.lock();
        v.retain(|i| i.file.strong_count() > 0);
        let pos = v.iter().position(|i| i.same(fd, f));
        match op {
            CTL_ADD => {
                if pos.is_some() {
                    return Err(EEXIST);
                }
                v.push(Item {
                    fd,
                    file: Arc::downgrade(f),
                    events: ev,
                    data,
                    disabled: false,
                    reported: None,
                });
            }
            CTL_MOD => {
                let i = &mut v[pos.ok_or(ENOENT)?];
                // EPOLLEXCLUSIVE can only be set at ADD.
                if i.events & EPOLLEXCLUSIVE != 0 || ev & EPOLLEXCLUSIVE != 0 {
                    return Err(EINVAL);
                }
                i.events = ev;
                i.data = data;
                i.disabled = false;
                i.reported = None;
            }
            CTL_DEL => {
                v.remove(pos.ok_or(ENOENT)?);
            }
            _ => return Err(EINVAL),
        }
        drop(v);
        crate::task::wait::poll_wake();
        Ok(())
    }

    /// True if `target` is reachable from this epoll's interest list.
    fn reaches(&self, target: &Epoll, depth: u32) -> bool {
        if core::ptr::eq(self, target) || depth > 5 {
            return true;
        }
        let files: Vec<Arc<File>> = self
            .items
            .lock()
            .iter()
            .filter_map(|i| i.file.upgrade())
            .collect();
        files.iter().any(|f| {
            f.node
                .as_any()
                .downcast_ref::<Epoll>()
                .is_some_and(|e| e.reaches(target, depth + 1))
        })
    }

    /// Collect up to `max` ready events, scanning round-robin from where the
    /// previous call stopped (so level-ready entries can't starve later
    /// ones), and tentatively marking ET/ONESHOT entries delivered.
    fn collect(&self, max: usize) -> Vec<Hit> {
        let now_gen = poll_generation();
        let snap: Vec<(i32, Arc<File>, u32, bool, Option<u64>)> = {
            let mut v = self.items.lock();
            v.retain(|i| i.file.strong_count() > 0);
            let n = v.len();
            let start = if n == 0 {
                0
            } else {
                self.cursor.load(Ordering::Relaxed) % n
            };
            (0..n)
                .map(|k| &v[(start + k) % n])
                .filter_map(|i| Some((i.fd, i.file.upgrade()?, i.events, i.disabled, i.reported)))
                .collect()
        };
        let mut found = Vec::new();
        for (fd, f, events, disabled, reported) in snap {
            if found.len() >= max {
                break;
            }
            if disabled || (events & EPOLLET != 0 && reported == Some(now_gen)) {
                continue;
            }
            let r = ready(&f, events);
            if r != 0 {
                found.push((fd, f, r));
            }
        }
        let mut v = self.items.lock();
        let mut hits = Vec::new();
        for (fd, f, r) in found {
            // The list may have changed while unlocked: match by identity.
            let Some(k) = v.iter().position(|i| i.same(fd, &f)) else {
                continue;
            };
            let i = &mut v[k];
            if i.disabled {
                continue;
            }
            hits.push(Hit {
                fd,
                file: Arc::as_ptr(&f),
                events: r,
                data: i.data,
                was_reported: i.reported,
                oneshot: i.events & EPOLLONESHOT != 0,
                set_reported: if i.events & EPOLLET != 0 {
                    Some(now_gen)
                } else {
                    i.reported
                },
            });
            i.disabled = i.events & EPOLLONESHOT != 0;
            if i.events & EPOLLET != 0 {
                i.reported = Some(now_gen);
            }
            self.cursor.store(k + 1, Ordering::Relaxed);
        }
        hits
    }

    /// Undo `collect`'s delivery marks for hits that never reached the caller
    /// (failed copy-out): they are reported again by the next wait.
    pub fn rollback(&self, hits: &[Hit]) {
        let mut v = self.items.lock();
        for (n, h) in hits.iter().enumerate() {
            let Some(k) = v
                .iter()
                .position(|i| i.fd == h.fd && core::ptr::eq(i.file.as_ptr(), h.file))
            else {
                continue;
            };
            let i = &mut v[k];
            // Untouched since collect (no EPOLL_CTL_MOD meanwhile).
            if i.reported != h.set_reported || (h.oneshot && !i.disabled) {
                continue;
            }
            if h.oneshot {
                i.disabled = false;
            }
            i.reported = h.was_reported;
            if n == 0 {
                self.cursor.store(k, Ordering::Relaxed);
            }
        }
    }

    pub fn wait(&self, max: usize, timeout_ns: Option<u64>) -> KResult<Vec<Hit>> {
        let deadline = timeout_ns.map(|t| crate::arch::time::monotonic_ns() + t);
        let r = wait_event(&[&POLL_WAIT], deadline, true, || {
            let out = self.collect(max);
            if !out.is_empty()
                || timeout_ns == Some(0)
                || deadline.is_some_and(|d| d <= crate::arch::time::monotonic_ns())
            {
                Some(out)
            } else {
                None
            }
        });
        match r {
            Ok(v) => Ok(v),
            Err(WaitError::TimedOut) => Ok(Vec::new()),
            Err(_) => Err(EINTR),
        }
    }
}

/// One reported event, with what's needed to undo its delivery marks.
pub struct Hit {
    fd: i32,
    file: *const File,
    pub events: u32,
    pub data: u64,
    was_reported: Option<u64>,
    set_reported: Option<u64>,
    oneshot: bool,
}

impl Node for Epoll {
    /// One line per registration, in Linux's (file, fd) order.
    fn fdinfo(&self) -> alloc::string::String {
        let mut v: Vec<(usize, i32, Arc<File>, u32, u64)> = self
            .items
            .lock()
            .iter()
            .filter_map(|i| {
                let f = i.file.upgrade()?;
                Some((i.file.as_ptr() as usize, i.fd, f, i.events, i.data))
            })
            .collect();
        v.sort_unstable_by_key(|x| (x.0, x.1));
        let mut out = alloc::string::String::new();
        for (_, fd, f, events, data) in v {
            let s = f.node.stat();
            out += &alloc::format!(
                "tfd: {:8} events: {:8x} data: {:16x}  pos:{} ino:{:x} sdev:{:x}\n",
                fd,
                events | EPOLLERR | EPOLLHUP,
                data,
                *f.pos.lock(),
                s.ino,
                crate::fs::kdev(s.dev)
            );
        }
        out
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
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        const EPIOCSPARAMS: u32 = 0x4008_8a01;
        const EPIOCGPARAMS: u32 = 0x8008_8a02;
        match cmd {
            EPIOCSPARAMS => {
                // busy_poll_usecs, busy_poll_budget, prefer_busy_poll, pad.
                let p: [u8; 8] = crate::uaccess::read(arg)?;
                let budget = u16::from_le_bytes([p[4], p[5]]);
                if p[7] != 0 || p[3] & 0x80 != 0 || p[6] > 1 {
                    return Err(EINVAL);
                }
                // NAPI_POLL_WEIGHT.
                if budget > 64 && !crate::task::cred::capable(crate::task::cred::CAP_NET_ADMIN) {
                    return Err(EPERM);
                }
                *self.params.lock() = p;
            }
            EPIOCGPARAMS => {
                let p = *self.params.lock();
                crate::uaccess::write(arg, p)?;
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
    fn is_stream(&self) -> bool {
        true
    }
    /// Readable when some entry is ready (level check, no ET/ONESHOT update).
    fn poll(&self) -> u16 {
        let files: Vec<(Arc<File>, u32)> = self
            .items
            .lock()
            .iter()
            .filter(|i| !i.disabled)
            .filter_map(|i| Some((i.file.upgrade()?, i.events)))
            .collect();
        if files.iter().any(|(f, ev)| ready(f, *ev) != 0) {
            POLLIN
        } else {
            0
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub fn valid_events(ev: u32) -> u32 {
    ev & (0xffff | FLAGS)
}
