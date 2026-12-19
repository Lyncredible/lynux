//! io_uring: io_uring_setup, io_uring_enter, io_uring_register.
//!
//! The SQ/CQ rings and the SQE array are kernel frames the process maps
//! (IORING_OFF_SQ_RING/CQ_RING share one region, IORING_FEAT_SINGLE_MMAP).
//! Submission runs each request in the submitter's context: inline when it
//! can complete now, after the inline ones for requests Linux always hands
//! to io-wq (fsync, statx, ...), and as pending when a stream isn't ready
//! (retried on poll wakeups while the owner waits in io_uring_enter or
//! polls the ring). Links, timeouts, polls, cancellation, registered files
//! and buffers, eventfd notification and the probe are supported.
use crate::errno::*;
use crate::fd::File;
use crate::fs::{Node, POLLERR, POLLHUP, POLLIN, POLLOUT, Stat};
use crate::mm::frame;
use crate::sync::SpinLock;
use crate::syscall::fs as sfs;
use crate::task::wait::{POLL_WAIT, WaitError, WaitQueue, poll_wake, wait_event};
use crate::uaccess;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering, fence};

const PAGE: u64 = 4096;
const MAX_ENTRIES: u32 = 32768;
const MAX_CQ_ENTRIES: u32 = 2 * MAX_ENTRIES;

const OFF_SQ_RING: u64 = 0;
const OFF_CQ_RING: u64 = 0x800_0000;
const OFF_SQES: u64 = 0x1000_0000;
const OFF_MASK: u64 = 0xf800_0000;

// Setup flags.
const SETUP_CQSIZE: u32 = 1 << 3;
const SETUP_CLAMP: u32 = 1 << 4;
const SETUP_R_DISABLED: u32 = 1 << 6;
const SETUP_SUBMIT_ALL: u32 = 1 << 7;
const SETUP_COOP_TASKRUN: u32 = 1 << 8;
const SETUP_TASKRUN_FLAG: u32 = 1 << 9;
const SETUP_SINGLE_ISSUER: u32 = 1 << 12;
const SETUP_DEFER_TASKRUN: u32 = 1 << 13;
const SETUP_NO_SQARRAY: u32 = 1 << 16;
const SETUP_KNOWN: u32 = (1 << 21) - 1;
const SETUP_SUPPORTED: u32 = SETUP_CQSIZE
    | SETUP_CLAMP
    | SETUP_R_DISABLED
    | SETUP_SUBMIT_ALL
    | SETUP_COOP_TASKRUN
    | SETUP_TASKRUN_FLAG
    | SETUP_SINGLE_ISSUER
    | SETUP_DEFER_TASKRUN
    | SETUP_NO_SQARRAY;

/// IORING_FEAT_* through NO_IOWAIT (Linux 7.0).
const FEATURES: u32 = (1 << 18) - 1;

// Enter flags.
const ENTER_GETEVENTS: u32 = 1;
const ENTER_EXT_ARG: u32 = 8;
const ENTER_ABS_TIMER: u32 = 32;
const ENTER_KNOWN: u32 = 0xff;

// SQE flags.
const SQE_FIXED_FILE: u8 = 1;
const SQE_IO_DRAIN: u8 = 2;
const SQE_IO_LINK: u8 = 4;
const SQE_IO_HARDLINK: u8 = 8;
const SQE_ASYNC: u8 = 16;
const SQE_BUFFER_SELECT: u8 = 32;
const SQE_CQE_SKIP_SUCCESS: u8 = 64;

const CQE_F_MORE: u32 = 2;
const SQ_CQ_OVERFLOW: u32 = 2;
const CQ_EVENTFD_DISABLED: u32 = 1;

// Ring region layout (struct io_rings).
const R_SQ_HEAD: u64 = 0;
const R_SQ_TAIL: u64 = 4;
const R_CQ_HEAD: u64 = 8;
const R_CQ_TAIL: u64 = 12;
const R_SQ_MASK: u64 = 16;
const R_CQ_MASK: u64 = 20;
const R_SQ_ENTRIES: u64 = 24;
const R_CQ_ENTRIES: u64 = 28;
const R_SQ_DROPPED: u64 = 32;
const R_SQ_FLAGS: u64 = 36;
const R_CQ_FLAGS: u64 = 40;
const R_CQ_OVERFLOW: u64 = 44;
const R_CQES: u64 = 64;

// Opcodes.
const OP_NOP: u8 = 0;
const OP_READV: u8 = 1;
const OP_WRITEV: u8 = 2;
const OP_FSYNC: u8 = 3;
const OP_READ_FIXED: u8 = 4;
const OP_WRITE_FIXED: u8 = 5;
const OP_POLL_ADD: u8 = 6;
const OP_POLL_REMOVE: u8 = 7;
const OP_SYNC_FILE_RANGE: u8 = 8;
const OP_SENDMSG: u8 = 9;
const OP_RECVMSG: u8 = 10;
const OP_TIMEOUT: u8 = 11;
const OP_TIMEOUT_REMOVE: u8 = 12;
const OP_ACCEPT: u8 = 13;
const OP_ASYNC_CANCEL: u8 = 14;
const OP_LINK_TIMEOUT: u8 = 15;
const OP_CONNECT: u8 = 16;
const OP_FALLOCATE: u8 = 17;
const OP_OPENAT: u8 = 18;
const OP_CLOSE: u8 = 19;
const OP_FILES_UPDATE: u8 = 20;
const OP_STATX: u8 = 21;
const OP_READ: u8 = 22;
const OP_WRITE: u8 = 23;
const OP_FADVISE: u8 = 24;
const OP_MADVISE: u8 = 25;
const OP_SEND: u8 = 26;
const OP_RECV: u8 = 27;
const OP_OPENAT2: u8 = 28;
const OP_EPOLL_CTL: u8 = 29;
const OP_SPLICE: u8 = 30;
const OP_TEE: u8 = 33;
const OP_SHUTDOWN: u8 = 34;
const OP_RENAMEAT: u8 = 35;
const OP_UNLINKAT: u8 = 36;
const OP_MKDIRAT: u8 = 37;
const OP_SYMLINKAT: u8 = 38;
const OP_LINKAT: u8 = 39;
const OP_MSG_RING: u8 = 40;
const OP_FSETXATTR: u8 = 41;
const OP_SETXATTR: u8 = 42;
const OP_FGETXATTR: u8 = 43;
const OP_GETXATTR: u8 = 44;
const OP_SOCKET: u8 = 45;
const OP_FTRUNCATE: u8 = 55;
const OP_BIND: u8 = 56;
const OP_LISTEN: u8 = 57;
const OP_PIPE: u8 = 62;
/// IORING_OP_LAST.
const OP_LAST: u8 = 65;

const SUPPORTED: &[u8] = &[
    OP_NOP,
    OP_READV,
    OP_WRITEV,
    OP_FSYNC,
    OP_READ_FIXED,
    OP_WRITE_FIXED,
    OP_POLL_ADD,
    OP_POLL_REMOVE,
    OP_SYNC_FILE_RANGE,
    OP_SENDMSG,
    OP_RECVMSG,
    OP_TIMEOUT,
    OP_TIMEOUT_REMOVE,
    OP_ACCEPT,
    OP_ASYNC_CANCEL,
    OP_LINK_TIMEOUT,
    OP_CONNECT,
    OP_FALLOCATE,
    OP_OPENAT,
    OP_CLOSE,
    OP_FILES_UPDATE,
    OP_STATX,
    OP_READ,
    OP_WRITE,
    OP_FADVISE,
    OP_MADVISE,
    OP_SEND,
    OP_RECV,
    OP_OPENAT2,
    OP_EPOLL_CTL,
    OP_SPLICE,
    OP_TEE,
    OP_SHUTDOWN,
    OP_RENAMEAT,
    OP_UNLINKAT,
    OP_MKDIRAT,
    OP_SYMLINKAT,
    OP_LINKAT,
    OP_MSG_RING,
    OP_FSETXATTR,
    OP_SETXATTR,
    OP_FGETXATTR,
    OP_GETXATTR,
    OP_SOCKET,
    OP_FTRUNCATE,
    OP_BIND,
    OP_LISTEN,
    OP_PIPE,
];

/// Requests Linux hands to an io-wq worker rather than completing inline:
/// they complete after the batch's inline ones.
fn always_async(op: u8) -> bool {
    matches!(
        op,
        OP_FSYNC
            | OP_SYNC_FILE_RANGE
            | OP_FALLOCATE
            | OP_STATX
            | OP_MADVISE
            | OP_RENAMEAT
            | OP_UNLINKAT
            | OP_MKDIRAT
            | OP_SYMLINKAT
            | OP_LINKAT
            | OP_FSETXATTR
            | OP_SETXATTR
            | OP_FGETXATTR
            | OP_GETXATTR
            | OP_FTRUNCATE
    )
}

#[derive(Clone, Copy, Default)]
struct Sqe {
    opcode: u8,
    flags: u8,
    fd: i32,
    off: u64,
    addr: u64,
    len: u32,
    op_flags: u32,
    user_data: u64,
    buf_index: u16,
    personality: u16,
    file_index: u32,
    addr3: u64,
}

impl Sqe {
    fn parse(b: &[u8; 64]) -> Sqe {
        let u16_ = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_ = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let u64_ = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        Sqe {
            opcode: b[0],
            flags: b[1],
            fd: u32_(4) as i32,
            off: u64_(8),
            addr: u64_(16),
            len: u32_(24),
            op_flags: u32_(28),
            user_data: u64_(32),
            buf_index: u16_(40),
            personality: u16_(42),
            file_index: u32_(44),
            addr3: u64_(48),
        }
    }
    fn linked(&self) -> bool {
        self.flags & (SQE_IO_LINK | SQE_IO_HARDLINK) != 0
    }
}

/// What a request is waiting for.
enum Wait {
    /// A stream to become ready (events), then the request is retried.
    Ready(Arc<File>, u16),
    /// A poll request: complete when ready (multishot: on every change).
    Poll(Arc<File>, u16, bool, u64),
    /// A timeout: at `deadline` (ns, monotonic), or after `count` more
    /// completions (target CQ sequence).
    Timeout(Option<u64>, Option<u64>),
}

struct Pending {
    sqe: Sqe,
    wait: Wait,
    /// The rest of its link chain, run once it completes.
    chain: VecDeque<Sqe>,
}

struct Inner {
    sq_head: u32,
    cq_tail: u32,
    /// Completions posted so far (timeouts count them).
    cq_seq: u64,
    overflow: VecDeque<(u64, i32, u32)>,
    pending: Vec<Pending>,
    bufs: Vec<(u64, u64)>,
    files: Option<Vec<Option<Arc<File>>>>,
    eventfd: Option<(Arc<File>, bool)>,
    /// Completions since the eventfd was last signalled (once per commit).
    efd_due: bool,
    /// Completions of cancelled requests, posted after the request that
    /// cancelled them (Linux completes those from task work).
    later: Vec<(u64, i32)>,
    disabled: bool,
}

pub struct Ring {
    rings: Vec<u64>,
    sqes: Vec<u64>,
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    array_off: u64,
    owner: u32,
    /// The thread that last submitted: its task work runs the ring's
    /// waiting requests.
    submitter: AtomicU32,
    inner: SpinLock<Inner>,
    wq: WaitQueue,
    ino: u64,
}

/// Every ring, for task work (see `task_work`).
static RINGS: SpinLock<Vec<Weak<Ring>>> = SpinLock::new(Vec::new());
static NRINGS: AtomicUsize = AtomicUsize::new(0);

/// The caller's rings (it last submitted to them), unless it's already
/// running io_uring work; `sleep`: only those whose work interrupts
/// sleeps (not COOP_TASKRUN or DEFER_TASKRUN).
fn mine(sleep: bool) -> Vec<Arc<Ring>> {
    if NRINGS.load(Ordering::Relaxed) == 0 || !crate::task::has_current() {
        return Vec::new();
    }
    let t = crate::task::current();
    if t.in_uring.load(Ordering::Relaxed) {
        return Vec::new();
    }
    let skip = if sleep {
        SETUP_COOP_TASKRUN | SETUP_DEFER_TASKRUN
    } else {
        SETUP_DEFER_TASKRUN
    };
    RINGS
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .filter(|r| {
            r.owner == t.process.pid
                && r.submitter.load(Ordering::Relaxed) == t.tid
                && r.flags & skip == 0
        })
        .collect()
}

/// Whether the caller's sleeps watch for its io_uring work.
pub fn interrupts() -> bool {
    mine(true)
        .iter()
        .any(|r| !r.inner.lock().pending.is_empty())
}

/// Whether the caller has io_uring work ready (sleep-interrupting rings).
pub fn work_ready() -> bool {
    mine(true).iter().any(|r| r.ready())
}

/// The earliest timeout deadline of the caller's rings.
pub fn next_deadline() -> Option<u64> {
    mine(true).iter().filter_map(|r| r.next_deadline()).min()
}

/// On the way back to user mode: run the caller's ready io_uring work
/// (requests that can proceed, due timeouts), as Linux task work.
pub fn task_work() {
    let rings = mine(false);
    let t = crate::task::current();
    if !rings.is_empty() {
        t.in_uring.store(true, Ordering::Relaxed);
        for r in rings {
            if r.ready() {
                r.run_pending(true);
            }
        }
        t.in_uring.store(false, Ordering::Relaxed);
    }
    t.notify.store(false, Ordering::Release);
}

impl Drop for Ring {
    fn drop(&mut self) {
        NRINGS.fetch_sub(1, Ordering::Relaxed);
        for &f in self.rings.iter().chain(self.sqes.iter()) {
            frame::decref(f);
        }
    }
}

fn ptr(frames: &[u64], off: u64) -> *mut u8 {
    unsafe { crate::phys_to_virt(frames[(off / PAGE) as usize]).add((off % PAGE) as usize) }
}

impl Ring {
    fn r32(&self, off: u64) -> u32 {
        unsafe { core::ptr::read_volatile(ptr(&self.rings, off) as *const u32) }
    }
    fn w32(&self, off: u64, v: u32) {
        unsafe { core::ptr::write_volatile(ptr(&self.rings, off) as *mut u32, v) }
    }
    fn set_flag(&self, off: u64, bit: u32, on: bool) {
        let a = unsafe { &*(ptr(&self.rings, off) as *const core::sync::atomic::AtomicU32) };
        if on {
            a.fetch_or(bit, Ordering::SeqCst);
        } else {
            a.fetch_and(!bit, Ordering::SeqCst);
        }
    }

    fn cq_ready(&self, i: &Inner) -> u32 {
        i.cq_tail.wrapping_sub(self.r32(R_CQ_HEAD))
    }

    /// Post a completion (to the overflow list when the CQ is full:
    /// IORING_FEAT_NODROP).
    fn post(&self, i: &mut Inner, user_data: u64, res: i32, flags: u32) {
        i.cq_seq += 1;
        if !i.overflow.is_empty() || self.cq_ready(i) >= self.cq_entries {
            i.overflow.push_back((user_data, res, flags));
            self.set_flag(R_SQ_FLAGS, SQ_CQ_OVERFLOW, true);
        } else {
            self.write_cqe(i, user_data, res, flags);
        }
        self.notify(i);
        self.count_timeouts(i);
    }

    fn write_cqe(&self, i: &mut Inner, user_data: u64, res: i32, flags: u32) {
        let off = R_CQES + (i.cq_tail & (self.cq_entries - 1)) as u64 * 16;
        let p = ptr(&self.rings, off);
        unsafe {
            core::ptr::write_volatile(p as *mut u64, user_data);
            core::ptr::write_volatile(p.add(8) as *mut i32, res);
            core::ptr::write_volatile(p.add(12) as *mut u32, flags);
        }
        fence(Ordering::Release);
        i.cq_tail = i.cq_tail.wrapping_add(1);
        self.w32(R_CQ_TAIL, i.cq_tail);
    }

    fn flush_overflow(&self, i: &mut Inner) {
        while let Some(&(u, r, f)) = i.overflow.front() {
            if self.cq_ready(i) >= self.cq_entries {
                return;
            }
            i.overflow.pop_front();
            self.write_cqe(i, u, r, f);
        }
        self.set_flag(R_SQ_FLAGS, SQ_CQ_OVERFLOW, false);
    }

    fn notify(&self, i: &mut Inner) {
        self.wq.wake_all();
        poll_wake();
        i.efd_due = true;
    }

    /// The end of a batch of completions: signal the eventfd once.
    fn commit(&self) {
        let mut i = self.inner.lock();
        if !core::mem::take(&mut i.efd_due) {
            return;
        }
        if let Some((efd, _)) = &i.eventfd
            && self.r32(R_CQ_FLAGS) & CQ_EVENTFD_DISABLED == 0
            && let Some(e) = efd.node.as_any().downcast_ref::<crate::eventfd::EventFd>()
        {
            e.signal(1);
        }
    }

    /// Post the completions of requests cancelled meanwhile.
    fn post_later(&self, i: &mut Inner) {
        for (u, r) in core::mem::take(&mut i.later) {
            self.post(i, u, r, 0);
        }
    }

    /// Timeouts waiting for a number of completions.
    fn count_timeouts(&self, i: &mut Inner) {
        let seq = i.cq_seq;
        let mut k = 0;
        while k < i.pending.len() {
            if let Wait::Timeout(_, Some(target)) = i.pending[k].wait
                && seq >= target
            {
                let p = i.pending.remove(k);
                // Counting itself: post directly, not recursively.
                i.cq_seq += 1;
                if !i.overflow.is_empty() || self.cq_ready(i) >= self.cq_entries {
                    i.overflow.push_back((p.sqe.user_data, 0, 0));
                } else {
                    self.write_cqe(i, p.sqe.user_data, 0, 0);
                }
                continue;
            }
            k += 1;
        }
    }

    fn file(&self, i: &Inner, sqe: &Sqe) -> KResult<Arc<File>> {
        if sqe.flags & SQE_FIXED_FILE != 0 {
            i.files
                .as_ref()
                .and_then(|f| f.get(sqe.fd as u32 as usize))
                .and_then(|f| f.clone())
                .ok_or(EBADF)
        } else {
            sfs::file(sqe.fd)
        }
    }

    /// Checks Linux makes when preparing a request (file lookup, fixed
    /// buffer range); then whether it goes to io-wq: the always-async
    /// operations, and reads and writes of files that aren't streams.
    fn prep(&self, sqe: &Sqe) -> KResult<bool> {
        let rw = matches!(
            sqe.opcode,
            OP_READ | OP_WRITE | OP_READV | OP_WRITEV | OP_READ_FIXED | OP_WRITE_FIXED
        );
        if matches!(sqe.opcode, OP_READ_FIXED | OP_WRITE_FIXED) {
            let i = self.inner.lock();
            let &(base, len) = i.bufs.get(sqe.buf_index as usize).ok_or(EFAULT)?;
            if sqe.addr < base || sqe.addr + sqe.len as u64 > base + len {
                return Err(EFAULT);
            }
        }
        if rw {
            let f = self.file(&self.inner.lock(), sqe)?;
            return Ok(!f.node.is_stream());
        }
        Ok(always_async(sqe.opcode))
    }

    /// The (stream, events) a request needs ready before it can run without
    /// blocking.
    fn needs(&self, sqe: &Sqe) -> Option<u16> {
        match sqe.opcode {
            OP_READ | OP_READV | OP_READ_FIXED | OP_RECV | OP_RECVMSG | OP_ACCEPT => Some(POLLIN),
            OP_WRITE | OP_WRITEV | OP_WRITE_FIXED | OP_SEND | OP_SENDMSG => Some(POLLOUT),
            _ => None,
        }
    }
}

fn read_timespec(addr: u64) -> KResult<u64> {
    let [s, ns]: [i64; 2] = uaccess::read(addr)?;
    if s < 0 || !(0..1_000_000_000).contains(&ns) {
        return Err(EINVAL);
    }
    Ok((s as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ns as u64))
}

enum Outcome {
    Done(i32),
    /// Not ready: wait for this, then retry.
    Later(Wait),
}

impl Ring {
    /// Run one request now. `retry`: from the pending list (not a first
    /// attempt).
    fn issue(&self, sqe: &Sqe) -> Outcome {
        match self.issue_inner(sqe) {
            Ok(o) => o,
            Err(e) => Outcome::Done(-e.0),
        }
    }

    fn issue_inner(&self, sqe: &Sqe) -> KResult<Outcome> {
        let done = |r: KResult<u64>| -> KResult<Outcome> { Ok(Outcome::Done(r? as i32)) };
        let fd = sqe.fd;
        // A stream that isn't ready: wait (poll-armed retry), unless the
        // file is non-blocking (-EAGAIN, as Linux).
        if let Some(ev) = self.needs(sqe) {
            let f = self.file(&self.inner.lock(), sqe)?;
            if f.node.is_stream() && f.node.poll() & (ev | POLLERR | POLLHUP) == 0 {
                let dontwait = sqe.op_flags & 0x40 != 0 && matches!(sqe.opcode, OP_RECV | OP_SEND);
                if f.nonblock() || dontwait {
                    return Err(EAGAIN);
                }
                return Ok(Outcome::Later(Wait::Ready(f, ev)));
            }
        }
        match sqe.opcode {
            OP_NOP => {
                if sqe.op_flags != 0 {
                    return Err(EINVAL);
                }
                done(Ok(0))
            }
            OP_READ | OP_WRITE | OP_READV | OP_WRITEV | OP_READ_FIXED | OP_WRITE_FIXED => {
                let f = self.file(&self.inner.lock(), sqe)?;
                sfs::rwf_check(sqe.op_flags)?;
                let write = matches!(sqe.opcode, OP_WRITE | OP_WRITEV | OP_WRITE_FIXED);
                let vec = matches!(sqe.opcode, OP_READV | OP_WRITEV);
                if matches!(sqe.opcode, OP_READ_FIXED | OP_WRITE_FIXED) {
                    let i = self.inner.lock();
                    let &(base, len) = i.bufs.get(sqe.buf_index as usize).ok_or(EFAULT)?;
                    if sqe.addr < base || sqe.addr + sqe.len as u64 > base + len {
                        return Err(EFAULT);
                    }
                }
                // IORING_FEAT_RW_CUR_POS: -1 is the file position.
                let off = if sqe.off == u64::MAX {
                    None
                } else {
                    Some(sqe.off as i64)
                };
                done(sfs::file_rw(&f, write, vec, sqe.addr, sqe.len as u64, off))
            }
            OP_FSYNC => {
                if sqe.op_flags & !1 != 0 {
                    return Err(EINVAL);
                }
                let f = self.file(&self.inner.lock(), sqe)?;
                f.node.fsync()?;
                done(Ok(0))
            }
            OP_SYNC_FILE_RANGE => done(crate::syscall::fs::sys_sync_file_range(
                fd,
                sqe.off as i64,
                sqe.len as i64,
                sqe.op_flags,
            )),
            OP_FALLOCATE => done(sfs::sys_fallocate(
                fd,
                sqe.len as i32,
                sqe.off as i64,
                sqe.addr as i64,
            )),
            OP_OPENAT => {
                if sqe.file_index != 0 {
                    return Err(EINVAL);
                }
                done(sfs::sys_openat(
                    fd,
                    sqe.addr,
                    sqe.op_flags | 0o100000,
                    sqe.len,
                ))
            }
            OP_OPENAT2 => {
                if sqe.file_index != 0 {
                    return Err(EINVAL);
                }
                done(sfs::sys_openat2(fd, sqe.addr, sqe.off, sqe.len as u64))
            }
            OP_CLOSE => {
                if sqe.flags & SQE_FIXED_FILE != 0 || sqe.off != 0 || sqe.addr != 0 || sqe.len != 0
                {
                    return Err(EINVAL);
                }
                if sfs::file(fd)?
                    .node
                    .as_any()
                    .downcast_ref::<Ring>()
                    .is_some()
                {
                    return Err(EBADF);
                }
                done(sfs::sys_close(fd))
            }
            OP_STATX => done(sfs::sys_statx(fd, sqe.addr, sqe.op_flags, sqe.len, sqe.off)),
            OP_FADVISE => done(sfs::sys_fadvise64(
                fd,
                sqe.off as i64,
                sqe.len as i64,
                sqe.op_flags as i32,
            )),
            OP_MADVISE => done(crate::syscall::mm::sys_madvise(
                sqe.addr,
                sqe.len as u64,
                sqe.op_flags,
            )),
            OP_RENAMEAT => done(sfs::sys_renameat2(
                fd,
                sqe.addr,
                sqe.len as i32,
                sqe.off,
                sqe.op_flags,
            )),
            OP_UNLINKAT => done(sfs::sys_unlinkat(fd, sqe.addr, sqe.op_flags)),
            OP_MKDIRAT => done(sfs::sys_mkdirat(fd, sqe.addr, sqe.len)),
            OP_SYMLINKAT => done(sfs::sys_symlinkat(sqe.addr, fd, sqe.off)),
            OP_LINKAT => done(sfs::sys_linkat(
                fd,
                sqe.addr,
                sqe.len as i32,
                sqe.off,
                sqe.op_flags,
            )),
            OP_FTRUNCATE => {
                if sqe.addr != 0 || sqe.len != 0 || sqe.op_flags != 0 {
                    return Err(EINVAL);
                }
                done(sfs::sys_ftruncate(fd, sqe.off as i64))
            }
            OP_FGETXATTR | OP_GETXATTR | OP_FSETXATTR | OP_SETXATTR => {
                use crate::syscall::xattr::{Target, sys_getxattr, sys_setxattr};
                let t = if matches!(sqe.opcode, OP_FGETXATTR | OP_FSETXATTR) {
                    Target::Fd(fd)
                } else {
                    Target::Path(sqe.addr3, true)
                };
                if matches!(sqe.opcode, OP_FGETXATTR | OP_GETXATTR) {
                    done(sys_getxattr(t, sqe.addr, sqe.off, sqe.len as u64))
                } else {
                    done(sys_setxattr(
                        t,
                        sqe.addr,
                        sqe.off,
                        sqe.len as u64,
                        sqe.op_flags,
                    ))
                }
            }
            OP_SEND => done(crate::syscall::net::sys_sendto(
                fd,
                sqe.addr,
                sqe.len as u64,
                sqe.op_flags,
                0,
                0,
            )),
            OP_RECV => done(crate::syscall::net::sys_recvfrom(
                fd,
                sqe.addr,
                sqe.len as u64,
                sqe.op_flags,
                0,
                0,
            )),
            OP_SENDMSG => done(crate::syscall::net::sys_sendmsg(fd, sqe.addr, sqe.op_flags)),
            OP_RECVMSG => done(crate::syscall::net::sys_recvmsg(fd, sqe.addr, sqe.op_flags)),
            OP_ACCEPT => {
                if sqe.file_index != 0 {
                    return Err(EINVAL);
                }
                done(crate::syscall::net::sys_accept4(
                    fd,
                    sqe.addr,
                    sqe.off,
                    sqe.op_flags,
                ))
            }
            OP_CONNECT => done(crate::syscall::net::sys_connect(
                fd,
                sqe.addr,
                sqe.off as u32,
            )),
            OP_SHUTDOWN => done(crate::syscall::net::sys_shutdown(fd, sqe.len)),
            OP_SOCKET => {
                if sqe.op_flags != 0 || sqe.file_index != 0 {
                    return Err(EINVAL);
                }
                done(crate::syscall::net::sys_socket(
                    fd as u32,
                    sqe.off as u32,
                    sqe.len,
                ))
            }
            OP_BIND => done(crate::syscall::net::sys_bind(fd, sqe.addr, sqe.off as u32)),
            OP_LISTEN => done(crate::syscall::net::sys_listen(fd, sqe.len as i32)),
            OP_EPOLL_CTL => done(sfs::sys_epoll_ctl(
                fd,
                sqe.len as i32,
                sqe.off as i32,
                sqe.addr,
            )),
            OP_TEE => done(sfs::sys_tee(
                sqe.file_index as i32,
                fd,
                sqe.len as usize,
                sqe.op_flags,
            )),
            OP_SPLICE => {
                // Explicit offsets are not supported here.
                if sqe.addr != u64::MAX || sqe.off != u64::MAX {
                    return Err(EINVAL);
                }
                done(sfs::sys_splice(
                    sqe.file_index as i32,
                    0,
                    fd,
                    0,
                    sqe.len as usize,
                    sqe.op_flags,
                ))
            }
            OP_PIPE => done(sfs::sys_pipe2(sqe.addr, sqe.op_flags)),
            OP_FILES_UPDATE => {
                let mut i = self.inner.lock();
                let n = self.files_update(&mut i, sqe.off as u32, sqe.addr, sqe.len)?;
                done(Ok(n))
            }
            OP_MSG_RING => {
                if sqe.op_flags != 0 {
                    return Err(EINVAL);
                }
                let f = sfs::file(fd)?;
                let target = f.node.as_any().downcast_ref::<Ring>().ok_or(EBADFD)?;
                {
                    let mut ti = target.inner.lock();
                    target.post(&mut ti, sqe.off, sqe.len as i32, 0);
                }
                target.commit();
                done(Ok(0))
            }
            OP_POLL_ADD => {
                let f = self.file(&self.inner.lock(), sqe)?;
                let multi = sqe.len & 1 != 0;
                if sqe.len & !1 != 0 {
                    return Err(EINVAL);
                }
                let ev = sqe.op_flags as u16;
                let m = f.node.poll() & (ev | POLLERR | POLLHUP);
                if m != 0 && !multi {
                    return done(Ok(m as u64));
                }
                if m != 0 {
                    let mut i = self.inner.lock();
                    self.post(&mut i, sqe.user_data, m as i32, CQE_F_MORE);
                }
                Ok(Outcome::Later(Wait::Poll(
                    f,
                    ev,
                    multi,
                    crate::task::wait::poll_generation(),
                )))
            }
            OP_POLL_REMOVE => {
                if sqe.len != 0 || sqe.op_flags != 0 {
                    return Err(EINVAL);
                }
                done(
                    self.cancel(|p| {
                        matches!(p.wait, Wait::Poll(..)) && p.sqe.user_data == sqe.addr
                    }),
                )
            }
            OP_TIMEOUT => {
                if sqe.len != 1 || sqe.op_flags & !0x1f != 0 {
                    return Err(EINVAL);
                }
                let ns = read_timespec(sqe.addr)?;
                let now = crate::arch::time::monotonic_ns();
                let deadline = if sqe.op_flags & 1 != 0 {
                    // IORING_TIMEOUT_ABS: CLOCK_MONOTONIC unless REALTIME.
                    if sqe.op_flags & 8 != 0 {
                        now + ns.saturating_sub(crate::arch::time::realtime_ns())
                    } else {
                        ns
                    }
                } else {
                    now.saturating_add(ns)
                };
                let count = if sqe.off != 0 {
                    Some(self.inner.lock().cq_seq + sqe.off)
                } else {
                    None
                };
                Ok(Outcome::Later(Wait::Timeout(Some(deadline), count)))
            }
            OP_TIMEOUT_REMOVE => {
                if sqe.op_flags != 0 {
                    return Err(EINVAL);
                }
                done(
                    self.cancel(|p| {
                        matches!(p.wait, Wait::Timeout(..)) && p.sqe.user_data == sqe.addr
                    }),
                )
            }
            OP_ASYNC_CANCEL => {
                // IORING_ASYNC_CANCEL_ALL / FD / ANY.
                let all = sqe.op_flags & 1 != 0;
                let by_fd = sqe.op_flags & 2 != 0;
                let any = sqe.op_flags & 4 != 0;
                if sqe.op_flags & !7 != 0 {
                    return Err(EINVAL);
                }
                let m = |p: &Pending| {
                    any || if by_fd {
                        p.sqe.fd == fd
                    } else {
                        p.sqe.user_data == sqe.addr
                    }
                };
                if all || any {
                    let mut n = 0;
                    while self.cancel(m).is_ok() {
                        n += 1;
                    }
                    done(Ok(n))
                } else {
                    done(self.cancel(m))
                }
            }
            OP_LINK_TIMEOUT => {
                // Reached only when not linked behind a request.
                Err(EINVAL)
            }
            _ => Err(EINVAL),
        }
    }

    /// Remove the first pending request matching, completing it with
    /// -ECANCELED (and its chain).
    fn cancel(&self, mut m: impl FnMut(&Pending) -> bool) -> KResult<u64> {
        let mut i = self.inner.lock();
        let k = i.pending.iter().position(&mut m).ok_or(ENOENT)?;
        let p = i.pending.remove(k);
        let res = -ECANCELED.0;
        i.later.push((p.sqe.user_data, res));
        for s in p.chain {
            i.later.push((s.user_data, res));
        }
        Ok(0)
    }

    fn files_update(&self, i: &mut Inner, off: u32, fds: u64, n: u32) -> KResult<u64> {
        let table = i.files.as_mut().ok_or(ENXIO)?;
        let mut done = 0;
        for k in 0..n {
            let slot = (off + k) as usize;
            if slot >= table.len() {
                return if done > 0 { Ok(done) } else { Err(EINVAL) };
            }
            let fd: i32 = uaccess::read(fds + k as u64 * 4)?;
            table[slot] = match fd {
                -1 => None,
                fd => Some(sfs::file(fd)?),
            };
            done += 1;
        }
        Ok(done)
    }

    /// Complete `sqe` with `res`, then continue its chain: a failed link
    /// (or short read/write) cancels the rest unless hard-linked.
    fn finish(
        &self,
        sqe: Sqe,
        res: i32,
        mut chain: VecDeque<Sqe>,
        deferred: &mut VecDeque<VecDeque<Sqe>>,
        link_timeout: Option<u64>,
    ) {
        {
            let mut i = self.inner.lock();
            if !(res >= 0 && sqe.flags & SQE_CQE_SKIP_SUCCESS != 0) {
                self.post(&mut i, sqe.user_data, res, 0);
            }
            // Its link timeout, armed or not, is cancelled.
            let armed = i.pending.iter().position(|p| {
                p.chain
                    .front()
                    .is_some_and(|t| t.opcode == 0xff && t.user_data == sqe.user_data)
            });
            let lt = match armed {
                Some(k) => Some(i.pending.remove(k).sqe.user_data),
                None => link_timeout,
            };
            if let Some(u) = lt {
                self.post(&mut i, u, -ECANCELED.0, 0);
            }
            let broken = res < 0 && sqe.flags & SQE_IO_HARDLINK == 0;
            if broken {
                let c = -ECANCELED.0;
                for s in chain.drain(..) {
                    self.post(&mut i, s.user_data, c, 0);
                }
            }
        }
        if !chain.is_empty() {
            self.run_chain(chain, deferred, true);
        }
    }

    /// Run a chain until it finishes, is deferred (io-wq class), or waits.
    fn run_chain(
        &self,
        mut chain: VecDeque<Sqe>,
        deferred: &mut VecDeque<VecDeque<Sqe>>,
        now: bool,
    ) {
        let Some(sqe) = chain.pop_front() else {
            return;
        };
        if !now {
            // io_prep: errors found preparing the request fail it inline.
            match self.prep(&sqe) {
                Err(e) => {
                    let lt = match chain.front() {
                        Some(t) if t.opcode == OP_LINK_TIMEOUT => {
                            chain.pop_front().map(|t| t.user_data)
                        }
                        _ => None,
                    };
                    self.finish(sqe, -e.0, chain, deferred, lt);
                    return;
                }
                Ok(punt) if punt || sqe.flags & SQE_ASYNC != 0 => {
                    chain.push_front(sqe);
                    deferred.push_back(chain);
                    return;
                }
                Ok(_) => {}
            }
        }
        // A LINK_TIMEOUT right behind this request bounds its wait.
        let link_timeout = match chain.front() {
            Some(t) if t.opcode == OP_LINK_TIMEOUT => chain.pop_front(),
            _ => None,
        };
        match self.issue(&sqe) {
            Outcome::Done(r) => {
                self.finish(sqe, r, chain, deferred, link_timeout.map(|t| t.user_data))
            }
            Outcome::Later(w) => {
                let mut i = self.inner.lock();
                if let Some(t) = link_timeout {
                    match read_timespec(t.addr) {
                        Ok(ns) => i.pending.push(Pending {
                            sqe: t,
                            wait: Wait::Timeout(
                                Some(crate::arch::time::monotonic_ns().saturating_add(ns)),
                                None,
                            ),
                            chain: VecDeque::from([Sqe {
                                opcode: 0xff,
                                user_data: sqe.user_data,
                                ..Sqe::default()
                            }]),
                        }),
                        Err(e) => self.post(&mut i, t.user_data, -e.0, 0),
                    }
                }
                i.pending.push(Pending {
                    sqe,
                    wait: w,
                    chain,
                });
            }
        }
    }

    /// Whether a waiting request may proceed, or a timeout is due, for
    /// task work: multishot polls re-fire only in io_uring_enter and ring
    /// polls (the poll generation is global: any wakeup, e.g. a write to
    /// the console, would re-fire them on every return to user mode).
    fn ready(&self) -> bool {
        let now = crate::arch::time::monotonic_ns();
        let i = self.inner.lock();
        i.pending.iter().any(|p| match &p.wait {
            Wait::Ready(f, ev) | Wait::Poll(f, ev, false, _) => {
                f.node.poll() & (ev | POLLERR | POLLHUP) != 0
            }
            Wait::Poll(_, _, true, _) => false,
            Wait::Timeout(Some(d), _) => *d <= now,
            Wait::Timeout(None, _) => false,
        })
    }

    /// Retry waiting requests that may now proceed; expire timeouts.
    fn progress(&self) {
        self.run_pending(false)
    }

    /// `task_work`: as task work (no multishot re-fires, see `ready`).
    fn run_pending(&self, task_work: bool) {
        if crate::task::current().process.pid != self.owner {
            return;
        }
        let now = crate::arch::time::monotonic_ns();
        let generation = crate::task::wait::poll_generation();
        let mut deferred = VecDeque::new();
        loop {
            // Take one ready request out, run it unlocked.
            let next = {
                let mut i = self.inner.lock();
                self.flush_overflow(&mut i);
                let k = i.pending.iter().position(|p| match &p.wait {
                    Wait::Ready(f, ev) => f.node.poll() & (ev | POLLERR | POLLHUP) != 0,
                    Wait::Poll(f, ev, multi, g) => {
                        f.node.poll() & (ev | POLLERR | POLLHUP) != 0
                            && (!multi || (!task_work && *g != generation))
                    }
                    Wait::Timeout(Some(d), _) => *d <= now,
                    Wait::Timeout(None, _) => false,
                });
                match k {
                    Some(k) => i.pending.remove(k),
                    None => break,
                }
            };
            match next.wait {
                Wait::Ready(..) => {
                    let mut chain = next.chain;
                    chain.push_front(next.sqe);
                    self.run_chain(chain, &mut deferred, true);
                }
                Wait::Poll(f, ev, multi, _) => {
                    let m = f.node.poll() & (ev | POLLERR | POLLHUP);
                    if multi {
                        let mut i = self.inner.lock();
                        self.post(&mut i, next.sqe.user_data, m as i32, CQE_F_MORE);
                        i.pending.push(Pending {
                            sqe: next.sqe,
                            wait: Wait::Poll(f, ev, true, generation),
                            chain: next.chain,
                        });
                    } else {
                        self.finish(next.sqe, m as i32, next.chain, &mut deferred, None);
                    }
                }
                Wait::Timeout(..) => {
                    let etime = -ETIME.0;
                    // A link timeout cancels the request it guards.
                    if let Some(t) = next.chain.front()
                        && t.opcode == 0xff
                    {
                        let mut i = self.inner.lock();
                        let target = t.user_data;
                        self.post(&mut i, next.sqe.user_data, etime, 0);
                        if let Some(k) = i.pending.iter().position(|p| p.sqe.user_data == target) {
                            let p = i.pending.remove(k);
                            let c = -ECANCELED.0;
                            self.post(&mut i, p.sqe.user_data, c, 0);
                            for s in p.chain {
                                self.post(&mut i, s.user_data, c, 0);
                            }
                        }
                    } else {
                        self.finish(next.sqe, etime, next.chain, &mut deferred, None);
                    }
                }
            }
        }
        while let Some(c) = deferred.pop_front() {
            self.run_chain(c, &mut deferred, true);
        }
        self.post_later(&mut self.inner.lock());
        self.commit();
    }

    fn next_deadline(&self) -> Option<u64> {
        self.inner
            .lock()
            .pending
            .iter()
            .filter_map(|p| match p.wait {
                Wait::Timeout(d, _) => d,
                _ => None,
            })
            .min()
    }

    /// Consume up to `n` SQEs from the SQ ring.
    fn submit(&self, n: u32) -> KResult<u32> {
        let mut submitted = 0;
        let mut deferred: VecDeque<VecDeque<Sqe>> = VecDeque::new();
        let mut chain: VecDeque<Sqe> = VecDeque::new();
        while submitted < n {
            let (head, tail) = {
                let i = self.inner.lock();
                (i.sq_head, self.r32(R_SQ_TAIL))
            };
            if head == tail {
                break;
            }
            fence(Ordering::Acquire);
            let mask = self.sq_entries - 1;
            let idx = if self.flags & SETUP_NO_SQARRAY != 0 {
                head & mask
            } else {
                self.r32(self.array_off + (head & mask) as u64 * 4)
            };
            {
                let mut i = self.inner.lock();
                i.sq_head = head.wrapping_add(1);
                self.w32(R_SQ_HEAD, i.sq_head);
            }
            if idx >= self.sq_entries {
                let d = self.r32(R_SQ_DROPPED);
                self.w32(R_SQ_DROPPED, d.wrapping_add(1));
                continue;
            }
            let mut b = [0u8; 64];
            let src = ptr(&self.sqes, idx as u64 * 64);
            unsafe { core::ptr::copy_nonoverlapping(src, b.as_mut_ptr(), 64) };
            let sqe = Sqe::parse(&b);
            submitted += 1;
            // io_init_req: a bad request fails at submission, ending it
            // (unless IORING_SETUP_SUBMIT_ALL).
            let bad = sqe.opcode >= OP_LAST
                || !SUPPORTED.contains(&sqe.opcode)
                || sqe.flags & 0x80 != 0
                || sqe.flags & SQE_BUFFER_SELECT != 0
                || sqe.personality != 0;
            if bad {
                let mut i = self.inner.lock();
                let res = -EINVAL.0;
                self.post(&mut i, sqe.user_data, res, 0);
                for s in chain.drain(..) {
                    self.post(&mut i, s.user_data, -ECANCELED.0, 0);
                }
                if self.flags & SETUP_SUBMIT_ALL == 0 {
                    break;
                }
                continue;
            }
            let _ = SQE_IO_DRAIN;
            chain.push_back(sqe);
            if !sqe.linked() {
                let c = core::mem::take(&mut chain);
                self.run_chain(c, &mut deferred, false);
            }
        }
        // A chain still open at the end of the batch runs as it is.
        if !chain.is_empty() {
            self.run_chain(chain, &mut deferred, false);
        }
        // Task work: what the batch cancelled.
        self.post_later(&mut self.inner.lock());
        while let Some(c) = deferred.pop_front() {
            self.run_chain(c, &mut deferred, true);
        }
        Ok(submitted)
    }
}

impl Node for Ring {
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
    fn read_at(&self, _off: u64, _buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn poll(&self) -> u16 {
        self.progress();
        let i = self.inner.lock();
        let mut m = 0;
        if self.cq_ready(&i) > 0 {
            m |= POLLIN | crate::fs::POLLRDNORM;
        }
        if i.sq_head.wrapping_add(self.sq_entries) != self.r32(R_SQ_TAIL) {
            m |= POLLOUT | crate::fs::POLLWRNORM;
        }
        m
    }
    fn mmap_check(&self, off: u64, _len: u64) -> KResult<()> {
        match off & OFF_MASK {
            OFF_SQ_RING | OFF_CQ_RING | OFF_SQES => Ok(()),
            _ => Err(EINVAL),
        }
    }
    fn get_page(&self, idx: u64) -> KResult<u64> {
        let off = idx * PAGE;
        let within = (off & !OFF_MASK) / PAGE;
        let frames = match off & OFF_MASK {
            OFF_SQ_RING | OFF_CQ_RING => &self.rings,
            OFF_SQES => &self.sqes,
            _ => return Err(EINVAL),
        };
        frames.get(within as usize).copied().ok_or(EINVAL)
    }
    fn fdinfo(&self) -> alloc::string::String {
        let i = self.inner.lock();
        alloc::format!(
            "SqMask:\t0x{:x}\nSqHead:\t{}\nSqTail:\t{}\nCachedSqHead:\t{}\nCqMask:\t0x{:x}\nCqHead:\t{}\nCqTail:\t{}\nCachedCqTail:\t{}\nSQEs:\t{}\nCQEs:\t{}\n",
            self.sq_entries - 1,
            self.r32(R_SQ_HEAD),
            self.r32(R_SQ_TAIL),
            i.sq_head,
            self.cq_entries - 1,
            self.r32(R_CQ_HEAD),
            self.r32(R_CQ_TAIL),
            i.cq_tail,
            self.r32(R_SQ_TAIL).wrapping_sub(i.sq_head),
            self.cq_ready(&i),
        )
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn alloc_frames(n: u64) -> KResult<Vec<u64>> {
    let mut v = Vec::new();
    for _ in 0..n {
        match frame::alloc() {
            Some(f) => v.push(f),
            None => {
                for f in v {
                    frame::decref(f);
                }
                return Err(ENOMEM);
            }
        }
    }
    Ok(v)
}

/// io_uring_setup(2).
pub fn sys_io_uring_setup(entries: u32, params: u64) -> KResult<u64> {
    let mut p = [0u8; 120];
    uaccess::read_bytes(params, &mut p)?;
    let u32_ = |o: usize| u32::from_le_bytes(p[o..o + 4].try_into().unwrap());
    let flags = u32_(8);
    if p[28..40].iter().any(|&b| b != 0) {
        return Err(EINVAL);
    }
    if flags & !SETUP_KNOWN != 0 {
        return Err(EINVAL);
    }
    if flags & !SETUP_SUPPORTED != 0 {
        return Err(EINVAL);
    }
    if flags & SETUP_TASKRUN_FLAG != 0 && flags & (SETUP_COOP_TASKRUN | SETUP_DEFER_TASKRUN) == 0 {
        return Err(EINVAL);
    }
    if flags & SETUP_DEFER_TASKRUN != 0 && flags & SETUP_SINGLE_ISSUER == 0 {
        return Err(EINVAL);
    }
    if entries == 0 {
        return Err(EINVAL);
    }
    let entries = if entries > MAX_ENTRIES {
        if flags & SETUP_CLAMP == 0 {
            return Err(EINVAL);
        }
        MAX_ENTRIES
    } else {
        entries
    };
    let sq = entries.next_power_of_two();
    let cq = if flags & SETUP_CQSIZE != 0 {
        let c = u32_(4);
        if c == 0 {
            return Err(EINVAL);
        }
        let c = if c > MAX_CQ_ENTRIES {
            if flags & SETUP_CLAMP == 0 {
                return Err(EINVAL);
            }
            MAX_CQ_ENTRIES
        } else {
            c
        };
        let c = c.next_power_of_two();
        if c < sq {
            return Err(EINVAL);
        }
        c
    } else {
        2 * sq
    };
    let cqes_end = R_CQES + cq as u64 * 16;
    let array_off = if flags & SETUP_NO_SQARRAY != 0 {
        0
    } else {
        cqes_end.next_multiple_of(64)
    };
    let ring_size = if flags & SETUP_NO_SQARRAY != 0 {
        cqes_end
    } else {
        array_off + sq as u64 * 4
    };
    let rings = alloc_frames(ring_size.div_ceil(PAGE))?;
    let sqes = match alloc_frames((sq as u64 * 64).div_ceil(PAGE)) {
        Ok(s) => s,
        Err(e) => {
            for f in rings {
                frame::decref(f);
            }
            return Err(e);
        }
    };
    let ring = Arc::new(Ring {
        rings,
        sqes,
        sq_entries: sq,
        cq_entries: cq,
        flags,
        array_off,
        owner: crate::task::current().process.pid,
        submitter: AtomicU32::new(crate::task::current().tid),
        inner: SpinLock::new(Inner {
            sq_head: 0,
            cq_tail: 0,
            cq_seq: 0,
            overflow: VecDeque::new(),
            pending: Vec::new(),
            bufs: Vec::new(),
            files: None,
            eventfd: None,
            efd_due: false,
            later: Vec::new(),
            disabled: flags & SETUP_R_DISABLED != 0,
        }),
        wq: WaitQueue::new(),
        ino: crate::fs::procfs_ino(),
    });
    {
        let mut all = RINGS.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&ring));
        NRINGS.fetch_add(1, Ordering::Relaxed);
    }
    ring.w32(R_SQ_MASK, sq - 1);
    ring.w32(R_CQ_MASK, cq - 1);
    ring.w32(R_SQ_ENTRIES, sq);
    ring.w32(R_CQ_ENTRIES, cq);
    // The parameters back: sizes, features, ring offsets.
    let put = |p: &mut [u8; 120], o: usize, v: u32| p[o..o + 4].copy_from_slice(&v.to_le_bytes());
    put(&mut p, 0, sq);
    put(&mut p, 4, cq);
    put(&mut p, 20, FEATURES);
    let sq_off = [
        R_SQ_HEAD,
        R_SQ_TAIL,
        R_SQ_MASK,
        R_SQ_ENTRIES,
        R_SQ_FLAGS,
        R_SQ_DROPPED,
        array_off,
    ];
    for (k, v) in sq_off.iter().enumerate() {
        put(&mut p, 40 + k * 4, *v as u32);
    }
    p[68..80].fill(0);
    let cq_off = [
        R_CQ_HEAD,
        R_CQ_TAIL,
        R_CQ_MASK,
        R_CQ_ENTRIES,
        R_CQ_OVERFLOW,
        R_CQES,
        R_CQ_FLAGS,
    ];
    for (k, v) in cq_off.iter().enumerate() {
        put(&mut p, 80 + k * 4, *v as u32);
    }
    p[108..120].fill(0);
    uaccess::write_bytes(params, &p)?;
    sfs::install_fd(
        File::new(ring, crate::fd::O_RDWR, "anon_inode:[io_uring]".into()),
        true,
    )
}

fn ring_of(fd: i32) -> KResult<(Arc<File>, ())> {
    let f = sfs::file(fd)?;
    if f.node.as_any().downcast_ref::<Ring>().is_none() {
        return Err(EOPNOTSUPP);
    }
    Ok((f, ()))
}

/// io_uring_enter(2).
pub fn sys_io_uring_enter(
    fd: i32,
    to_submit: u32,
    min_complete: u32,
    flags: u32,
    arg: u64,
    argsz: u64,
) -> KResult<u64> {
    if flags & !ENTER_KNOWN != 0 {
        return Err(EINVAL);
    }
    let (f, ()) = ring_of(fd)?;
    let ring = f.node.as_any().downcast_ref::<Ring>().unwrap();
    if ring.inner.lock().disabled {
        return Err(EBADFD);
    }
    // EXT_ARG: struct io_uring_getevents_arg (sigmask, its size, a
    // timeout); else the argument is the signal mask.
    let (sigmask, timeout) = if flags & ENTER_EXT_ARG != 0 {
        if argsz != 24 {
            return Err(EINVAL);
        }
        if arg == 0 {
            (0, None)
        } else {
            let [mask, sz_wait, ts]: [u64; 3] = uaccess::read(arg)?;
            if mask != 0 && sz_wait as u32 != 8 {
                return Err(EINVAL);
            }
            let ts = if ts != 0 {
                Some(read_timespec(ts)?)
            } else {
                None
            };
            (mask, ts)
        }
    } else {
        if arg != 0 && argsz != 8 {
            return Err(EINVAL);
        }
        (arg, None)
    };
    let submitted = if to_submit > 0 {
        ring.submitter
            .store(crate::task::current().tid, Ordering::Relaxed);
        ring.submit(to_submit)?
    } else {
        0
    };
    if flags & ENTER_GETEVENTS == 0 || min_complete == 0 {
        ring.progress();
        ring.commit();
        return Ok(submitted as u64);
    }
    let now = crate::arch::time::monotonic_ns();
    let user_deadline = timeout.map(|t| {
        if flags & ENTER_ABS_TIMER != 0 {
            t
        } else {
            now.saturating_add(t)
        }
    });
    let want = min_complete.min(ring.cq_entries);
    // Its own wait runs the work (Linux io_cqring_wait checks only real
    // signals).
    let me = crate::task::current();
    let was = me.in_uring.swap(true, Ordering::Relaxed);
    let r = sfs::with_sigmask(sigmask, || {
        loop {
            let deadline = match (user_deadline, ring.next_deadline()) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let r = wait_event(&[&ring.wq, &POLL_WAIT], deadline, true, || {
                ring.progress();
                let i = ring.inner.lock();
                let ready = ring.cq_ready(&i) + i.overflow.len() as u32;
                if ready >= want {
                    return Some(Ok(()));
                }
                let t = crate::arch::time::monotonic_ns();
                if user_deadline.is_some_and(|d| d <= t) {
                    return Some(Err(ETIME));
                }
                if deadline.is_some_and(|d| d <= t) {
                    // A ring timeout is due: progress fires it next round.
                    return Some(Err(EAGAIN));
                }
                None
            });
            match r {
                Ok(Ok(())) => return Ok(0),
                Ok(Err(EAGAIN)) | Err(WaitError::TimedOut) => continue,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(EINTR),
            }
        }
    });
    me.in_uring.store(was, Ordering::Relaxed);
    ring.commit();
    match r {
        Ok(_) => Ok(submitted as u64),
        Err(_) if submitted > 0 => Ok(submitted as u64),
        Err(e) => Err(e),
    }
}

// Register opcodes.
const REG_BUFFERS: u32 = 0;
const UNREG_BUFFERS: u32 = 1;
const REG_FILES: u32 = 2;
const UNREG_FILES: u32 = 3;
const REG_EVENTFD: u32 = 4;
const UNREG_EVENTFD: u32 = 5;
const REG_FILES_UPDATE: u32 = 6;
const REG_EVENTFD_ASYNC: u32 = 7;
const REG_PROBE: u32 = 8;
const REG_ENABLE_RINGS: u32 = 12;

/// io_uring_register(2).
pub fn sys_io_uring_register(fd: i32, op: u32, arg: u64, nr: u32) -> KResult<u64> {
    // Linux checks the opcode (without IORING_REGISTER_USE_REGISTERED_RING)
    // against IORING_REGISTER_LAST (38) first. fd -1 takes only the
    // "blind" opcodes, none of which Lynux has.
    if op & !(1 << 31) >= 38 || fd == -1 {
        return Err(EINVAL);
    }
    let (f, ()) = ring_of(fd)?;
    let ring = f.node.as_any().downcast_ref::<Ring>().unwrap();
    let mut i = ring.inner.lock();
    match op {
        REG_BUFFERS => {
            if !i.bufs.is_empty() {
                return Err(EBUSY);
            }
            if nr == 0 || nr > 16384 {
                return Err(EINVAL);
            }
            let v = sfs::iovecs_any(arg, nr as u64)?;
            if v.iter().any(|&(b, l)| b == 0 || l == 0 || l > 1 << 30) {
                return Err(EFAULT);
            }
            i.bufs = v;
            Ok(0)
        }
        UNREG_BUFFERS => {
            if i.bufs.is_empty() {
                return Err(ENXIO);
            }
            i.bufs.clear();
            Ok(0)
        }
        REG_FILES => {
            if i.files.is_some() {
                return Err(EBUSY);
            }
            if nr == 0 {
                return Err(EINVAL);
            }
            if nr > 1 << 20 {
                return Err(EMFILE);
            }
            let mut t = Vec::with_capacity(nr as usize);
            for k in 0..nr {
                let fd: i32 = if arg == 0 {
                    -1
                } else {
                    uaccess::read(arg + k as u64 * 4)?
                };
                t.push(match fd {
                    -1 => None,
                    fd => {
                        let f = sfs::file(fd)?;
                        if f.node.as_any().downcast_ref::<Ring>().is_some() {
                            return Err(EBADF);
                        }
                        Some(f)
                    }
                });
            }
            i.files = Some(t);
            Ok(0)
        }
        UNREG_FILES => {
            if i.files.take().is_none() {
                return Err(ENXIO);
            }
            Ok(0)
        }
        REG_FILES_UPDATE => {
            let [off, fds]: [u64; 2] = uaccess::read(arg)?;
            if off >> 32 != 0 {
                return Err(EINVAL);
            }
            ring.files_update(&mut i, off as u32, fds, nr)
        }
        REG_EVENTFD | REG_EVENTFD_ASYNC => {
            if nr != 1 {
                return Err(EINVAL);
            }
            if i.eventfd.is_some() {
                return Err(EBUSY);
            }
            let efd: i32 = uaccess::read(arg)?;
            let e = sfs::file(efd)?;
            if e.node
                .as_any()
                .downcast_ref::<crate::eventfd::EventFd>()
                .is_none()
            {
                return Err(EINVAL);
            }
            i.eventfd = Some((e, op == REG_EVENTFD_ASYNC));
            Ok(0)
        }
        UNREG_EVENTFD => {
            if i.eventfd.take().is_none() {
                return Err(ENXIO);
            }
            Ok(0)
        }
        REG_PROBE => {
            let nr = nr.min(OP_LAST as u32);
            let len = 16 + nr as usize * 8;
            let mut b = alloc::vec![0u8; len];
            uaccess::read_bytes(arg, &mut b)?;
            if b.iter().any(|&x| x != 0) {
                return Err(EINVAL);
            }
            b[0] = OP_LAST - 1;
            b[1] = nr as u8;
            for op in 0..nr as usize {
                b[16 + op * 8] = op as u8;
                if SUPPORTED.contains(&(op as u8)) {
                    b[16 + op * 8 + 2] = 1; // IO_URING_OP_SUPPORTED
                }
            }
            uaccess::write_bytes(arg, &b)?;
            Ok(0)
        }
        REG_ENABLE_RINGS => {
            if !i.disabled {
                return Err(EBADFD);
            }
            i.disabled = false;
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}
