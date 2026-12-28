//! io_uring: io_uring_setup, io_uring_enter, io_uring_register.
//!
//! The SQ/CQ rings and the SQE array are kernel frames the process maps
//! (IORING_OFF_SQ_RING/CQ_RING share one region, IORING_FEAT_SINGLE_MMAP).
//! Submission runs each request in the submitter's context: inline when it
//! can complete now, after the inline ones for requests Linux always hands
//! to io-wq (fsync, statx, ...), and as pending when a stream isn't ready
//! (retried on poll wakeups while the owner waits in io_uring_enter or
//! polls the ring). Links, timeouts, polls, cancellation, registered files
//! and buffers, provided buffers (legacy groups and buffer rings), eventfd
//! notification and the probe are supported.
use crate::errno::*;
use crate::fd::{File, O_CLOEXEC, O_PATH};
use crate::fs::{MappedPages, Node, POLLERR, POLLHUP, POLLIN, POLLOUT, Stat};
use crate::mm::frame;
use crate::sync::SpinLock;
use crate::syscall::fs as sfs;
use crate::syscall::futex;
use crate::syscall::net;
use crate::syscall::proc::{ChildWait, tell_waitid};
use crate::task::wait::{POLL_WAIT, WaitError, WaitQueue, poll_wake, wait_event};
use crate::uaccess;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering, fence};

const PAGE: u64 = 4096;
const MAX_ENTRIES: u32 = 32768;
const MAX_CQ_ENTRIES: u32 = 2 * MAX_ENTRIES;

const OFF_SQ_RING: u64 = 0;
const OFF_CQ_RING: u64 = 0x800_0000;
const OFF_SQES: u64 = 0x1000_0000;
const OFF_PBUF_RING: u64 = 0x8000_0000;
const OFF_PBUF_SHIFT: u32 = 16;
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

const CQE_F_BUFFER: u32 = 1;
const CQE_F_MORE: u32 = 2;
/// Expiring doesn't fail what is linked behind.
const TIMEOUT_ETIME_SUCCESS: u32 = 1 << 5;
/// Again and again: `off` times, or for ever with 0.
const TIMEOUT_MULTISHOT: u32 = 1 << 6;
// Of TIMEOUT_REMOVE.
const TIMEOUT_UPDATE: u32 = 1 << 1;
const LINK_TIMEOUT_UPDATE: u32 = 1 << 4;
const TIMEOUT_UPDATES: u32 = TIMEOUT_UPDATE | LINK_TIMEOUT_UPDATE;
const CQE_F_SOCK_NONEMPTY: u32 = 4;
const CQE_F_BUF_MORE: u32 = 16;

// sqe->ioprio of socket requests.
const RECVSEND_POLL_FIRST: u16 = 1;
const RECV_MULTISHOT: u16 = 2;
/// Several buffers at once.
const RECVSEND_BUNDLE: u16 = 16;
/// The most of them (PEEK_MAX_IMPORT).
const BUNDLE_MAX: usize = 256;
const ACCEPT_MULTISHOT: u16 = 1;
const ACCEPT_DONTWAIT: u16 = 2;
const ACCEPT_POLL_FIRST: u16 = 4;

const MSG_DONTWAIT: u32 = 0x40;
const MSG_WAITALL: u32 = 0x100;
const MSG_NOSIGNAL: u32 = 0x4000;

/// MAX_BIDS_PER_BGID.
const MAX_BIDS: u64 = 1 << 16;
const SQ_TASKRUN: u32 = 1 << 2;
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
// IORING_ASYNC_CANCEL_*
const CANCEL_ALL: u32 = 1;
const CANCEL_FD: u32 = 2;
const CANCEL_ANY: u32 = 4;
const CANCEL_FD_FIXED: u32 = 8;
const CANCEL_USERDATA: u32 = 16;
const CANCEL_OP: u32 = 32;
const CANCEL_FLAGS: u32 = 63;
const REG_SYNC_CANCEL: u32 = 24;
const REG_FILE_ALLOC_RANGE: u32 = 25;
const OP_WAITID: u8 = 50;
const OP_FUTEX_WAIT: u8 = 51;
const OP_FUTEX_WAKE: u8 = 52;
const OP_FUTEX_WAITV: u8 = 53;
const OP_FIXED_FD_INSTALL: u8 = 54;
const OP_EPOLL_WAIT: u8 = 59;
/// IORING_FILE_INDEX_ALLOC: any free slot.
const ANY_SLOT: u32 = u32::MAX;
const MSG_RING_CQE_SKIP: u32 = 1;
const MSG_RING_FLAGS_PASS: u32 = 2;
/// SPLICE_F_FD_IN_FIXED: the input is a registered file.
const SPLICE_IN_FIXED: u32 = 1 << 31;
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
const OP_PROVIDE_BUFFERS: u8 = 31;
const OP_REMOVE_BUFFERS: u8 = 32;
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
const OP_READ_MULTISHOT: u8 = 49;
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
    OP_PROVIDE_BUFFERS,
    OP_REMOVE_BUFFERS,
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
    OP_READ_MULTISHOT,
    OP_FTRUNCATE,
    OP_BIND,
    OP_LISTEN,
    OP_PIPE,
    OP_FIXED_FD_INSTALL,
    OP_WAITID,
    OP_FUTEX_WAIT,
    OP_FUTEX_WAKE,
    OP_FUTEX_WAITV,
    OP_EPOLL_WAIT,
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

/// Others that may sleep: Linux hands them to a worker then.
fn may_sleep(op: u8) -> bool {
    matches!(op, OP_OPENAT | OP_OPENAT2 | OP_CONNECT | OP_SPLICE | OP_TEE)
}

/// `Sqe::ours` of a chain.
fn ours(c: &VecDeque<Sqe>) -> bool {
    c.front().is_none_or(|s| s.ours())
}

#[derive(Clone, Default)]
struct Sqe {
    opcode: u8,
    flags: u8,
    ioprio: u16,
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
    /// Not of the sqe: what a MSG_WAITALL request got done so far.
    done: u32,
    /// A bundle being sent.
    sending: Option<Sending>,
    /// It waited for its file.
    waited: bool,
    /// What its pointers named when it was submitted.
    kept: Option<Arc<uaccess::Kept>>,
    /// Which request it is; user data may be used again.
    uid: u64,
    /// Who submitted it: only that process may run it (`own`).
    by: Weak<crate::task::Process>,
    tid: u32,
    /// They ended (`exit`), or are about to execute a program (`exec`).
    gone: bool,
    leaving: bool,
}

impl Sqe {
    /// Submitted by the caller's process. Another's would run with the
    /// wrong descriptors, memory and credentials.
    fn own(&self) -> bool {
        is_me(&self.by)
    }
    /// What is linked behind runs also when it is cancelled. On Linux a
    /// futex wait doesn't fail then.
    fn goes_on(&self) -> bool {
        self.flags & SQE_IO_HARDLINK != 0 || matches!(self.opcode, OP_FUTEX_WAIT | OP_FUTEX_WAITV)
    }
    /// Whether the caller may finish it: if it is gone, nothing is run.
    fn ours(&self) -> bool {
        self.gone || self.own()
    }
    /// Copy what Linux does at submission (IORING_FEAT_SUBMIT_STABLE);
    /// the memory may be used for something else after that.
    fn prepare(&mut self) -> KResult<()> {
        const PATH_MAX: usize = 4096;
        let mut k = uaccess::Kept::default();
        let path = |k: &mut uaccess::Kept, a: u64, null: bool| match a {
            0 if null => Ok(()), // AT_EMPTY_PATH
            _ => k.keep_str(a, PATH_MAX),
        };
        // Bad lengths are left for the operation to refuse.
        let addr = |k: &mut uaccess::Kept, a: u64, len: u64| match len {
            1..=128 => k.keep(a, len as usize),
            _ => Ok(()),
        };
        match self.opcode {
            OP_READV | OP_WRITEV if self.len <= 1024 => {
                k.keep(self.addr, self.len as usize * 16)?;
                if !self.select() {
                    k.read(|| sfs::iovecs(self.addr, self.len as u64))?;
                }
            }
            OP_SENDMSG | OP_RECVMSG => {
                k.keep(self.addr, 56)?;
                let [name, namelen, iov, cnt]: [u64; 4] = k.read(|| uaccess::read(self.addr))?;
                if cnt > 1024 {
                    return Err(EMSGSIZE);
                }
                k.keep(iov, cnt as usize * 16)?;
                if !self.select() {
                    k.read(|| sfs::iovecs(iov, cnt))?;
                }
                if self.opcode == OP_SENDMSG && name != 0 {
                    addr(&mut k, name, (namelen as u32).min(128) as u64)?;
                }
            }
            OP_CONNECT | OP_BIND => {
                if self.len != 0 || self.op_flags != 0 || self.file_index != 0 {
                    return Err(EINVAL);
                }
                addr(&mut k, self.addr, self.off)?;
            }
            OP_SEND if self.off != 0 => addr(&mut k, self.off, self.file_index as u16 as u64)?,
            OP_OPENAT | OP_UNLINKAT | OP_MKDIRAT => path(&mut k, self.addr, false)?,
            OP_STATX => path(&mut k, self.addr, true)?,
            OP_OPENAT2 => {
                path(&mut k, self.addr, false)?;
                k.keep(self.off, (self.len as usize).min(PATH_MAX))?;
                let flags = k.read(|| uaccess::read::<u64>(self.off));
                if self.file_index != 0 && flags.is_ok_and(|f| f & O_CLOEXEC as u64 != 0) {
                    return Err(EINVAL);
                }
            }
            OP_RENAMEAT | OP_SYMLINKAT => {
                path(&mut k, self.addr, false)?;
                path(&mut k, self.off, false)?;
            }
            OP_LINKAT => {
                path(&mut k, self.addr, true)?;
                path(&mut k, self.off, false)?;
            }
            OP_GETXATTR | OP_SETXATTR | OP_FGETXATTR | OP_FSETXATTR => {
                match k.keep_str(self.addr, 256) {
                    Err(ENAMETOOLONG) => {} // told as ERANGE
                    r => r?,
                }
                if matches!(self.opcode, OP_SETXATTR | OP_FSETXATTR) && self.len <= 65536 {
                    k.keep(self.off, self.len as usize)?;
                }
                if matches!(self.opcode, OP_GETXATTR | OP_SETXATTR) {
                    path(&mut k, self.addr3, false)?;
                }
            }
            // Not EPOLL_CTL_DEL.
            OP_EPOLL_CTL if self.len != 2 => k.keep(self.addr, 12)?,
            OP_TIMEOUT | OP_LINK_TIMEOUT => {
                k.keep(self.addr, 16)?;
                k.read(|| read_timespec(self.addr))?;
            }
            OP_TIMEOUT_REMOVE if self.op_flags & TIMEOUT_UPDATES != 0 => {
                k.keep(self.off, 16)?;
                k.read(|| read_timespec(self.off))?;
            }
            OP_FUTEX_WAITV => {
                k.keep(self.addr, self.len as usize * 24)?;
                k.read(|| futex::check_waitv(self.addr, self.len))?;
            }
            _ => {}
        }
        if !k.is_empty() {
            self.kept = Some(Arc::new(k));
        }
        static UID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
        self.uid = UID.fetch_add(1, Ordering::Relaxed);
        self.tid = crate::task::current().tid();
        self.by = Arc::downgrade(&crate::task::current().process);
        Ok(())
    }

    /// Run `f` with reads of the user's memory getting what was kept.
    fn stable<T>(&self, f: impl FnOnce() -> T) -> T {
        let slot = &crate::task::current().kept;
        let old = slot.set(self.kept.clone());
        let r = f();
        slot.set(old);
        r
    }

    /// The bytes a SENDMSG or RECVMSG is for.
    fn msg_len(&self) -> u32 {
        let sum = || -> KResult<u64> {
            let [iov, cnt]: [u64; 2] = uaccess::read(self.addr + 16)?;
            Ok(sfs::iovecs(iov, cnt)?.iter().map(|x| x.1).sum())
        };
        self.stable(sum).unwrap_or(0) as u32
    }

    /// This one for what is left after `skip` bytes, at most `max`.
    fn rest(&self, skip: u32, max: u64) -> Sqe {
        let mut s = self.clone();
        let mut cut = || {
            let k = Arc::make_mut(s.kept.as_mut()?);
            let word = |k: &uaccess::Kept, a: u64| {
                let v = k.at(a, 8)?;
                Some(u64::from_le_bytes(v[..8].try_into().unwrap()))
            };
            let (iov, cnt) = (word(k, self.addr + 16)?, word(k, self.addr + 24)?);
            let (mut skip, mut room) = (skip as u64, max);
            for i in 0..cnt {
                let at = iov + i * 16;
                let (b, l) = (word(k, at)?, word(k, at + 8)?);
                let off = skip.min(l);
                let n = (l - off).min(room);
                skip -= off;
                room -= n;
                let v = k.at_mut(at, 16)?;
                v[..8].copy_from_slice(&(b + off).to_le_bytes());
                v[8..16].copy_from_slice(&n.to_le_bytes());
            }
            if self.done > 0 && self.opcode == OP_SENDMSG {
                // Control data went with the first part.
                k.at_mut(self.addr + 32, 16)?[..16].fill(0);
            }
            Some(())
        };
        let _ = cut();
        s
    }

    fn parse(b: &[u8; 64]) -> Sqe {
        let u16_ = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_ = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let u64_ = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        Sqe {
            opcode: b[0],
            flags: b[1],
            ioprio: u16_(2),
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
            kept: None,
            uid: 0,
            by: Weak::new(),
            tid: 0,
            gone: false,
            leaving: false,
            done: 0,
            sending: None,
            waited: false,
        }
    }
    fn linked(&self) -> bool {
        self.flags & (SQE_IO_LINK | SQE_IO_HARDLINK) != 0
    }
    /// Its result when cancelled: what it got done, if anything
    /// (io_sendrecv_fail).
    fn cancelled(&self) -> i32 {
        match self.done {
            0 => -ECANCELED.0,
            n => n as i32,
        }
    }
    fn bundle(&self) -> bool {
        self.select() && self.ioprio & RECVSEND_BUNDLE != 0
    }
    fn select(&self) -> bool {
        self.flags & SQE_BUFFER_SELECT != 0
    }

    /// The checks Linux makes before a request is queued (io_init_req and
    /// the operation's prep); failing one ends the submission batch.
    fn validate(&self) -> KResult<()> {
        if self.opcode >= OP_LAST || !SUPPORTED.contains(&self.opcode) || self.flags & 0x80 != 0 {
            return Err(EINVAL);
        }
        if self.select()
            && !matches!(
                self.opcode,
                OP_READ | OP_READV | OP_READ_MULTISHOT | OP_RECV | OP_RECVMSG | OP_SEND
            )
        {
            return Err(EOPNOTSUPP);
        }
        let prio = match self.opcode {
            OP_READ | OP_WRITE | OP_READV | OP_WRITEV | OP_READ_FIXED | OP_WRITE_FIXED => u16::MAX,
            OP_SENDMSG => RECVSEND_POLL_FIRST,
            OP_SEND => RECVSEND_POLL_FIRST | RECVSEND_BUNDLE,
            OP_RECVMSG => RECVSEND_POLL_FIRST | RECV_MULTISHOT,
            OP_RECV => RECVSEND_POLL_FIRST | RECV_MULTISHOT | RECVSEND_BUNDLE,
            OP_ACCEPT => ACCEPT_MULTISHOT | ACCEPT_DONTWAIT | ACCEPT_POLL_FIRST,
            _ => 0,
        };
        if self.ioprio & !prio != 0 || self.personality != 0 {
            return Err(EINVAL);
        }
        match self.opcode {
            OP_PROVIDE_BUFFERS => {
                if self.op_flags != 0 || self.file_index != 0 {
                    return Err(EINVAL);
                }
                let n = self.fd as u32 as u64;
                if n == 0 || n > MAX_BIDS {
                    return Err(E2BIG);
                }
                let size = n * self.len as u64;
                self.addr.checked_add(size).ok_or(EOVERFLOW)?;
                if !uaccess::access_ok(self.addr, size) {
                    return Err(EFAULT);
                }
                if self.off >= MAX_BIDS {
                    return Err(E2BIG);
                }
                if self.off + n > MAX_BIDS || self.len == 0 {
                    return Err(EINVAL);
                }
            }
            OP_REMOVE_BUFFERS => {
                let n = self.fd as u32 as u64;
                if self.op_flags != 0
                    || self.addr != 0
                    || self.len != 0
                    || self.off != 0
                    || self.file_index != 0
                    || n == 0
                    || n > MAX_BIDS
                {
                    return Err(EINVAL);
                }
            }
            // A table's entry isn't closed by exec.
            OP_OPENAT if self.file_index != 0 && self.op_flags & O_CLOEXEC != 0 => {
                return Err(EINVAL);
            }
            OP_ACCEPT if self.file_index != 0 => {
                let multi = self.ioprio & ACCEPT_MULTISHOT != 0;
                if self.op_flags & O_CLOEXEC != 0 || multi && self.file_index != ANY_SLOT {
                    return Err(EINVAL);
                }
            }
            OP_SOCKET => {
                let cloexec = self.off as u32 & O_CLOEXEC != 0;
                if self.addr != 0 || self.op_flags != 0 || self.file_index != 0 && cloexec {
                    return Err(EINVAL);
                }
            }
            OP_PIPE if self.file_index != 0 && self.op_flags & O_CLOEXEC != 0 => {
                return Err(EINVAL);
            }
            OP_CLOSE => {
                if self.off != 0
                    || self.addr != 0
                    || self.len != 0
                    || self.op_flags != 0
                    || self.buf_index != 0
                {
                    return Err(EINVAL);
                }
                if self.flags & SQE_FIXED_FILE != 0 {
                    return Err(EBADF);
                }
                if self.file_index != 0 && self.fd != 0 {
                    return Err(EINVAL);
                }
            }
            OP_TIMEOUT | OP_LINK_TIMEOUT => {
                let link = self.opcode == OP_LINK_TIMEOUT;
                if self.len != 1
                    || self.buf_index != 0
                    || self.file_index != 0
                    || link && self.off != 0
                    || self.op_flags & !(1 | 0xc | TIMEOUT_ETIME_SUCCESS | TIMEOUT_MULTISHOT) != 0
                    || self.op_flags & 0xc == 0xc
                    || self.op_flags & TIMEOUT_MULTISHOT != 0 && self.op_flags & 1 != 0
                {
                    return Err(EINVAL);
                }
            }
            OP_TIMEOUT_REMOVE => {
                let known = match self.op_flags & TIMEOUT_UPDATES {
                    0 => 0,
                    _ => TIMEOUT_UPDATES | 1,
                };
                if self.len != 0
                    || self.buf_index != 0
                    || self.file_index != 0
                    || self.op_flags & !known != 0
                {
                    return Err(EINVAL);
                }
            }
            OP_FUTEX_WAIT | OP_FUTEX_WAKE => {
                if self.len != 0
                    || self.op_flags != 0
                    || self.buf_index != 0
                    || self.file_index != 0
                {
                    return Err(EINVAL);
                }
                futex::check2(self.fd as u32, self.off, self.addr3)?;
            }
            OP_FUTEX_WAITV => {
                if self.fd != 0
                    || self.off != 0
                    || self.op_flags != 0
                    || self.buf_index != 0
                    || self.file_index != 0
                    || self.addr3 != 0
                    || self.len == 0
                    || self.len > futex::FUTEX_WAITV_MAX
                {
                    return Err(EINVAL);
                }
            }
            OP_WAITID => {
                if self.addr != 0 || self.addr3 != 0 || self.op_flags != 0 || self.buf_index != 0 {
                    return Err(EINVAL);
                }
            }
            OP_EPOLL_WAIT => {
                if self.off != 0
                    || self.op_flags != 0
                    || self.buf_index != 0
                    || self.file_index != 0
                {
                    return Err(EINVAL);
                }
            }
            OP_FIXED_FD_INSTALL => {
                if self.off != 0
                    || self.addr != 0
                    || self.len != 0
                    || self.buf_index != 0
                    || self.file_index != 0
                    || self.addr3 != 0
                {
                    return Err(EINVAL);
                }
                if self.flags & SQE_FIXED_FILE == 0 {
                    return Err(EBADF);
                }
                if self.op_flags & !1 != 0 {
                    return Err(EINVAL);
                }
            }
            OP_TEE | OP_SPLICE => {
                let tee = self.opcode == OP_TEE;
                if tee && (self.off != 0 || self.addr != 0)
                    || self.op_flags & !(0xf | SPLICE_IN_FIXED) != 0
                {
                    return Err(EINVAL);
                }
            }
            OP_ASYNC_CANCEL => {
                let f = self.op_flags;
                if self.off != 0
                    || self.file_index != 0
                    || f & !CANCEL_FLAGS != 0
                    || f & CANCEL_ANY != 0 && f & (CANCEL_FD | CANCEL_OP) != 0
                {
                    return Err(EINVAL);
                }
            }
            OP_READ_MULTISHOT if !self.select() || self.len != 0 => return Err(EINVAL),
            OP_READV if self.select() && self.len != 1 => return Err(EINVAL),
            OP_RECV | OP_RECVMSG
                if self.ioprio & RECV_MULTISHOT != 0
                    && (!self.select() || self.op_flags & MSG_WAITALL != 0) =>
            {
                return Err(EINVAL);
            }
            _ => {}
        }
        Ok(())
    }
}

/// When a poll request completes.
enum Shots {
    One,
    /// On every change of the file.
    Told(crate::epoll::Watch),
    /// The same, for a file that doesn't say when it changes: after any
    /// wakeup past this generation, when it last did.
    Any(u64),
}

/// Polls tell of these unasked.
const UNASKED: u16 = POLLERR | POLLHUP;

/// What a request is waiting for.
enum Wait {
    /// A stream to become ready (events), then the request is retried. One
    /// that poll called ready but that would block: after the next wakeup
    /// past this generation.
    Ready(Arc<File>, u16, u64),
    /// A poll request: complete when ready.
    Poll(Arc<File>, u16, Shots),
    /// A timeout: at `deadline` (ns, monotonic), or after `count` more
    /// completions (target CQ sequence).
    Timeout(Option<u64>, Option<u64>),
    /// Futexes: until one is woken.
    Futex(futex::Held),
    /// A child: until there is something to tell of it.
    Child(ChildWait),
}

struct Pending {
    sqe: Sqe,
    wait: Wait,
    /// The rest of its link chain, run once it completes.
    chain: VecDeque<Sqe>,
    /// What a check found that the file tells of but once (a change).
    told: core::sync::atomic::AtomicU16,
    /// An armed link timeout: the `uid` of the request it guards. No key
    /// finds it (it is on Linux's ltimeout_list). Else 0.
    guards: u64,
    /// A timeout's new time (ns), for a multishot one's next.
    every: Option<u64>,
}

impl Inner {
    /// Those of `woken` that find nothing (`idle`) wait again, behind, the
    /// newest first.
    fn wait_again(&mut self, woken: &mut Vec<(u64, u16)>, idle: impl Fn(&Pending) -> bool) {
        let uids: BTreeSet<u64> = woken.iter().map(|w| w.0).collect();
        let mut out = BTreeMap::new();
        for p in core::mem::take(&mut self.pending) {
            match uids.contains(&p.sqe.uid) && idle(&p) {
                true => drop(out.insert(p.sqe.uid, p)),
                false => self.pending.push(p),
            }
        }
        let (idle, rest): (Vec<_>, Vec<_>) = woken.iter().partition(|w| out.contains_key(&w.0));
        *woken = rest;
        for (uid, _) in idle.iter().rev() {
            self.pending.extend(out.remove(uid));
        }
    }

    /// What is linked behind `sqe`, that failed, is cancelled: quietly, if it
    /// was to be silent itself (REQ_F_SKIP_LINK_CQES).
    fn fail_links(&mut self, sqe: &Sqe, chain: VecDeque<Sqe>) {
        if sqe.flags & SQE_CQE_SKIP_SUCCESS == 0 {
            let c = -ECANCELED.0;
            self.later
                .extend(chain.into_iter().map(|s| (s.user_data, c, None)));
        }
    }

    /// Put `f` in the table: at `index` - 1 (0 is told), or in a free slot,
    /// which is told (io_fixed_fd_install).
    fn place(&mut self, f: Arc<File>, index: u32) -> KResult<u64> {
        let r = self.try_place(&f, index);
        if r.is_err() {
            self.dead.push(f);
        }
        r
    }

    fn try_place(&mut self, f: &Arc<File>, index: u32) -> KResult<u64> {
        // Rings could keep each other.
        if f.node.as_any().is::<Ring>() {
            return Err(EBADF);
        }
        if index != ANY_SLOT {
            let t = self.files.as_mut().ok_or(ENXIO)?;
            let k = index as usize - 1;
            match t.get_mut(k).ok_or(EINVAL)?.replace(f.clone()) {
                Some(old) => self.dead.push(old),
                None => self.hint = k + 1,
            }
            return Ok(0);
        }
        let t = self.files.as_mut().ok_or(ENFILE)?;
        let free = |a: usize, b: usize| (a..b.min(t.len())).find(|&k| t[k].is_none());
        let k = free(self.hint, self.range.end)
            .or_else(|| free(self.range.start, self.hint))
            .ok_or(ENFILE)?;
        t[k] = Some(f.clone());
        self.hint = k + 1;
        Ok(k as u64)
    }

    /// Empty slot `k` (io_fixed_fd_remove).
    fn empty(&mut self, k: usize) -> KResult<()> {
        let t = self.files.as_mut().ok_or(ENXIO)?;
        let f = t.get_mut(k).ok_or(EINVAL)?.take().ok_or(EBADF)?;
        self.dead.push(f);
        self.hint = k;
        Ok(())
    }

    /// Take away the link timeout of request `uid`: its user data.
    fn disarm(&mut self, uid: u64) -> Option<u64> {
        let k = self.pending.iter().position(|p| p.guards == uid)?;
        Some(self.pending.remove(k).sqe.user_data)
    }
}

/// Poll `f` with a lock held: it may be, or lead to, a ring, which then runs
/// nothing and takes no lock.
pub fn poll_only(f: &File) -> u16 {
    let check = &crate::task::current().uring_check;
    let was = check.swap(true, Ordering::Relaxed);
    let m = f.poll();
    check.store(was, Ordering::Relaxed);
    m
}

impl Pending {
    /// The file it waits for.
    fn on(&self) -> Option<&Arc<File>> {
        match &self.wait {
            Wait::Ready(f, ..) | Wait::Poll(f, ..) => Some(f),
            _ => None,
        }
    }
    /// What a poll request has to tell. `any`: whether one that last did so
    /// in that generation may again.
    fn polled(&self, any: impl Fn(u64) -> bool) -> u16 {
        let Wait::Poll(f, ev, shots) = &self.wait else {
            return 0;
        };
        let ask = || self.poll(f, *ev);
        match shots {
            Shots::One => ask(),
            Shots::Any(g) if any(*g) => ask(),
            Shots::Any(_) => 0,
            Shots::Told(w) => w.fired(ask),
        }
    }
    /// The index of the futex woken.
    fn result(&self) -> i32 {
        match &self.wait {
            Wait::Futex(h) => h.woken().unwrap_or(0) as i32,
            _ => 0,
        }
    }
    /// A futex it waits for was woken.
    fn woken(&self) -> bool {
        matches!(&self.wait, Wait::Futex(h) if h.woken().is_some())
    }
    fn new(sqe: Sqe, wait: Wait, chain: VecDeque<Sqe>) -> Pending {
        Pending {
            sqe,
            wait,
            chain,
            told: 0.into(),
            guards: 0,
            every: None,
        }
    }
    /// A timeout that isn't over. One that is can't be cancelled or changed,
    /// also before it is told of.
    fn runs(&self) -> bool {
        match self.wait {
            Wait::Timeout(d, _) => d.is_none_or(|d| d > crate::arch::time::monotonic_ns()),
            _ => false,
        }
    }
    /// What `f` is ready for, of `ev`.
    fn poll(&self, f: &File, ev: u16) -> u16 {
        let m = poll_only(f) & ev;
        let once = match f.node.poll_takes() {
            true => m,
            false => m & (POLLERR | crate::fs::POLLPRI),
        };
        m | self
            .told
            .fetch_or(once, core::sync::atomic::Ordering::Relaxed)
    }
}

/// A buffer group (sqe->buf_group).
enum Group {
    /// IORING_OP_PROVIDE_BUFFERS: (address, length, id), taken in order.
    List(VecDeque<(u64, u32, u16)>),
    Ring(BufRing),
}

/// A ring of buffers the process fills (struct io_uring_buf_ring).
#[derive(Clone)]
struct BufRing {
    mem: BufMem,
    entries: u16,
    head: u16,
    /// IOU_PBUF_RING_INC: a buffer is used up a part at a time.
    inc: bool,
    /// With `inc`, a buffer with less than this left counts as used up.
    min_left: u32,
}

#[derive(Clone)]
enum BufMem {
    User(u64),
    /// IOU_PBUF_RING_MMAP.
    Kernel(Arc<MappedPages>),
}

impl BufRing {
    /// The entry at `head`, if the process has added it.
    fn peek(&self) -> KResult<Option<(u64, u32, u16)>> {
        if self.tail()? == self.head {
            return Ok(None);
        }
        self.entry().map(Some)
    }

    fn tail(&self) -> KResult<u16> {
        let tail = match &self.mem {
            BufMem::User(a) => uaccess::read::<u16>(a + 14)?,
            BufMem::Kernel(p) => unsafe {
                core::ptr::read_volatile(crate::phys_to_virt(p.page(0)).add(14) as *const u16)
            },
        };
        fence(Ordering::Acquire);
        Ok(tail)
    }

    fn entry(&self) -> KResult<(u64, u32, u16)> {
        let [addr, w] = match &self.mem {
            BufMem::User(a) => uaccess::read::<[u64; 2]>(a + self.at())?,
            BufMem::Kernel(p) => unsafe { core::ptr::read_volatile(kptr(p, self.at())) },
        };
        Ok((addr, w as u32, (w >> 32) as u16))
    }

    /// The next buffers, for `max` bytes; 0: one buffer
    /// (io_ring_buffers_peek). None if the first has no length.
    fn bunch(&self, max: u64) -> KResult<Bunch> {
        let mut r = self.clone();
        let tail = r.tail()?;
        let there = tail.wrapping_sub(r.head).min(r.entries) as usize;
        if there == 0 {
            return Err(ENOBUFS);
        }
        let (_, first, bid) = r.entry()?;
        let n = match (max, first) {
            (0, _) => 1,
            (_, 0) => 0,
            _ => there.min(max.div_ceil(first as u64).min(BUNDLE_MAX as u64) as usize),
        };
        let mut left = match max {
            0 => i32::MAX as u64,
            m => m,
        };
        let mut b = Bunch {
            bufs: Vec::with_capacity(n),
            len: 0,
            bid,
            last: false,
            cut: false,
            list: None,
        };
        for _ in 0..n {
            let (addr, len, _) = r.entry()?;
            let mut len = len as u64;
            if len > left {
                len = left;
                if !r.inc {
                    b.cut = true;
                    // Only whole ones follow the first.
                    if !b.bufs.is_empty() {
                        break;
                    }
                }
            }
            b.bufs.push((addr, len));
            b.len += len;
            left -= len;
            if left == 0 {
                break;
            }
            r.head = r.head.wrapping_add(1);
        }
        b.last = b.bufs.len() == there;
        Ok(b)
    }

    /// Use `n` bytes of `b`, or `whole`; whether the last one used is used up.
    fn consume_bunch(&mut self, b: &Bunch, mut n: u64, whole: bool) -> KResult<bool> {
        if !self.inc {
            // All, also those without a length behind.
            if whole {
                self.head = self.head.wrapping_add(b.bufs.len() as u16);
                return Ok(true);
            }
            let mut used = 0;
            for &(_, l) in &b.bufs {
                if n == 0 {
                    break;
                }
                n -= n.min(l);
                used += 1;
            }
            self.head = self.head.wrapping_add(used);
            return Ok(true);
        }
        // The process may have changed them: no more than were picked.
        for _ in 0..b.bufs.len() {
            if n == 0 {
                break;
            }
            let len = self.entry()?.1 as u64;
            if len == 0 || !self.consume(n.min(len) as u32)? {
                return Ok(false);
            }
            n -= n.min(len);
        }
        Ok(true)
    }

    /// Offset of the entry at `head`.
    fn at(&self) -> u64 {
        (self.head & (self.entries - 1)) as u64 * 16
    }

    /// Use `n` bytes of the entry at `head`; whether it is used up.
    fn consume(&mut self, n: u32) -> KResult<bool> {
        if self.inc {
            let Some((addr, len, _)) = self.peek()? else {
                return Ok(true);
            };
            let used = n.min(len);
            let left = match len - used {
                left if left < self.min_left => 0,
                left => left,
            };
            let at = self.at();
            // A used-up buffer keeps its address.
            let addr = if left > 0 { addr + used as u64 } else { addr };
            match &self.mem {
                BufMem::User(a) => {
                    uaccess::write::<u64>(a + at, addr)?;
                    uaccess::write::<u32>(a + at + 8, left)?;
                }
                BufMem::Kernel(p) => unsafe {
                    let e = kptr(p, at) as *mut u64;
                    core::ptr::write_volatile(e, addr);
                    core::ptr::write_volatile(e.add(1) as *mut u32, left);
                },
            }
            if left > 0 {
                return Ok(false);
            }
        }
        self.head = self.head.wrapping_add(1);
        Ok(true)
    }
}

fn kptr(p: &MappedPages, off: u64) -> *const [u64; 2] {
    unsafe {
        crate::phys_to_virt(p.page((off / PAGE) as usize)).add((off % PAGE) as usize)
            as *const [u64; 2]
    }
}

/// A provided buffer picked for a request.
#[derive(Clone, Copy)]
struct Picked {
    addr: u64,
    /// What the request may use of it, and its whole length.
    len: u64,
    full: u32,
    bid: u16,
    ring: bool,
}

/// Buffers picked for a request with IORING_RECVSEND_BUNDLE.
struct Bunch {
    bufs: Vec<(u64, u64)>,
    len: u64,
    /// The first one's.
    bid: u16,
    /// There are no more.
    last: bool,
    /// The last one's length didn't fit.
    cut: bool,
    /// From a list: that one.
    list: Option<Picked>,
}

/// A bundle being sent: its buffers are used already.
#[derive(Clone)]
struct Sending {
    bufs: Vec<(u64, u64)>,
    /// Of the completion.
    flags: u32,
    last: bool,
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
    /// Files taken out, to be closed without the lock (`Ring::bury`).
    dead: Vec<Arc<File>>,
    /// Where the next free slot is looked for, and the slots to use.
    hint: usize,
    range: core::ops::Range<usize>,
    groups: BTreeMap<u16, Group>,
    eventfd: Option<(Arc<File>, bool)>,
    /// Completions since the eventfd was last signalled (once per commit).
    efd_due: bool,
    /// The eventfd was told of the deferred work that waits.
    efd_told: bool,
    /// Completions of cancelled requests, posted after the request that
    /// cancelled them (Linux completes those from task work).
    later: Vec<(u64, i32, Info)>,
    /// What was linked behind requests that ended by a cancel or a count,
    /// to be run (`Ring::resume`).
    resume: VecDeque<VecDeque<Sqe>>,
    disabled: bool,
}

pub struct Ring {
    rings: Vec<u64>,
    sqes: Vec<u64>,
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    array_off: u64,
    /// The thread that last submitted: its task work runs the ring's
    /// waiting requests.
    submitter: AtomicU32,
    /// SINGLE_ISSUER: the only task that may submit (its tid; 0: not known
    /// until the ring is enabled).
    issuer: AtomicU32,
    /// DEFER_TASKRUN: work was waiting when last looked (io_has_work).
    work: AtomicBool,
    inner: SpinLock<Inner>,
    wq: WaitQueue,
    head: crate::epoll::PollHead,
    ino: u64,
}

/// Every ring, for task work (see `task_work`).
static RINGS: SpinLock<Vec<Weak<Ring>>> = SpinLock::new(Vec::new());
static NRINGS: AtomicUsize = AtomicUsize::new(0);

/// The caller's rings (it last submitted to them), unless it's already
/// running io_uring work; `sleep`: only those whose work interrupts
/// sleeps (not COOP_TASKRUN or DEFER_TASKRUN) or signals an eventfd then.
fn mine(sleep: bool) -> Vec<Arc<Ring>> {
    if NRINGS.load(Ordering::Relaxed) == 0 || !crate::task::has_current() {
        return Vec::new();
    }
    let t = crate::task::current();
    if t.in_uring.load(Ordering::Relaxed) || !t.uses_uring.load(Ordering::Relaxed) {
        return Vec::new();
    }
    let lazy = SETUP_COOP_TASKRUN | SETUP_DEFER_TASKRUN;
    let mut v = used(0);
    v.retain(|r| !sleep || r.flags & lazy == 0 || r.tells());
    v
}

/// The rings the caller has work on, without those with a flag of `skip`.
fn used(skip: u32) -> Vec<Arc<Ring>> {
    let t = crate::task::current();
    let used = |r: &Arc<Ring>| {
        let its = |s: &Sqe| s.tid == t.tid() && s.own();
        r.submitter.load(Ordering::Relaxed) == t.tid() || {
            let i = r.inner.lock();
            i.pending.iter().any(|p| its(&p.sqe)) || i.resume.iter().flatten().any(its)
        }
    };
    rings()
        .into_iter()
        .filter(|r| r.flags & skip == 0 && used(r))
        .collect()
}

/// Whether the caller's sleeps watch for its io_uring work.
pub fn interrupts() -> bool {
    mine(true).iter().any(|r| {
        let i = r.inner.lock();
        !i.later.is_empty()
            || i.pending.iter().any(|p| p.sqe.ours())
            || i.resume.iter().flatten().any(|s| s.ours())
    })
}

/// Whether the caller has io_uring work ready (sleep-interrupting rings).
/// The eventfds of others are told of theirs.
pub fn work_ready() -> bool {
    let (tell, run): (Vec<_>, Vec<_>) = mine(true).into_iter().partition(|r| r.tells());
    note_work(&tell);
    run.iter().any(|r| r.ready())
}

/// The earliest timeout deadline of the caller's rings.
pub fn next_deadline() -> Option<u64> {
    let now = crate::arch::time::monotonic_ns();
    // What is due on a DEFER_TASKRUN ring stays so.
    let next = |r: &Arc<Ring>| r.next_deadline().filter(|&d| d > now || !r.tells());
    mine(true).iter().filter_map(next).min()
}

/// On the way back to user mode: run the caller's ready io_uring work
/// (requests that can proceed, due timeouts), as Linux task work.
pub fn task_work() {
    let rings = mine(false);
    let t = crate::task::current();
    if !rings.is_empty() {
        t.in_uring.store(true, Ordering::Relaxed);
        for r in rings {
            if r.flags & SETUP_DEFER_TASKRUN != 0 {
                // Its program may look for IORING_SQ_TASKRUN or at its
                // eventfd only.
                if r.flags & SETUP_TASKRUN_FLAG != 0 || r.tells() {
                    r.has_work();
                }
            } else if r.ready() {
                r.run_pending(true);
            }
        }
        t.in_uring.store(false, Ordering::Relaxed);
    }
    t.notify.store(false, Ordering::Release);
}

/// Look whether the caller's DEFER_TASKRUN rings have work waiting, of which
/// their polls tell. With no ring locked.
fn note_work(rings: &[Arc<Ring>]) {
    for r in rings {
        if r.flags & SETUP_DEFER_TASKRUN != 0 {
            r.has_work();
        }
    }
}

/// Run io_uring work: a request that sleeps isn't ended by more of it.
fn working<T>(f: impl FnOnce() -> T) -> T {
    let on = &crate::task::current().in_uring;
    let was = on.swap(true, Ordering::Relaxed);
    let r = f();
    on.store(was, Ordering::Relaxed);
    r
}

/// Every ring.
fn rings() -> Vec<Arc<Ring>> {
    if NRINGS.load(Ordering::Relaxed) == 0 {
        return Vec::new();
    }
    RINGS.lock().iter().filter_map(|w| w.upgrade()).collect()
}

/// The caller executes another program: cancel all that waits, so nothing
/// runs with what that program is given.
pub fn exec() {
    working(|| {
        for r in rings() {
            // What a DEFER_TASKRUN ring has waiting is done, as the memory is
            // still that of the old program.
            if r.flags & SETUP_DEFER_TASKRUN != 0 && r.allowed().is_ok() {
                {
                    // None that would sleep, though.
                    let mut i = r.inner.lock();
                    let i = &mut *i;
                    let linked = i.pending.iter_mut().flat_map(|p| p.chain.iter_mut());
                    (linked.chain(i.resume.iter_mut().flatten()))
                        .filter(|s| s.own())
                        .for_each(|s| s.leaving = true);
                }
                r.progress();
            }
            r.cancel_all(&Sqe::own, &|_| true);
            r.leave();
        }
    })
}

/// The caller ends. As on Linux, its requests on rings (they could keep the
/// ring) and futexes (in memory that goes) are cancelled, and the others may
/// finish, but not run any more.
pub fn exit() {
    let t = crate::task::current();
    // Of threads that end together the last to say so sees to all requests.
    t.left_uring.store(true, Ordering::SeqCst);
    let left = |o: &Arc<crate::task::Task>| o.left_uring.load(Ordering::SeqCst);
    let last = t.process.threads.lock().iter().all(left);
    let its = |s: &Sqe| s.own() && (last || s.tid == t.tid());
    let tracked = |p: &Pending| {
        let ring = |f: &Arc<File>| f.node.as_any().is::<Ring>();
        matches!(p.wait, Wait::Futex(_)) || p.on().is_some_and(ring)
    };
    for r in rings() {
        working(|| r.cancel_all(&its, &tracked));
        let mut guard = r.inner.lock();
        let i = &mut *guard;
        let waiting = (i.pending.iter_mut())
            .flat_map(|p| core::iter::once(&mut p.sqe).chain(p.chain.iter_mut()));
        for s in waiting.chain(i.resume.iter_mut().flatten()) {
            s.gone |= its(s);
        }
        drop(guard);
        r.leave();
    }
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

    /// Move what fits into the CQ: only as a program asks for events.
    fn flush_overflow(&self, i: &mut Inner) {
        let mut moved = false;
        while let Some(&(u, r, f)) = i.overflow.front() {
            if self.cq_ready(i) >= self.cq_entries {
                break;
            }
            i.overflow.pop_front();
            self.write_cqe(i, u, r, f);
            moved = true;
        }
        if i.overflow.is_empty() {
            self.set_flag(R_SQ_FLAGS, SQ_CQ_OVERFLOW, false);
        }
        // Those who poll read what was there.
        if moved {
            self.notify(i);
        }
    }

    fn notify(&self, i: &mut Inner) {
        self.wq.wake_all();
        self.head.tell_by_ring(POLLIN);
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
            e.signal_by_ring();
        }
    }

    /// Post the completions of requests cancelled meanwhile.
    fn post_later(&self) {
        let mut v = core::mem::take(&mut self.inner.lock().later);
        for (_, r, info) in v.iter_mut() {
            *r = untold(*r, info);
        }
        let mut i = self.inner.lock();
        for (u, r, info) in v {
            self.post(&mut i, u, r, flags_of(&info));
        }
    }

    /// Run what a cancelled request or counted timeout held back.
    fn resume(&self) {
        let mut deferred = VecDeque::new();
        working(|| {
            loop {
                self.post_later();
                let c = {
                    let mut i = self.inner.lock();
                    let k = i.resume.iter().position(ours);
                    k.and_then(|k| i.resume.remove(k))
                };
                let Some(c) = c.or_else(|| deferred.pop_front()) else {
                    return;
                };
                self.run_chain(c, &mut deferred, true, None);
            }
        })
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
                let lt = i.disarm(p.sqe.uid).map(|u| (u, -ECANCELED.0));
                // Counting themselves: post directly, not recursively.
                for (u, r) in [Some((p.sqe.user_data, 0)), lt].into_iter().flatten() {
                    i.cq_seq += 1;
                    if !i.overflow.is_empty() || self.cq_ready(i) >= self.cq_entries {
                        i.overflow.push_back((u, r, 0));
                        self.set_flag(R_SQ_FLAGS, SQ_CQ_OVERFLOW, true);
                    } else {
                        self.write_cqe(i, u, r, 0);
                    }
                }
                if !p.chain.is_empty() {
                    i.resume.push_back(p.chain);
                }
                // The link timeout may have been before it.
                k = 0;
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
        // io_recvmsg_prep, io_sendmsg_prep: a destination is SEND's alone.
        if matches!(sqe.opcode, OP_RECV | OP_RECVMSG | OP_SENDMSG)
            && (sqe.off != 0 || sqe.file_index != 0)
        {
            return Err(EINVAL);
        }
        Ok(always_async(sqe.opcode))
    }

    /// The (stream, events) a request needs ready before it can run without
    /// blocking.
    fn needs(&self, sqe: &Sqe) -> Option<u16> {
        match sqe.opcode {
            OP_READ | OP_READV | OP_READ_FIXED | OP_READ_MULTISHOT | OP_RECV | OP_RECVMSG
            | OP_ACCEPT | OP_EPOLL_WAIT => Some(POLLIN),
            OP_WRITE | OP_WRITEV | OP_WRITE_FIXED | OP_SEND | OP_SENDMSG => Some(POLLOUT),
            _ => None,
        }
    }
}

impl Sqe {
    /// When this TIMEOUT or LINK_TIMEOUT is due (CLOCK_MONOTONIC ns).
    fn deadline(&self) -> KResult<u64> {
        let ns = self.stable(|| read_timespec(self.addr))?;
        Ok(due(ns, self.op_flags & 1 != 0, self.op_flags & 8 != 0))
    }
}

/// When a timeout of `ns` is due: `abs`, IORING_TIMEOUT_ABS, is by
/// CLOCK_MONOTONIC unless `real` (_REALTIME).
fn due(ns: u64, abs: bool, real: bool) -> u64 {
    let now = crate::arch::time::monotonic_ns();
    match (abs, real) {
        (false, _) => now.saturating_add(ns),
        (true, false) => ns,
        (true, true) => now.saturating_add(ns.saturating_sub(crate::arch::time::realtime_ns())),
    }
}

/// Where a WAITID that ends without a child writes zeros, and in whose memory.
type Info = Option<More>;

enum More {
    /// Where waitid's siginfo goes, and whose memory that is.
    Siginfo(u64, Weak<crate::task::Process>),
    /// The completion's flags.
    Flags(u32),
}

impl Sqe {
    fn info(&self) -> Info {
        match &self.sending {
            Some(s) => Some(More::Flags(s.flags)),
            None => (self.opcode == OP_WAITID).then(|| More::Siginfo(self.off, self.by.clone())),
        }
    }
}

/// Take the first `n` bytes off `v`.
fn skip(v: &mut Vec<(u64, u64)>, mut n: u64) {
    let mut whole = 0;
    for (b, l) in v.iter_mut() {
        let now = n.min(*l);
        (*b, *l, n) = (*b + now, *l - now, n - now);
        if *l > 0 {
            break;
        }
        whole += 1;
    }
    v.drain(..whole);
}

/// The flags of a cancelled request's completion.
fn flags_of(info: &Info) -> u32 {
    match info {
        Some(More::Flags(f)) => *f,
        _ => 0,
    }
}

/// `res` of a request cancelled, after writing its siginfo.
fn untold(res: i32, info: &Info) -> i32 {
    match info {
        Some(More::Siginfo(at, by)) if is_me(by) => match tell_waitid(&Err(ECANCELED), *at) {
            Err(e) => -e.0,
            Ok(()) => res,
        },
        _ => res,
    }
}

/// The caller's process. The reference keeps the address from another.
fn is_me(p: &Weak<crate::task::Process>) -> bool {
    core::ptr::eq(p.as_ptr(), &*crate::task::current().process)
}

fn read_timespec(addr: u64) -> KResult<u64> {
    let [s, ns]: [i64; 2] = uaccess::read(addr)?;
    if s < 0 || ns < 0 {
        return Err(EINVAL);
    }
    Ok(span(s, ns))
}

/// A timespec's nanoseconds, of which the second part may have any number;
/// none if there are less.
fn span(s: i64, ns: i64) -> u64 {
    (s as i128 * 1_000_000_000 + ns as i128).clamp(0, i64::MAX as i128) as u64
}

enum Outcome {
    /// The result and the completion's flags.
    Done(i32, u32),
    /// Not ready: wait for this, then retry.
    Later(Wait),
}

impl Ring {
    /// Run one request now. Like Linux, never wait for a stream: what would
    /// block is tried again once poll says so, also with O_NONBLOCK (only
    /// the request's own flag gives EAGAIN). `sqe` keeps what was done.
    /// `held`: the file of an earlier attempt; its descriptor may be closed.
    fn issue(&self, sqe: &mut Sqe, held: Option<Arc<File>>) -> Outcome {
        let once = |sqe: &Sqe| match self.issue_inner(sqe, None) {
            Ok(o) => o,
            Err(e) => Outcome::Done(-e.0, 0),
        };
        let Some(ev) = self.needs(sqe) else {
            return once(sqe);
        };
        let file = held.map_or_else(|| self.file(&self.inner.lock(), sqe), Ok);
        let f = match file {
            Ok(f) if f.node.is_stream() || sqe.opcode == OP_EPOLL_WAIT => f,
            _ => return once(sqe),
        };
        let msg = matches!(sqe.opcode, OP_RECVMSG | OP_SENDMSG);
        let net = msg || matches!(sqe.opcode, OP_RECV | OP_SEND);
        let (first, dontwait) = match sqe.opcode {
            OP_ACCEPT => (ACCEPT_POLL_FIRST, sqe.ioprio & ACCEPT_DONTWAIT != 0),
            _ if net => (RECVSEND_POLL_FIRST, sqe.op_flags & MSG_DONTWAIT != 0),
            _ => (0, sqe.op_flags & sfs::RWF_NOWAIT != 0),
        };
        if sqe.ioprio & first != 0 {
            sqe.ioprio &= !first;
            sqe.waited = true;
            return Outcome::Later(Wait::Ready(f, ev, 0));
        }
        if net && !msg {
            sqe.len = sqe.len.min(uaccess::MAX_RW_COUNT as u32);
        }
        let ty = (f.node.as_socket())
            .and_then(|s| s.getsockopt(1, 3).ok())
            .and_then(|t| t.first().copied());
        // SOCK_STREAM and SOCK_SEQPACKET (io_net_retry).
        let all =
            net && !sqe.select() && sqe.op_flags & MSG_WAITALL != 0 && matches!(ty, Some(1 | 5));
        if sqe.opcode == OP_SEND && sqe.bundle() && f.node.as_socket().is_some() {
            return self.send_bunch(sqe, &f, dontwait, ty == Some(1));
        }
        // What it goes on until.
        let goal = match msg {
            true if all => sqe.msg_len(),
            _ => sqe.done.saturating_add(sqe.len),
        };
        let mut again = false;
        let mut passes = 0;
        let me = crate::task::current();
        loop {
            // First: a wakeup meanwhile counts.
            let generation = crate::task::wait::poll_generation();
            // No more at once than may well fit: it is copied in each time.
            const PART: u32 = 1 << 20;
            let mut part = match all && msg {
                true => sqe.rest(sqe.done, PART as u64),
                false => sqe.clone(),
            };
            if all && !msg {
                part.len = part.len.min(PART);
            }
            me.nowait.store(true, Ordering::Relaxed);
            let r = self.issue_inner(&part, Some(&f));
            me.nowait.store(false, Ordering::Relaxed);
            match r {
                Err(EAGAIN) if !dontwait => {
                    let m = f.poll();
                    if m & (ev | POLLERR | POLLHUP) == 0 {
                        return Outcome::Later(Wait::Ready(f, ev, 0));
                    }
                    if ty == Some(2) && ev == POLLIN && m & crate::fs::POLLRDHUP != 0 {
                        // Shut down: a receive that may wait ends at once.
                        return match self.issue_inner(sqe, Some(&f)) {
                            Ok(o) => o,
                            Err(e) => Outcome::Done(-e.0, 0),
                        };
                    }
                    // It may have become ready since, with no wakeup to come.
                    if again {
                        return Outcome::Later(Wait::Ready(f, ev, generation));
                    }
                    again = true;
                }
                Ok(Outcome::Done(n, _)) if n > 0 && all && sqe.done + (n as u32) < goal => {
                    if !msg {
                        sqe.addr += n as u64;
                        sqe.len -= n as u32;
                    }
                    sqe.done += n as u32;
                    // MSG_PEEK gets the same bytes again, as on Linux, but
                    // not forever (APOLL_MAX_RETRY).
                    passes += 1;
                    if passes >= 128 && sqe.op_flags & crate::net::socket::MSG_PEEK != 0 {
                        // No more will come.
                        if f.poll() & (POLLERR | POLLHUP | crate::fs::POLLRDHUP) != 0 {
                            return Outcome::Done(sqe.done as i32, 0);
                        }
                        return Outcome::Later(Wait::Ready(f, ev, generation));
                    }
                }
                Ok(Outcome::Done(n, fl)) => {
                    let n = if n > 0 || sqe.done == 0 { n } else { 0 };
                    return Outcome::Done(n + sqe.done as i32, fl);
                }
                Ok(o) => return o,
                Err(_) if sqe.done > 0 => return Outcome::Done(sqe.done as i32, 0),
                Err(e) => return Outcome::Done(-e.0, 0),
            }
        }
    }

    /// Take a buffer from `sqe`'s group for up to `len` bytes (0: all of
    /// it). Ring buffers stay in the ring until `used`.
    fn pick(&self, sqe: &Sqe, len: u64) -> KResult<Picked> {
        let ring = {
            let mut i = self.inner.lock();
            match i.groups.get_mut(&sqe.buf_index).ok_or(ENOBUFS)? {
                Group::List(l) => Err(l.pop_front().ok_or(ENOBUFS)?),
                Group::Ring(r) => Ok(r.clone()),
            }
        };
        let (from_ring, (addr, full, bid)) = match ring {
            Err(b) => (false, b),
            // Unlocked: reading the process's memory may fault.
            Ok(r) => (true, r.peek()?.ok_or(ENOBUFS)?),
        };
        let len = if len == 0 || len > full as u64 {
            full as u64
        } else {
            len
        };
        Ok(Picked {
            addr,
            len,
            full,
            bid,
            ring: from_ring,
        })
    }

    /// Give back a buffer the request did not use.
    fn unpick(&self, sqe: &Sqe, b: Picked) {
        if let Some(Group::List(l)) = self.inner.lock().groups.get_mut(&sqe.buf_index) {
            l.push_front((b.addr, b.full, b.bid));
        }
    }

    /// The request used `n` bytes of its buffer: the completion's flags.
    fn used(&self, sqe: &Sqe, b: Picked, n: u32) -> u32 {
        let flags = CQE_F_BUFFER | (b.bid as u32) << 16;
        let ring = match self.inner.lock().groups.get(&sqe.buf_index) {
            Some(Group::Ring(r)) => Some(r.clone()),
            _ => None,
        };
        let Some(mut r) = ring else { return flags };
        let whole = r.consume(n).unwrap_or(true);
        if let Some(Group::Ring(g)) = self.inner.lock().groups.get_mut(&sqe.buf_index) {
            g.head = r.head;
        }
        if whole { flags } else { flags | CQE_F_BUF_MORE }
    }

    /// Pick buffers for a bundle of `max` bytes (0: one buffer).
    fn pick_bunch(&self, sqe: &Sqe, max: u64) -> KResult<Bunch> {
        let ring = match self.inner.lock().groups.get(&sqe.buf_index).ok_or(ENOENT)? {
            Group::Ring(r) => Some(r.clone()),
            Group::List(_) => None,
        };
        if let Some(r) = ring {
            return r.bunch(max);
        }
        // One at a time.
        let b = self.pick(sqe, max)?;
        let last = match self.inner.lock().groups.get(&sqe.buf_index) {
            Some(Group::List(l)) => l.is_empty(),
            _ => true,
        };
        // A send takes all of it.
        let len = match sqe.opcode {
            OP_SEND => (b.full as u64).min(uaccess::MAX_RW_COUNT),
            _ => b.len,
        };
        Ok(Bunch {
            bufs: Vec::from([(b.addr, len)]),
            len,
            bid: b.bid,
            last,
            cut: false,
            list: Some(b),
        })
    }

    /// `n` bytes of `b` are used: the completion's flags.
    fn used_bunch(&self, sqe: &Sqe, b: &Bunch, n: u64) -> u32 {
        let flags = CQE_F_BUFFER | (b.bid as u32) << 16;
        let ring = match self.inner.lock().groups.get(&sqe.buf_index) {
            Some(Group::Ring(r)) if b.list.is_none() => Some(r.clone()),
            _ => None,
        };
        let Some(mut r) = ring else { return flags };
        let send = sqe.opcode == OP_SEND;
        let whole = r.consume_bunch(b, n, send).unwrap_or(true);
        if let Some(Group::Ring(g)) = self.inner.lock().groups.get_mut(&sqe.buf_index) {
            g.head = r.head;
        }
        if whole { flags } else { flags | CQE_F_BUF_MORE }
    }

    /// RECV with IORING_RECVSEND_BUNDLE: one buffer first, then those for
    /// what is known to be left, told of together (io_recv_finish).
    fn recv_bunch(&self, sqe: &Sqe, f: &Arc<File>) -> KResult<Outcome> {
        const ANEW: u32 = CQE_F_SOCK_NONEMPTY | CQE_F_BUF_MORE;
        let sock = f.node.as_socket().ok_or(ENOTSOCK)?;
        let multi = sqe.ioprio & RECV_MULTISHOT != 0;
        let mut left = None;
        loop {
            let known = |left: Option<u64>| left.filter(|&n| n > 1).unwrap_or(0);
            let mut max = match (sqe.len as u64, known(left)) {
                (n, 0) | (0, n) => n,
                (n, left) => n.min(left),
            };
            let (mut done, mut flags, mut end) = (0, 0, false);
            for again in [false, true] {
                let b = match self.pick_bunch(sqe, max) {
                    Ok(b) if !b.bufs.is_empty() => b,
                    // What came is told of.
                    r if again => {
                        if r.is_ok() {
                            flags &= !CQE_F_SOCK_NONEMPTY;
                        }
                        end = true;
                        break;
                    }
                    r => return Err(r.err().unwrap_or(ENOBUFS)),
                };
                let r = net::recv_bufs(f, &b.bufs, sqe.op_flags & !MSG_WAITALL);
                let n = match r {
                    Ok(n) if n > 0 => n,
                    r => {
                        if let Some(b) = b.list {
                            self.unpick(sqe, b);
                        }
                        if again {
                            end = !matches!(r, Err(EAGAIN));
                            break;
                        }
                        r?;
                        let more = sock.inq().is_some_and(|q| q > 0);
                        let flags = if more { CQE_F_SOCK_NONEMPTY } else { 0 };
                        return Ok(Outcome::Done(0, flags));
                    }
                };
                left = sock.inq().map(|n| n as u64);
                let mut now = self.used_bunch(sqe, &b, n);
                if left.is_some_and(|n| n > 0) {
                    now |= CQE_F_SOCK_NONEMPTY;
                }
                flags = match again {
                    true => flags & !ANEW | now & ANEW,
                    false => now,
                };
                done += n;
                end = b.last;
                max = known(left);
                // A multishot one tells of no more than its length at once.
                let full = multi && sqe.len != 0 && done >= sqe.len as u64;
                if b.last || b.cut || full || max == 0 || n < b.len {
                    break;
                }
            }
            if !multi || end || !self.post_more(sqe, done as i32, flags) {
                return Ok(Outcome::Done(done as i32, flags));
            }
            // Known to be empty: wait. Unknown (datagrams): try again.
            if left == Some(0) {
                return Err(EAGAIN);
            }
        }
    }

    /// SEND with IORING_RECVSEND_BUNDLE: the buffers are used when picked,
    /// also if it waits or fails. Goes on until there are no more, unless it
    /// had to wait (io_send).
    fn send_bunch(&self, sqe: &mut Sqe, f: &Arc<File>, dontwait: bool, stream: bool) -> Outcome {
        // No more at once than may well fit: it is copied in each time.
        const PART: u64 = 1 << 20;
        let mut again = false;
        let me = crate::task::current();
        loop {
            if sqe.sending.is_none() {
                let max = match sqe.len {
                    0 => i32::MAX as u64,
                    n => n as u64,
                };
                let b = match self.pick_bunch(sqe, max) {
                    Ok(b) if !b.bufs.is_empty() => b,
                    r => return Outcome::Done(-r.err().unwrap_or(ENOBUFS).0, 0),
                };
                sqe.sending = Some(Sending {
                    flags: self.used_bunch(sqe, &b, b.len),
                    last: b.last,
                    bufs: b.bufs,
                });
            }
            let Some(s) = &sqe.sending else { continue };
            let (flags, last) = (s.flags, s.last);
            let generation = crate::task::wait::poll_generation();
            let (mut fl, alen) = (sqe.op_flags | MSG_NOSIGNAL, sqe.file_index as u16 as u32);
            let mut part = Vec::new();
            let mut room = if stream { PART } else { u64::MAX };
            for &(b, l) in &s.bufs {
                if room == 0 {
                    // Only the last byte of all is urgent.
                    fl &= !crate::net::socket::MSG_OOB;
                    break;
                }
                part.push((b, l.min(room)));
                if l > room {
                    fl &= !crate::net::socket::MSG_OOB;
                }
                room -= l.min(room);
            }
            me.nowait.store(true, Ordering::Relaxed);
            let r = sqe.stable(|| net::sendto_bufs(f, &part, fl, sqe.off, alen));
            me.nowait.store(false, Ordering::Relaxed);
            let res = match r {
                Err(EAGAIN) if !dontwait => {
                    let ready = f.poll() & (POLLOUT | POLLERR | POLLHUP) != 0;
                    if ready && !again {
                        again = true;
                        continue;
                    }
                    sqe.waited = true;
                    // It may have become ready since, with no wakeup to come.
                    let since = if ready { generation } else { 0 };
                    return Outcome::Later(Wait::Ready(f.clone(), POLLOUT, since));
                }
                Err(_) if sqe.done > 0 => sqe.done as i32,
                Err(e) => -e.0,
                Ok(n) => {
                    sqe.done += n as u32;
                    if stream
                        && n > 0
                        && let Some(s) = &mut sqe.sending
                    {
                        skip(&mut s.bufs, n);
                        if !s.bufs.is_empty() {
                            continue;
                        }
                    }
                    sqe.done as i32
                }
            };
            if res <= 0 || last || sqe.waited || !self.post_more(sqe, res, flags) {
                return Outcome::Done(res, flags);
            }
            // The length was for the first.
            sqe.len = 0;
            sqe.done = 0;
            sqe.sending = None;
            again = false;
        }
    }

    /// Post a multishot request's completion with more to come; false when
    /// the CQ is full, which ends the request.
    fn post_more(&self, sqe: &Sqe, res: i32, flags: u32) -> bool {
        let mut i = self.inner.lock();
        if !i.overflow.is_empty() || self.cq_ready(&i) >= self.cq_entries {
            return false;
        }
        self.post(&mut i, sqe.user_data, res, flags | CQE_F_MORE);
        true
    }

    /// RECV and RECVMSG: with their own or a provided buffer, once or
    /// multishot.
    fn recv(&self, sqe: &Sqe, f: &Arc<File>) -> KResult<Outcome> {
        if sqe.bundle() {
            return self.recv_bunch(sqe, f);
        }
        let sock = f.node.as_socket().ok_or(ENOTSOCK)?;
        let msg = sqe.opcode == OP_RECVMSG;
        let multi = sqe.ioprio & RECV_MULTISHOT != 0;
        let want = if msg && sqe.select() {
            net::msghdr_len(sqe.addr)?
        } else {
            sqe.len as u64
        };
        loop {
            // The buffer comes first: none is ENOBUFS even with no data.
            let b = if sqe.select() {
                Some(self.pick(sqe, want)?)
            } else {
                None
            };
            let back = || {
                if let Some(b) = b {
                    self.unpick(sqe, b);
                }
            };
            // The received length, and the completion's (multishot
            // recvmsg adds its header).
            let r = match b {
                Some(b) if msg && multi => {
                    net::recvmsg_multishot(f, sqe.addr, sqe.op_flags, (b.addr, b.len))
                }
                Some(b) if msg => {
                    net::recvmsg_into(f, sqe.addr, sqe.op_flags, (b.addr, b.len)).map(|n| (n, n))
                }
                None if msg => net::recvmsg_file(f, sqe.addr, sqe.op_flags).map(|n| (n, n)),
                _ => {
                    let (addr, len) = b.map_or((sqe.addr, want), |b| (b.addr, b.len));
                    net::recvfrom_file(f, addr, len, sqe.op_flags, 0, 0).map(|n| (n, n))
                }
            };
            let (n, res) = match r {
                Ok(r) => r,
                Err(e) => {
                    back();
                    return Err(e);
                }
            };
            let inq = sock.inq();
            let mut flags = if inq.is_some_and(|q| q > 0) {
                CQE_F_SOCK_NONEMPTY
            } else {
                0
            };
            if n == 0 && res == 0 {
                back();
                return Ok(Outcome::Done(0, flags));
            }
            if let Some(b) = b {
                flags |= self.used(sqe, b, res as u32);
            }
            if !multi || n == 0 || !self.post_more(sqe, res as i32, flags) {
                return Ok(Outcome::Done(res as i32, flags));
            }
            // Known to be empty: wait. Unknown (datagrams): try again.
            if inq == Some(0) {
                return Err(EAGAIN);
            }
        }
    }

    /// Reads into a provided buffer (READ, READV, READ_MULTISHOT).
    fn read_picked(&self, sqe: &Sqe, f: &Arc<File>) -> KResult<Outcome> {
        let multi = sqe.opcode == OP_READ_MULTISHOT;
        if multi && !f.node.is_stream() {
            return Err(EBADFD);
        }
        sfs::rwf_check(sqe.op_flags)?;
        let want = if sqe.opcode == OP_READV {
            uaccess::read::<u64>(sqe.addr + 8)?
        } else {
            sqe.len as u64
        };
        let b = self.pick(sqe, want)?;
        let off = (sqe.off != u64::MAX).then_some(sqe.off as i64);
        match sfs::file_rw(f, false, false, b.addr, b.len, off, 0) {
            Ok(n) if !multi => Ok(Outcome::Done(n as i32, self.used(sqe, b, n as u32))),
            Ok(n) if n > 0 => {
                let flags = self.used(sqe, b, n as u32);
                if !self.post_more(sqe, n as i32, flags) {
                    return Ok(Outcome::Done(n as i32, flags));
                }
                Err(EAGAIN)
            }
            // A failed read reports and loses a list's buffer; a ring's
            // stays, unreported.
            Err(e) if !multi && e != EAGAIN && !b.ring => {
                Ok(Outcome::Done(-e.0, self.used(sqe, b, 0)))
            }
            r => {
                self.unpick(sqe, b);
                r.map(|n| Outcome::Done(n as i32, 0))
            }
        }
    }

    fn send(&self, sqe: &Sqe, f: &Arc<File>) -> KResult<Outcome> {
        f.node.as_socket().ok_or(ENOTSOCK)?;
        let b = if sqe.select() {
            Some(self.pick(sqe, sqe.len as u64)?)
        } else {
            None
        };
        let (addr, len) = match b {
            // Linux sends all of a list's buffer, whatever the length.
            Some(b) if !b.ring => (b.addr, b.full as u64),
            Some(b) => (b.addr, b.len),
            None => (sqe.addr, sqe.len as u64),
        };
        // addr2 and addr_len: a destination.
        let flags = sqe.op_flags | MSG_NOSIGNAL;
        let alen = sqe.file_index as u16 as u32;
        let res = match net::sendto_file(f, addr, len, flags, sqe.off, alen) {
            Ok(n) => n as i32,
            Err(EAGAIN) => {
                if let Some(b) = b {
                    self.unpick(sqe, b);
                }
                return Err(EAGAIN);
            }
            Err(e) => -e.0,
        };
        // Sent or failed, the buffer is used.
        let flags = b.map_or(0, |b| self.used(sqe, b, res.max(0) as u32));
        Ok(Outcome::Done(res, flags))
    }

    fn accept(&self, sqe: &Sqe, f: &Arc<File>) -> KResult<Outcome> {
        let more = || {
            let left =
                f.node.as_socket().is_some_and(|s| s.is_tcp()) && f.node.poll() & POLLIN != 0;
            if left { CQE_F_SOCK_NONEMPTY } else { 0 }
        };
        loop {
            let take = || net::accept_file(f, sqe.addr, sqe.off, sqe.op_flags);
            let fd = self.direct(sqe, take)? as i32;
            let flags = more();
            if sqe.ioprio & ACCEPT_MULTISHOT == 0 || !self.post_more(sqe, fd, flags) {
                return Ok(Outcome::Done(fd, flags));
            }
        }
    }

    /// PROVIDE_BUFFERS and REMOVE_BUFFERS.
    fn buffers(&self, sqe: &Sqe) -> KResult<u64> {
        let mut i = self.inner.lock();
        let n = sqe.fd as u32;
        if sqe.opcode == OP_REMOVE_BUFFERS {
            return match i.groups.get_mut(&sqe.buf_index).ok_or(ENOENT)? {
                Group::List(l) => {
                    let n = l.len().min(n as usize);
                    l.drain(..n);
                    Ok(n as u64)
                }
                Group::Ring(_) => Err(EINVAL),
            };
        }
        let g = i
            .groups
            .entry(sqe.buf_index)
            .or_insert_with(|| Group::List(VecDeque::new()));
        let Group::List(l) = g else {
            return Err(EINVAL);
        };
        let len = sqe.len.min(uaccess::MAX_RW_COUNT as u32);
        for k in 0..n {
            // struct io_buffer_list counts them in 16 bits.
            if l.len() >= u16::MAX as usize {
                return if k > 0 { Ok(0) } else { Err(EOVERFLOW) };
            }
            let addr = sqe.addr + k as u64 * sqe.len as u64;
            l.push_back((addr, len, (sqe.off + k as u64) as u16));
        }
        Ok(0)
    }

    fn issue_inner(&self, sqe: &Sqe, held: Option<&Arc<File>>) -> KResult<Outcome> {
        let r = sqe.stable(|| self.attempt(sqe, held));
        self.bury();
        r
    }

    /// Close the files taken out of the table.
    fn bury(&self) {
        let dead = core::mem::take(&mut self.inner.lock().dead);
        drop(dead);
    }

    fn attempt(&self, sqe: &Sqe, held: Option<&Arc<File>>) -> KResult<Outcome> {
        let done = |r: KResult<u64>| -> KResult<Outcome> { Ok(Outcome::Done(r? as i32, 0)) };
        let fd = sqe.fd;
        let file = || match held {
            Some(f) => Ok(f.clone()),
            None => self.file(&self.inner.lock(), sqe),
        };
        if self.needs(sqe).is_some() {
            let f = file()?;
            match sqe.opcode {
                OP_RECV | OP_RECVMSG => return self.recv(sqe, &f),
                OP_SEND => return self.send(sqe, &f),
                OP_ACCEPT => return self.accept(sqe, &f),
                _ if sqe.select() => return self.read_picked(sqe, &f),
                _ => {}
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
                let f = file()?;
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
                done(sfs::file_rw(
                    &f,
                    write,
                    vec,
                    sqe.addr,
                    sqe.len as u64,
                    off,
                    sqe.op_flags,
                ))
            }
            OP_FSYNC => {
                if sqe.op_flags & !1 != 0 {
                    return Err(EINVAL);
                }
                let f = file()?;
                f.node.fsync()?;
                done(Ok(0))
            }
            OP_SYNC_FILE_RANGE => done(sfs::sync_file_range_file(
                &*file()?,
                sqe.off as i64,
                sqe.len as i64,
                sqe.op_flags,
            )),
            OP_FALLOCATE => done(sfs::fallocate_file(
                &*file()?,
                sqe.len as i32,
                sqe.off as i64,
                sqe.addr as i64,
            )),
            OP_OPENAT => {
                let flags = sqe.op_flags | 0o100000;
                done(self.direct(sqe, || sfs::sys_openat(fd, sqe.addr, flags, sqe.len)))
            }
            OP_OPENAT2 => {
                let len = sqe.len as u64;
                done(self.direct(sqe, || sfs::sys_openat2(fd, sqe.addr, sqe.off, len)))
            }
            OP_CLOSE => {
                if sqe.file_index != 0 {
                    let k = sqe.file_index as usize - 1;
                    self.inner.lock().empty(k)?;
                    return done(Ok(0));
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
            OP_FADVISE => done(sfs::fadvise_file(
                &*file()?,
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
                done(sfs::ftruncate_file(&file()?, sqe.off as i64))
            }
            OP_FGETXATTR | OP_GETXATTR | OP_FSETXATTR | OP_SETXATTR => {
                use crate::syscall::xattr::{Target, sys_getxattr, sys_setxattr};
                let t = if matches!(sqe.opcode, OP_FGETXATTR | OP_FSETXATTR) {
                    Target::File(file()?)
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
            OP_SENDMSG => done(net::sendmsg_file(
                &*file()?,
                sqe.addr,
                sqe.op_flags | MSG_NOSIGNAL,
            )),
            OP_CONNECT => done(net::connect_file(&*file()?, sqe.addr, sqe.off as u32)),
            OP_SHUTDOWN => done(net::shutdown_file(&*file()?, sqe.len)),
            OP_SOCKET => {
                let make = || net::sys_socket(fd as u32, sqe.off as u32, sqe.len);
                done(self.direct(sqe, make))
            }
            OP_BIND => done(net::bind_file(&*file()?, sqe.addr, sqe.off as u32)),
            OP_LISTEN => done(net::listen_file(&*file()?, sqe.len as i32)),
            OP_EPOLL_WAIT => {
                let n = sfs::epoll_events(&file()?, sqe.addr, sqe.len as i32, |ep, n| {
                    ep.wait(n, Some(0))
                })?;
                if n == 0 {
                    return Err(EAGAIN);
                }
                done(Ok(n))
            }
            OP_FUTEX_WAIT => {
                let h = futex::hold(sqe.addr, sqe.off, sqe.addr3, fd as u32)?;
                Ok(Outcome::Later(Wait::Futex(h)))
            }
            OP_FUTEX_WAITV => {
                let h = futex::holdv(sqe.addr, sqe.len)?;
                Ok(Outcome::Later(Wait::Futex(h)))
            }
            OP_FUTEX_WAKE => done(futex::sys_futex_wake(
                sqe.addr,
                sqe.addr3,
                sqe.off as i32,
                fd as u32,
            )),
            OP_WAITID => {
                let r = match ChildWait::start(sqe.len as i32, fd, sqe.file_index as i32) {
                    Ok(w) => match w.take() {
                        Some(r) => r,
                        None => return Ok(Outcome::Later(Wait::Child(w))),
                    },
                    // No such process: told as no such child.
                    Err(ECHILD) => Err(ECHILD),
                    Err(e) => return Err(e),
                };
                tell_waitid(&r, sqe.off)?;
                done(r.map(|_| 0))
            }
            OP_EPOLL_CTL => done(sfs::sys_epoll_ctl(
                fd,
                sqe.len as i32,
                sqe.off as i32,
                sqe.addr,
            )),
            OP_TEE | OP_SPLICE => {
                let flags = sqe.op_flags & !SPLICE_IN_FIXED;
                let mut from = sqe.clone();
                from.fd = sqe.file_index as i32;
                from.flags = match sqe.op_flags & SPLICE_IN_FIXED {
                    0 => 0,
                    _ => SQE_FIXED_FILE,
                };
                let dst = file()?;
                let src = self.file(&self.inner.lock(), &from)?;
                if [&src, &dst].iter().any(|f| f.flags() & O_PATH != 0) {
                    return Err(EBADF);
                }
                let len = sqe.len as usize;
                if len == 0 {
                    return done(Ok(0));
                }
                if sqe.opcode == OP_TEE {
                    return done(sfs::tee_files(&src, &dst, len, flags));
                }
                let at = |o: u64| (o != u64::MAX).then_some(o as i64);
                let mut offs = [at(sqe.addr), at(sqe.off)];
                done(sfs::splice_files(&src, &dst, &mut offs, len, flags))
            }
            OP_FIXED_FD_INSTALL => done(sfs::install_fd(file()?, sqe.op_flags & 1 == 0)),
            OP_PROVIDE_BUFFERS | OP_REMOVE_BUFFERS => done(self.buffers(sqe)),
            OP_PIPE if sqe.file_index != 0 => done(self.pipe_direct(sqe)),
            OP_PIPE => done(sfs::sys_pipe2(sqe.addr, sqe.op_flags)),
            OP_FILES_UPDATE => {
                let mut i = self.inner.lock();
                let n = match sqe.off as u32 {
                    ANY_SLOT => self.files_add(&mut i, sqe.addr, sqe.len)?,
                    off => self.files_update(&mut i, off, sqe.addr, sqe.len)?,
                };
                done(Ok(n))
            }
            OP_MSG_RING => {
                let f = file()?;
                let target = f.node.as_any().downcast_ref::<Ring>().ok_or(EBADFD)?;
                let fl = sqe.op_flags;
                if fl & !(MSG_RING_CQE_SKIP | MSG_RING_FLAGS_PASS) != 0 {
                    return Err(EINVAL);
                }
                if target.inner.lock().disabled {
                    return Err(EBADFD);
                }
                if sqe.addr == 1 {
                    let r = self.send_file(sqe, target);
                    target.bury();
                    target.commit();
                    return done(r);
                }
                // IORING_MSG_DATA; the flags passed are where the slot is.
                let pass = fl == MSG_RING_FLAGS_PASS;
                if sqe.addr != 0 || sqe.addr3 != 0 || !pass && (fl != 0 || sqe.file_index != 0) {
                    return Err(EINVAL);
                }
                {
                    let mut ti = target.inner.lock();
                    target.post(&mut ti, sqe.off, sqe.len as i32, sqe.file_index);
                }
                target.commit();
                done(Ok(0))
            }
            OP_POLL_ADD => {
                let f = file()?;
                let multi = sqe.len & 1 != 0;
                if sqe.len & !1 != 0 {
                    return Err(EINVAL);
                }
                let ev = sqe.op_flags as u16 | UNASKED | crate::fs::POLLRDHUP;
                if multi && let Some(w) = crate::epoll::Watch::new(&f, ev) {
                    return Ok(Outcome::Later(Wait::Poll(f, ev, Shots::Told(w))));
                }
                // First: a change meanwhile is looked for again.
                let generation = crate::task::wait::poll_generation();
                let m = f.poll() & ev;
                if m != 0 && !multi {
                    return done(Ok(m as u64));
                }
                if m != 0 && !self.post_more(sqe, m as i32, 0) {
                    return done(Ok(m as u64));
                }
                let shots = if multi {
                    Shots::Any(generation)
                } else {
                    Shots::One
                };
                Ok(Outcome::Later(Wait::Poll(f, ev, shots)))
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
                let deadline = sqe.deadline()?;
                let count = if sqe.off != 0 && sqe.op_flags & TIMEOUT_MULTISHOT == 0 {
                    Some(self.inner.lock().cq_seq + sqe.off)
                } else {
                    None
                };
                Ok(Outcome::Later(Wait::Timeout(Some(deadline), count)))
            }
            OP_TIMEOUT_REMOVE => {
                if sqe.op_flags & TIMEOUT_UPDATES != 0 {
                    return done(self.update_timeout(sqe));
                }
                done(self.cancel(|p| p.runs() && p.sqe.user_data == sqe.addr))
            }
            OP_ASYNC_CANCEL => {
                let fixed = sqe.flags & SQE_FIXED_FILE != 0;
                let flags = sqe.op_flags | if fixed { CANCEL_FD_FIXED } else { 0 };
                done(self.cancel_by(flags, sqe.addr, sqe.fd, sqe.len as u8))
            }
            OP_LINK_TIMEOUT => {
                // Reached only when not linked behind a request.
                Err(EINVAL)
            }
            _ => Err(EINVAL),
        }
    }

    /// Give a waiting timeout another time (io_timeout_update): it no longer
    /// counts completions, and repeats after that time.
    fn update_timeout(&self, sqe: &Sqe) -> KResult<u64> {
        let ns = sqe.stable(|| read_timespec(sqe.off))?;
        let link = sqe.op_flags & LINK_TIMEOUT_UPDATE != 0;
        {
            let mut i = self.inner.lock();
            let its =
                |p: &Pending| p.runs() && p.sqe.user_data == sqe.addr && (p.guards != 0) == link;
            let k = i.pending.iter().position(its).ok_or(ENOENT)?;
            // Now the last of its name.
            let mut p = i.pending.remove(k);
            let real = p.sqe.op_flags & 8 != 0;
            p.wait = Wait::Timeout(Some(due(ns, sqe.op_flags & 1 != 0, real)), None);
            p.every = Some(ns);
            i.pending.push(p);
        }
        // Who waits may have to wake up sooner.
        poll_wake();
        Ok(0)
    }

    /// Remove the first pending request matching, completing it with
    /// -ECANCELED (and its chain).
    fn cancel(&self, mut m: impl FnMut(&Pending) -> bool) -> KResult<u64> {
        let mut i = self.inner.lock();
        let k = (i.pending.iter())
            .position(|p| p.guards == 0 && m(p))
            .ok_or(ENOENT)?;
        self.cancel_at(&mut i, k);
        Ok(0)
    }

    /// Cancel by IORING_ASYNC_CANCEL_* keys (io_try_cancel): the number of
    /// requests with ALL or ANY, else 0 for the first.
    fn cancel_by(&self, flags: u32, addr: u64, fd: i32, op: u8) -> KResult<u64> {
        let mut i = self.inner.lock();
        let file = match flags & (CANCEL_FD | CANCEL_FD_FIXED) {
            CANCEL_FD => Some(sfs::file(fd)?),
            f if f & CANCEL_FD != 0 => Some(
                (i.files.as_ref())
                    .and_then(|t| t.get(fd as u32 as usize)?.clone())
                    .ok_or(EBADF)?,
            ),
            _ => None,
        };
        // As Linux's table goes: by a hash of the user data, the newest
        // first in each bucket; then what has no file: waits for children
        // and futexes, the newest first, and timeouts.
        const CHILDREN: u8 = 1;
        const FUTEXES: u8 = 2;
        let bits = (self.cq_entries.ilog2().saturating_sub(5)).clamp(1, 8);
        let bucket = |u: u64| u.wrapping_mul(0x61c8_8646_80b5_83eb) >> (64 - bits);
        let by_data = flags & (CANCEL_FD | CANCEL_OP) == 0 || flags & CANCEL_USERDATA != 0;
        let mut found = Vec::new();
        for (k, p) in i.pending.iter().enumerate().filter(|x| x.1.guards == 0) {
            if p.woken() {
                continue;
            }
            let on = p.on();
            let hit = match (flags & CANCEL_ANY != 0, &file, on) {
                (_, Some(_), None) => false,
                (true, ..) => true,
                (_, Some(want), Some(f)) if !Arc::ptr_eq(want, f) => false,
                _ => {
                    (flags & CANCEL_OP == 0 || p.sqe.opcode == op)
                        && (!by_data || p.sqe.user_data == addr)
                }
            };
            if hit && (p.runs() || !matches!(p.wait, Wait::Timeout(..))) {
                let order = match &p.wait {
                    Wait::Ready(..) | Wait::Poll(..) => {
                        (0, bucket(p.sqe.user_data), usize::MAX - k)
                    }
                    Wait::Child(_) => (CHILDREN, 0, usize::MAX - k),
                    Wait::Futex(_) => (FUTEXES, 0, usize::MAX - k),
                    Wait::Timeout(..) => (3, 0, k),
                };
                found.push((order, p.sqe.uid));
            }
        }
        found.sort_unstable();
        let all = flags & (CANCEL_ALL | CANCEL_ANY) != 0;
        if !all {
            found.truncate(1);
            found.first().ok_or(ENOENT)?;
        }
        for &(_, uid) in &found {
            if let Some(k) = i.pending.iter().position(|p| p.sqe.uid == uid) {
                self.cancel_at(&mut i, k);
            }
        }
        let of = |c: u8| found.iter().filter(|x| x.0.0 == c).count() as u64;
        let lists = [of(CHILDREN), of(FUTEXES)];
        // Linux counts each of those lists once, but every one it finds
        // without CANCEL_ALL; and tells of one of the others as 0.
        Ok(match (all, flags & CANCEL_ALL != 0) {
            (false, _) => lists.iter().sum(),
            (true, false) => found.len() as u64,
            (true, true) => {
                let many: u64 = lists.iter().map(|&n| n.saturating_sub(1)).sum();
                found.len() as u64 - many
            }
        })
    }

    /// IORING_REGISTER_SYNC_CANCEL (struct io_uring_sync_cancel_reg).
    /// Nothing is ever running that it would have to wait for.
    fn sync_cancel(&self, arg: u64) -> KResult<u64> {
        let r: [u64; 8] = uaccess::read(arg)?;
        let (fd, flags) = (r[1] as i32, (r[1] >> 32) as u32);
        if flags & !CANCEL_FLAGS != 0 || r[4] >> 8 != 0 || r[5..].iter().any(|&x| x != 0) {
            return Err(EINVAL);
        }
        let n = self.cancel_by(flags, r[0], fd, r[4] as u8)?;
        // Else by the submitter, when it asks for events.
        if self.flags & SETUP_DEFER_TASKRUN == 0 {
            self.post_later();
            self.resume();
            self.commit();
        }
        Ok(n)
    }

    fn cancel_at(&self, i: &mut Inner, k: usize) {
        // Woken meanwhile: that is its result.
        if let Wait::Futex(h) = &i.pending[k].wait
            && h.stop().is_some()
        {
            return;
        }
        let p = i.pending.remove(k);
        let res = -ECANCELED.0;
        i.later
            .push((p.sqe.user_data, p.sqe.cancelled(), p.sqe.info()));
        if let Some(u) = i.disarm(p.sqe.uid) {
            i.later.push((u, res, None));
        }
        if p.sqe.goes_on() {
            if !p.chain.is_empty() {
                i.resume.push_back(p.chain);
            }
            return;
        }
        i.fail_links(&p.sqe, p.chain);
    }

    fn files_update(&self, i: &mut Inner, off: u32, fds: u64, n: u32) -> KResult<u64> {
        const SKIP: i32 = -2;
        let len = i.files.as_ref().ok_or(ENXIO)?.len();
        if off.checked_add(n).ok_or(EOVERFLOW)? as usize > len {
            return Err(EINVAL);
        }
        for k in 0..n {
            let r = uaccess::read(fds + k as u64 * 4).and_then(|fd: i32| {
                if fd == SKIP {
                    return Ok(());
                }
                // Emptied also when the descriptor is bad.
                let _ = i.empty((off + k) as usize);
                if fd == -1 {
                    return Ok(());
                }
                i.place(sfs::file(fd)?, off + k + 1).map(|_| ())
            });
            match r {
                Err(_) if k > 0 => return Ok(k as u64),
                r => r?,
            }
        }
        Ok(n as u64)
    }

    /// FILES_UPDATE with IORING_FILE_INDEX_ALLOC: the slots taken replace
    /// the descriptors.
    fn files_add(&self, i: &mut Inner, fds: u64, n: u32) -> KResult<u64> {
        i.files.as_ref().ok_or(ENXIO)?;
        for k in 0..n {
            let at = fds + k as u64 * 4;
            let r = (uaccess::read(at))
                .and_then(sfs::file)
                .and_then(|f| i.place(f, ANY_SLOT))
                .and_then(|slot| {
                    uaccess::write::<i32>(at, slot as i32).inspect_err(|_| {
                        let _ = i.empty(slot as usize);
                    })
                });
            match r {
                Err(_) if k > 0 => return Ok(k as u64),
                r => r?,
            }
        }
        Ok(n as u64)
    }

    /// Run `op`, which makes a file: a descriptor, or with `file_index`
    /// set, an entry of the table.
    fn direct(&self, sqe: &Sqe, op: impl FnOnce() -> KResult<u64>) -> KResult<u64> {
        if sqe.file_index == 0 {
            return op();
        }
        let slot = &crate::task::current().direct;
        *slot.lock() = Some(Vec::new());
        let r = op();
        let f = slot.lock().take().and_then(|mut v| v.pop());
        r?;
        self.inner.lock().place(f.ok_or(EBADF)?, sqe.file_index)
    }

    /// PIPE with `file_index` set: its ends in the table.
    fn pipe_direct(&self, sqe: &Sqe) -> KResult<u64> {
        let [r, w] = sfs::pipe_files(sqe.op_flags)?;
        let ix = sqe.file_index;
        let mut i = self.inner.lock();
        let at = |ix: u32, got: u64| match ix {
            ANY_SLOT => got as i32,
            _ => ix as i32 - 1,
        };
        let a = at(ix, i.place(r, ix)?);
        let second = if ix == ANY_SLOT { ix } else { ix + 1 };
        let b = i.place(w, second).map(|got| at(second, got));
        let r = b.and_then(|b| {
            uaccess::write::<[i32; 2]>(sqe.addr, [a, b]).inspect_err(|_| {
                let _ = i.empty(b as usize);
            })
        });
        if r.is_err() {
            let _ = i.empty(a as usize);
        }
        r.map(|_| 0)
    }

    /// MSG_RING with IORING_MSG_SEND_FD: one of our registered files into
    /// `target`'s table.
    fn send_file(&self, sqe: &Sqe, target: &Ring) -> KResult<u64> {
        if sqe.len != 0 || core::ptr::eq(self, target) {
            return Err(EINVAL);
        }
        let f = {
            let i = self.inner.lock();
            let t = i.files.as_ref().ok_or(EBADF)?;
            t.get(sqe.addr3 as u32 as usize)
                .and_then(|f| f.clone())
                .ok_or(EBADF)?
        };
        let mut ti = target.inner.lock();
        // 0 is a slot too many: one before the first.
        let r = match sqe.file_index {
            0 => return Err(EINVAL),
            ix => ti.place(f, ix)?,
        };
        if sqe.op_flags & MSG_RING_CQE_SKIP == 0 {
            target.post(&mut ti, sqe.off, r as i32, 0);
        }
        Ok(r)
    }

    /// Complete `sqe` with `res`, then continue its chain: a failed link
    /// (or short read/write) cancels the rest unless hard-linked.
    fn done(
        &self,
        sqe: Sqe,
        (res, flags): (i32, u32),
        mut chain: VecDeque<Sqe>,
        link_timeout: Option<u64>,
    ) -> VecDeque<Sqe> {
        {
            let mut i = self.inner.lock();
            if !(res >= 0 && sqe.flags & SQE_CQE_SKIP_SUCCESS != 0) {
                self.post(&mut i, sqe.user_data, res, flags);
            }
            // Its link timeout, armed or not, is cancelled.
            let lt = i.disarm(sqe.uid).or(link_timeout);
            // These are task work on Linux.
            i.later.extend(lt.map(|u| (u, -ECANCELED.0, None)));
            let timed = sqe.opcode == OP_TIMEOUT
                && res == -ETIME.0
                && sqe.op_flags & TIMEOUT_ETIME_SUCCESS != 0;
            let broken = res < 0 && !timed && sqe.flags & SQE_IO_HARDLINK == 0;
            if broken {
                i.fail_links(&sqe, core::mem::take(&mut chain));
            }
        }
        chain
    }

    /// `done`, and run what is left of the chain.
    fn finish(
        &self,
        sqe: Sqe,
        r: (i32, u32),
        chain: VecDeque<Sqe>,
        deferred: &mut VecDeque<VecDeque<Sqe>>,
        link_timeout: Option<u64>,
    ) {
        let rest = self.done(sqe, r, chain, link_timeout);
        self.run_chain(rest, deferred, true, None);
    }

    /// Run a chain until it finishes, is deferred (io-wq class), or waits.
    fn run_chain(
        &self,
        mut chain: VecDeque<Sqe>,
        deferred: &mut VecDeque<VecDeque<Sqe>>,
        mut now: bool,
        mut held: Option<Arc<File>>,
    ) {
        let submitted = !now;
        // A loop: chains may be as long as the ring.
        while let Some(mut sqe) = chain.pop_front() {
            if !now || sqe.gone || sqe.leaving {
                // io_prep: errors found preparing the request fail it inline.
                let worker = |punt| punt || sqe.flags & SQE_ASYNC != 0 || may_sleep(sqe.opcode);
                let ok = match self.prep(&sqe) {
                    _ if sqe.gone => Err(EFAULT),
                    Ok(punt) if sqe.leaving && worker(punt) => Err(ECANCELED),
                    r => r,
                };
                match ok {
                    Err(e) => {
                        let lt = match chain.front() {
                            Some(t) if t.opcode == OP_LINK_TIMEOUT => {
                                chain.pop_front().map(|t| t.user_data)
                            }
                            _ => None,
                        };
                        chain = self.done(sqe, (-e.0, 0), chain, lt);
                        if submitted {
                            if !chain.is_empty() {
                                deferred.push_back(chain);
                            }
                            return;
                        }
                        (now, held) = (true, None);
                        continue;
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
            match self.issue(&mut sqe, held.take()) {
                Outcome::Done(r, flags) => {
                    let lt = link_timeout.map(|t| t.user_data);
                    chain = self.done(sqe, (r, flags), chain, lt);
                    // What is linked runs as task work: after the batch.
                    if submitted {
                        if !chain.is_empty() {
                            deferred.push_back(chain);
                        }
                        return;
                    }
                    now = true;
                }
                Outcome::Later(w) => {
                    let mut i = self.inner.lock();
                    if let Some(t) = link_timeout {
                        match t.deadline() {
                            Ok(at) => {
                                let w = Wait::Timeout(Some(at), None);
                                let mut p = Pending::new(t, w, VecDeque::new());
                                p.guards = sqe.uid;
                                i.pending.push(p);
                            }
                            Err(e) => self.post(&mut i, t.user_data, -e.0, 0),
                        }
                    }
                    i.pending.push(Pending::new(sqe, w, chain));
                    return;
                }
            }
        }
    }

    /// Whether a waiting request may proceed, or a timeout is due, for
    /// task work: multishot polls re-fire only in io_uring_enter and ring
    /// polls (the poll generation is global: any wakeup, e.g. a write to
    /// the console, would re-fire them on every return to user mode).
    fn ready(&self) -> bool {
        self.may_run(&self.inner.lock(), false)
    }

    /// Whether a DEFER_TASKRUN ring has work waiting (io_has_work), as its
    /// polls say; IORING_SQ_TASKRUN and the eventfd are for what there is to
    /// run. With no ring locked.
    fn has_work(&self) -> bool {
        let mut i = self.inner.lock();
        let run = self.may_run(&i, true);
        let has = run || !i.overflow.is_empty();
        // Others see only their own requests: they don't take it back, unless
        // the submitter is gone.
        let by = self.submitter.load(Ordering::Relaxed);
        let its = by == 0 || by == crate::task::current().tid();
        if !has && !its {
            return self.work.load(Ordering::Relaxed);
        }
        if self.flags & SETUP_TASKRUN_FLAG != 0 && (run || its) {
            self.set_flag(R_SQ_FLAGS, SQ_TASKRUN, run);
        }
        let new = !self.work.swap(has, Ordering::Relaxed) && has;
        let tell = run && !i.efd_told;
        // Only the submitter knows that nothing waits.
        i.efd_told = run || i.efd_told && !its;
        i.efd_due |= tell;
        drop(i);
        if new {
            self.head.tell_by_ring(POLLIN);
            poll_wake();
        }
        if tell {
            self.commit();
        }
        has
    }

    /// Whether an eventfd is to be told of deferred work.
    fn tells(&self) -> bool {
        self.flags & SETUP_DEFER_TASKRUN != 0
            && matches!(self.inner.lock().eventfd, Some((_, false)))
    }

    /// The caller, whose requests were cancelled, submits no more.
    fn leave(&self) {
        let tid = crate::task::current().tid();
        let was = (self.submitter).compare_exchange(tid, 0, Ordering::Relaxed, Ordering::Relaxed);
        if was.is_ok() && self.flags & SETUP_DEFER_TASKRUN != 0 {
            self.has_work();
        }
    }

    /// Whether the caller may submit, and on a DEFER_TASKRUN ring run work.
    fn allowed(&self) -> KResult<()> {
        match self.issuer.load(Ordering::Relaxed) {
            0 => Ok(()),
            t if t == crate::task::current().tid() => Ok(()),
            _ => Err(EEXIST),
        }
    }

    /// `multi`: also what makes a multishot poll fire again.
    fn may_run(&self, i: &Inner, multi: bool) -> bool {
        let now = crate::arch::time::monotonic_ns();
        let generation = crate::task::wait::poll_generation();
        if !i.later.is_empty() || i.resume.iter().any(ours) {
            return true;
        }
        let mut waiting = i.pending.iter().filter(|p| p.sqe.ours());
        waiting.any(|p| match &p.wait {
            Wait::Ready(f, ev, g) => *g < generation && p.poll(f, *ev | UNASKED) != 0,
            Wait::Poll(..) => p.polled(|g| multi && g != generation) != 0,
            Wait::Timeout(Some(d), _) => *d <= now,
            Wait::Timeout(None, _) => false,
            Wait::Futex(h) => h.woken().is_some(),
            Wait::Child(c) => c.ready(),
        })
    }

    /// Retry waiting requests that may now proceed; expire timeouts.
    fn progress(&self) {
        // First, as more may come meanwhile.
        self.work.store(false, Ordering::Relaxed);
        self.inner.lock().efd_told = false;
        if self.flags & SETUP_TASKRUN_FLAG != 0 {
            self.set_flag(R_SQ_FLAGS, SQ_TASKRUN, false);
        }
        self.run_pending(false);
        // Someone else looked meanwhile, maybe at what has run now.
        if self.work.load(Ordering::Relaxed) {
            self.has_work();
        }
    }

    /// `task_work`: as task work (no multishot re-fires, see `ready`).
    fn run_pending(&self, task_work: bool) {
        working(|| self.run_ready(task_work))
    }

    fn run_ready(&self, task_work: bool) {
        let now = crate::arch::time::monotonic_ns();
        let generation = crate::task::wait::poll_generation();
        let mut deferred = VecDeque::new();
        // The requests one file woke, and what a poll was told then: the
        // newest is tried first, and who gets nothing waits again, behind.
        let mut woken: Vec<(u64, u16)> = Vec::new();
        loop {
            // Take one ready request out, run it unlocked.
            let (next, told) = {
                let mut i = self.inner.lock();
                // What it is ready for: asked once, as that may use it up.
                let ask = |p: &Pending| match &p.wait {
                    _ if !p.sqe.ours() => 0,
                    Wait::Ready(f, ev, g) if *g < generation => p.poll(f, *ev | UNASKED),
                    Wait::Ready(..) => 0,
                    Wait::Poll(..) => p.polled(|g| !task_work && g != generation),
                    Wait::Timeout(d, _) => d.is_some_and(|d| d <= now) as u16,
                    Wait::Futex(h) => h.woken().is_some() as u16,
                    Wait::Child(c) => c.ready() as u16,
                };
                if let Some(&(uid, told)) = woken.last() {
                    let k = i.pending.iter().position(|p| p.sqe.uid == uid);
                    // A poll was told; what is to be retried looks again.
                    if let Some(k) = k
                        && matches!(i.pending[k].wait, Wait::Ready(..))
                        && ask(&i.pending[k]) == 0
                    {
                        i.wait_again(&mut woken, |p| {
                            matches!(p.wait, Wait::Ready(..)) && ask(p) == 0
                        });
                        continue;
                    }
                    woken.pop();
                    let Some(k) = k else { continue };
                    (i.pending.remove(k), told)
                } else {
                    let mut all = i.pending.iter().enumerate();
                    let first = all.find_map(|(k, p)| match ask(p) {
                        0 => None,
                        m => Some((k, m)),
                    });
                    let Some((mut k, told)) = first else { break };
                    let p = &i.pending[k];
                    if let Some(f) = p.on() {
                        let same =
                            |p: &Pending| p.on().is_some_and(|o| Arc::ptr_eq(&o.node, &f.node));
                        if f.node.poll_takes() {
                            // Only one is told: the newest that may be now.
                            let may = |p: &&Pending| match &p.wait {
                                _ if !same(p) || !p.sqe.ours() => false,
                                Wait::Poll(_, ev, Shots::Any(g)) => {
                                    !task_work && *g != generation && told & (*ev | UNASKED) != 0
                                }
                                Wait::Poll(_, ev, _) => told & (*ev | UNASKED) != 0,
                                _ => false,
                            };
                            let had = p.told.swap(0, Ordering::Relaxed);
                            let to = i.pending.iter().rfind(may).unwrap_or(p);
                            to.told.fetch_or(had, Ordering::Relaxed);
                            woken.push((to.sqe.uid, told));
                            continue;
                        }
                        woken.push((p.sqe.uid, told));
                        for (_, p) in all {
                            if same(p) {
                                match ask(p) {
                                    0 => {}
                                    m => woken.push((p.sqe.uid, m)),
                                }
                            }
                        }
                        continue;
                    }
                    // The newest wait for a child gets it.
                    if matches!(p.wait, Wait::Child(_)) {
                        let child = |p: &Pending| matches!(p.wait, Wait::Child(_)) && ask(p) != 0;
                        k = i.pending.iter().rposition(child).unwrap_or(k);
                    }
                    (i.pending.remove(k), 0)
                }
            };
            match next.wait {
                Wait::Ready(..) | Wait::Poll(..) | Wait::Child(_) if next.sqe.gone => {
                    let r = (next.sqe.cancelled(), flags_of(&next.sqe.info()));
                    self.finish(next.sqe, r, next.chain, &mut deferred, None);
                }
                Wait::Ready(f, ..) => {
                    let mut chain = next.chain;
                    chain.push_front(next.sqe);
                    self.run_chain(chain, &mut deferred, true, Some(f));
                }
                Wait::Poll(ref f, ev, ref shots) => {
                    let (mut multi, mut none) = (true, false);
                    match shots {
                        Shots::One => multi = false,
                        Shots::Any(_) => {}
                        // Told by a completion, it could go on for ever.
                        Shots::Told(w) => (multi, none) = (!w.take(None), true),
                    }
                    // One that is told of changes: also of those since.
                    let m = match shots {
                        Shots::Told(_) => told | next.poll(f, ev),
                        _ => told,
                    };
                    none &= m == 0;
                    if none || multi && self.post_more(&next.sqe, m as i32, 0) {
                        let wait = match next.wait {
                            Wait::Poll(f, ev, Shots::Any(_)) => {
                                Wait::Poll(f, ev, Shots::Any(generation))
                            }
                            w => w,
                        };
                        (self.inner.lock().pending).push(Pending::new(next.sqe, wait, next.chain));
                    } else {
                        self.finish(next.sqe, (m as i32, 0), next.chain, &mut deferred, None);
                    }
                }
                Wait::Futex(ref h) => {
                    let r = h.woken().unwrap_or(0) as i32;
                    self.finish(next.sqe, (r, 0), next.chain, &mut deferred, None);
                }
                Wait::Child(ref c) => {
                    let Some(r) = c.take() else {
                        self.inner.lock().pending.push(next);
                        continue;
                    };
                    let r = match tell_waitid(&r, next.sqe.off).and(r) {
                        Ok(_) => 0,
                        Err(e) => -e.0,
                    };
                    self.finish(next.sqe, (r, 0), next.chain, &mut deferred, None);
                }
                Wait::Timeout(..) => {
                    let etime = -ETIME.0;
                    // A link timeout cancels the request it guards.
                    if next.guards != 0 {
                        let guarded = {
                            let mut i = self.inner.lock();
                            // One woken meanwhile has its result.
                            let k = i.pending.iter().position(|p| {
                                p.sqe.uid == next.guards
                                    && !matches!(&p.wait,
                                        Wait::Futex(h) if h.stop().is_some())
                            });
                            let r = if k.is_some() { etime } else { -ENOENT.0 };
                            self.post(&mut i, next.sqe.user_data, r, 0);
                            k.map(|k| i.pending.remove(k))
                        };
                        if let Some(p) = guarded {
                            let info = p.sqe.info();
                            let r = untold(p.sqe.cancelled(), &info);
                            let mut i = self.inner.lock();
                            self.post(&mut i, p.sqe.user_data, r, flags_of(&info));
                            if p.sqe.goes_on() {
                                i.resume.push_back(p.chain);
                            } else {
                                i.fail_links(&p.sqe, p.chain);
                            }
                        }
                    } else if next.sqe.op_flags & TIMEOUT_MULTISHOT != 0
                        && next.sqe.off != 1
                        && let Ok(at) = match next.every {
                            Some(ns) => Ok(due(ns, false, false)),
                            None => next.sqe.deadline(),
                        }
                        && self.post_more(&next.sqe, etime, 0)
                    {
                        let mut next = next;
                        next.sqe.off = next.sqe.off.saturating_sub(1);
                        next.wait = Wait::Timeout(Some(at), None);
                        self.inner.lock().pending.push(next);
                    } else {
                        self.finish(next.sqe, (etime, 0), next.chain, &mut deferred, None);
                    }
                }
            }
        }
        while let Some(c) = deferred.pop_front() {
            self.run_chain(c, &mut deferred, true, None);
            // The next may sleep.
            self.post_later();
        }
        self.post_later();
        self.resume();
        self.commit();
    }

    /// Cancel what `m` finds of the requests `its`. What is hard-linked
    /// behind runs, if it needs no worker thread.
    fn cancel_all(&self, its: &dyn Fn(&Sqe) -> bool, m: &dyn Fn(&Pending) -> bool) {
        loop {
            {
                let mut i = self.inner.lock();
                let waits = |p: &Pending| p.guards == 0 && its(&p.sqe) && (p.woken() || m(p));
                while let Some(k) = i.pending.iter().position(waits) {
                    if i.pending[k].woken() {
                        // Done, before: tell so.
                        let p = i.pending.remove(k);
                        let lt = i.disarm(p.sqe.uid);
                        let r = p.result();
                        i.later.push((p.sqe.user_data, r, None));
                        i.later.extend(lt.map(|u| (u, -ECANCELED.0, None)));
                        i.resume.push_back(p.chain);
                    } else {
                        self.cancel_at(&mut i, k);
                    }
                }
            }
            self.post_later();
            let mut chains = {
                let mut i = self.inner.lock();
                let front = |c: &VecDeque<Sqe>| c.front().is_none_or(its);
                let (chains, kept): (VecDeque<_>, VecDeque<_>) =
                    core::mem::take(&mut i.resume).into_iter().partition(front);
                i.resume = kept;
                chains
            };
            if chains.is_empty() {
                break;
            }
            for s in chains.iter_mut().flatten() {
                s.leaving = true;
            }
            for c in chains {
                self.run_chain(c, &mut VecDeque::new(), true, None);
            }
        }
        self.commit();
    }

    fn next_deadline(&self) -> Option<u64> {
        self.inner
            .lock()
            .pending
            .iter()
            .filter(|p| p.sqe.ours())
            .filter_map(|p| match p.wait {
                Wait::Timeout(d, _) => d,
                _ => None,
            })
            .min()
    }

    /// Consume up to `n` SQEs from the SQ ring.
    fn submit(&self, n: u32) -> KResult<u32> {
        working(|| self.submit_batch(n))
    }

    /// The end of a chain with a bad request, `l`: the first is told of at
    /// once, the others, up to `told` in all, as task work.
    fn post_chain(&self, l: &mut Vec<(u64, i32)>, told: usize) {
        let mut l = l.drain(..).take(told);
        let mut i = self.inner.lock();
        if let Some((u, r)) = l.next() {
            self.post(&mut i, u, r, 0);
        }
        i.later.extend(l.map(|(u, r)| (u, r, None)));
    }

    fn submit_batch(&self, n: u32) -> KResult<u32> {
        let mut submitted = 0;
        let mut deferred: VecDeque<VecDeque<Sqe>> = VecDeque::new();
        let mut chain: VecDeque<Sqe> = VecDeque::new();
        // A chain with a bad request: all there is to tell.
        let mut bad: Vec<(u64, i32)> = Vec::new();
        // How many of it are told of, and the chain's last request.
        let mut told = usize::MAX;
        let mut last = None;
        // What is there now (io_submit_sqes).
        let n = {
            let i = self.inner.lock();
            n.min(self.r32(R_SQ_TAIL).wrapping_sub(i.sq_head))
                .min(self.sq_entries)
        };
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
                break;
            }
            let mut b = [0u8; 64];
            let src = ptr(&self.sqes, idx as u64 * 64);
            unsafe { core::ptr::copy_nonoverlapping(src, b.as_mut_ptr(), 64) };
            let mut sqe = Sqe::parse(&b);
            submitted += 1;
            // io_init_req: a bad request fails at submission, ending it
            // (unless IORING_SETUP_SUBMIT_ALL).
            // A LINK_TIMEOUT needs a request to guard, that has no other.
            let alone =
                sqe.opcode == OP_LINK_TIMEOUT && last.is_none_or(|op| op == OP_LINK_TIMEOUT);
            if last.is_none() {
                told = match sqe.flags & SQE_CQE_SKIP_SUCCESS {
                    0 => usize::MAX,
                    _ => 1,
                };
            }
            last = sqe.linked().then_some(sqe.opcode);
            let ok = sqe.validate().and_then(|_| sqe.prepare());
            if let Err(e) = ok.and(if alone { Err(EINVAL) } else { Ok(()) }) {
                bad.extend(chain.drain(..).map(|s| (s.user_data, -ECANCELED.0)));
                bad.push((sqe.user_data, -e.0));
                // Its chain is read to the end.
                if sqe.linked() {
                    continue;
                }
                self.post_chain(&mut bad, told);
                if self.flags & SETUP_SUBMIT_ALL == 0 {
                    break;
                }
                continue;
            }
            // The first one's link timeout isn't silenced with the others.
            if told == 1 && sqe.opcode == OP_LINK_TIMEOUT && bad.len() + chain.len() == 1 {
                told = 2;
            }
            let _ = SQE_IO_DRAIN;
            let linked = sqe.linked();
            if !bad.is_empty() {
                bad.push((sqe.user_data, -ECANCELED.0));
                if !linked {
                    self.post_chain(&mut bad, told);
                }
                continue;
            }
            chain.push_back(sqe);
            if !linked {
                let c = core::mem::take(&mut chain);
                self.run_chain(c, &mut deferred, false, None);
            }
        }
        self.post_chain(&mut bad, told);
        // A chain still open at the end of the batch runs as it is.
        if !chain.is_empty() {
            self.run_chain(chain, &mut deferred, false, None);
        }
        // Task work: what the batch cancelled.
        self.post_later();
        while let Some(c) = deferred.pop_front() {
            self.run_chain(c, &mut deferred, true, None);
            // The next may sleep.
            self.post_later();
        }
        self.resume();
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
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.head)
    }
    fn poll(&self) -> u16 {
        // Without the lock when another ring asks, or this one; and io_uring
        // work doesn't lead to more, that could go on without end.
        let t = crate::task::current();
        let mut m = 0;
        if !t.uring_check.load(Ordering::Relaxed) && !t.in_uring.load(Ordering::Relaxed) {
            if self.flags & SETUP_DEFER_TASKRUN == 0 {
                self.progress();
            } else if self.has_work() {
                m |= POLLIN | crate::fs::POLLRDNORM;
            }
        } else if self.work.load(Ordering::Relaxed) {
            m |= POLLIN | crate::fs::POLLRDNORM;
        }
        if self.r32(R_CQ_TAIL) != self.r32(R_CQ_HEAD) || self.r32(R_SQ_FLAGS) & SQ_CQ_OVERFLOW != 0
        {
            m |= POLLIN | crate::fs::POLLRDNORM;
        }
        if self.r32(R_SQ_HEAD).wrapping_add(self.sq_entries) != self.r32(R_SQ_TAIL) {
            m |= POLLOUT | crate::fs::POLLWRNORM;
        }
        m
    }
    fn mmap_node(&self, off: u64, _l: u64, _p: u32, _s: bool) -> KResult<Option<Arc<dyn Node>>> {
        if off & OFF_MASK != OFF_PBUF_RING {
            return Ok(None);
        }
        let bgid = ((off & !OFF_MASK) >> OFF_PBUF_SHIFT) as u16;
        match self.inner.lock().groups.get(&bgid) {
            Some(Group::Ring(BufRing {
                mem: BufMem::Kernel(p),
                ..
            })) => Ok(Some(p.clone())),
            // From io_uring_get_unmapped_area.
            _ => Err(ENOMEM),
        }
    }
    fn mmap_check(&self, off: u64, _len: u64) -> KResult<()> {
        match off & OFF_MASK {
            OFF_SQ_RING | OFF_CQ_RING | OFF_SQES | OFF_PBUF_RING => Ok(()),
            _ => Err(EINVAL),
        }
    }
    fn get_page(&self, idx: u64) -> KResult<crate::mm::frame::Page> {
        let off = idx * PAGE;
        let within = (off & !OFF_MASK) / PAGE;
        let frames = match off & OFF_MASK {
            OFF_SQ_RING | OFF_CQ_RING => &self.rings,
            OFF_SQES => &self.sqes,
            _ => return Err(EINVAL),
        };
        let p = frames.get(within as usize).ok_or(EINVAL)?;
        Ok(crate::mm::frame::Page::of(*p))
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
        submitter: AtomicU32::new(0),
        issuer: AtomicU32::new(match flags & (SETUP_SINGLE_ISSUER | SETUP_R_DISABLED) {
            SETUP_SINGLE_ISSUER => crate::task::current().tid(),
            _ => 0,
        }),
        work: AtomicBool::new(false),
        inner: SpinLock::new(Inner {
            sq_head: 0,
            cq_tail: 0,
            cq_seq: 0,
            overflow: VecDeque::new(),
            pending: Vec::new(),
            bufs: Vec::new(),
            files: None,
            dead: Vec::new(),
            hint: 0,
            range: 0..0,
            groups: BTreeMap::new(),
            eventfd: None,
            efd_due: false,
            efd_told: false,
            later: Vec::new(),
            resume: VecDeque::new(),
            disabled: flags & SETUP_R_DISABLED != 0,
        }),
        wq: WaitQueue::new(),
        head: crate::epoll::PollHead::new(),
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
                let [s, ns]: [i64; 2] = uaccess::read(ts)?;
                Some(span(s, ns))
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
    if to_submit > 0 || flags & ENTER_GETEVENTS != 0 && ring.flags & SETUP_DEFER_TASKRUN != 0 {
        ring.allowed()?;
    }
    let submitted = if to_submit > 0 {
        crate::task::current()
            .uses_uring
            .store(true, Ordering::Relaxed);
        ring.submitter
            .store(crate::task::current().tid(), Ordering::Relaxed);
        ring.submit(to_submit)?
    } else {
        0
    };
    if flags & ENTER_GETEVENTS == 0 || min_complete == 0 {
        // Deferred work waits until events are asked for.
        if flags & ENTER_GETEVENTS != 0 || ring.flags & SETUP_DEFER_TASKRUN == 0 {
            ring.progress();
            if flags & ENTER_GETEVENTS != 0 {
                ring.flush_overflow(&mut ring.inner.lock());
            }
        } else {
            ring.has_work();
        }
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
    // Also of its other rings, which may be what it waits for.
    // Not kept from being closed.
    let mut others = Vec::new();
    if me.uses_uring.load(Ordering::Relaxed) {
        others.extend(used(0).iter().map(Arc::downgrade));
        others.retain(|r| !core::ptr::eq(r.as_ptr(), ring));
    }
    let open = || others.iter().filter_map(|r| r.upgrade());
    // What is due on a DEFER_TASKRUN ring stays so.
    let next = || {
        let now = crate::arch::time::monotonic_ns();
        let due = open().filter_map(|r| {
            let defers = r.flags & SETUP_DEFER_TASKRUN != 0;
            r.next_deadline().filter(|&d| !defers || d > now)
        });
        due.chain(ring.next_deadline()).chain(user_deadline).min()
    };
    let r = sfs::with_sigmask(sigmask, || {
        loop {
            let deadline = next();
            let r = wait_event(&[&ring.wq, &POLL_WAIT], deadline, true, || {
                let rings: Vec<Arc<Ring>> = open().collect();
                for r in &rings {
                    if r.flags & SETUP_DEFER_TASKRUN == 0 && r.ready() {
                        r.run_pending(true);
                    }
                }
                note_work(&rings);
                drop(rings);
                ring.progress();
                let sooner = next().is_some_and(|d| deadline.is_none_or(|was| d < was));
                let mut i = ring.inner.lock();
                ring.flush_overflow(&mut i);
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
                if sooner {
                    return Some(Err(EAGAIN)); // a new one, that the work began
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
const REG_PBUF_RING: u32 = 22;
const UNREG_PBUF_RING: u32 = 23;
const REG_PBUF_STATUS: u32 = 26;

const PBUF_RING_MMAP: u16 = 1;
const PBUF_RING_INC: u16 = 2;

impl Ring {
    /// IORING_REGISTER_PBUF_RING (struct io_uring_buf_reg).
    fn register_pbuf(&self, arg: u64) -> KResult<u64> {
        let r: [u64; 5] = uaccess::read(arg)?;
        let (addr, entries) = (r[0], r[1] as u32);
        let (bgid, flags) = ((r[1] >> 32) as u16, (r[1] >> 48) as u16);
        let min_left = r[2] as u32;
        if r[2] >> 32 != 0
            || r[3..].iter().any(|&x| x != 0)
            || min_left != 0 && flags & PBUF_RING_INC == 0
            || flags & !(PBUF_RING_MMAP | PBUF_RING_INC) != 0
            || !entries.is_power_of_two()
            || entries >= 65536
        {
            return Err(EINVAL);
        }
        let taken = |i: &Inner| match i.groups.get(&bgid) {
            Some(Group::Ring(_)) => true,
            Some(Group::List(l)) => !l.is_empty(),
            None => false,
        };
        if taken(&self.inner.lock()) {
            return Err(EEXIST);
        }
        let size = entries as u64 * 16;
        let mem = if flags & PBUF_RING_MMAP != 0 {
            let pages = alloc_frames(size.div_ceil(PAGE))?;
            let first = (OFF_PBUF_RING | (bgid as u64) << OFF_PBUF_SHIFT) / PAGE;
            let m = MappedPages::at(&pages, self.stat(), first);
            // The node holds its own references.
            for p in pages {
                frame::decref(p);
            }
            BufMem::Kernel(m)
        } else {
            if addr == 0 {
                return Err(EFAULT);
            }
            if addr % PAGE != 0 {
                return Err(EINVAL);
            }
            // Linux pins the pages here: each must be there and writable.
            for k in 0..size.div_ceil(PAGE) {
                let b: u8 = uaccess::read(addr + k * PAGE)?;
                uaccess::write(addr + k * PAGE, b)?;
            }
            BufMem::User(addr)
        };
        let mut i = self.inner.lock();
        if taken(&i) {
            return Err(EEXIST);
        }
        let ring = BufRing {
            mem,
            entries: entries as u16,
            head: 0,
            inc: flags & PBUF_RING_INC != 0,
            min_left,
        };
        i.groups.insert(bgid, Group::Ring(ring));
        Ok(0)
    }

    fn unregister_pbuf(&self, arg: u64) -> KResult<u64> {
        let r: [u64; 5] = uaccess::read(arg)?;
        let (bgid, flags) = ((r[1] >> 32) as u16, (r[1] >> 48) as u16);
        if r[2..].iter().any(|&x| x != 0) || flags != 0 {
            return Err(EINVAL);
        }
        let mut i = self.inner.lock();
        match i.groups.get(&bgid).ok_or(ENOENT)? {
            Group::Ring(_) => i.groups.remove(&bgid),
            Group::List(_) => return Err(EINVAL),
        };
        Ok(0)
    }

    /// IORING_REGISTER_PBUF_STATUS (struct io_uring_buf_status).
    fn pbuf_status(&self, arg: u64) -> KResult<u64> {
        let r: [u32; 10] = uaccess::read(arg)?;
        if r[2..].iter().any(|&x| x != 0) {
            return Err(EINVAL);
        }
        let head = match self.inner.lock().groups.get(&(r[0] as u16)).ok_or(ENOENT)? {
            Group::Ring(b) => b.head,
            Group::List(_) => return Err(EINVAL),
        };
        uaccess::write::<u32>(arg + 4, head as u32)?;
        Ok(0)
    }
}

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
    ring.allowed()?;
    if matches!(op, REG_PBUF_RING | UNREG_PBUF_RING | REG_PBUF_STATUS) {
        if arg == 0 || nr != 1 {
            return Err(EINVAL);
        }
        return match op {
            REG_PBUF_RING => ring.register_pbuf(arg),
            UNREG_PBUF_RING => ring.unregister_pbuf(arg),
            _ => ring.pbuf_status(arg),
        };
    }
    if op == REG_SYNC_CANCEL {
        if arg == 0 || nr != 1 {
            return Err(EINVAL);
        }
        return ring.sync_cancel(arg);
    }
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
            i.hint = 0;
            i.range = 0..t.len();
            i.files = Some(t);
            Ok(0)
        }
        UNREG_FILES => {
            let t = i.files.take().ok_or(ENXIO)?;
            drop(i);
            drop(t);
            Ok(0)
        }
        REG_FILES_UPDATE => {
            let [off, fds]: [u64; 2] = uaccess::read(arg)?;
            if off >> 32 != 0 {
                return Err(EINVAL);
            }
            let r = ring.files_update(&mut i, off as u32, fds, nr);
            drop(i);
            ring.bury();
            r
        }
        REG_FILE_ALLOC_RANGE => {
            if arg == 0 || nr != 0 {
                return Err(EINVAL);
            }
            // struct io_uring_file_index_range
            let r: [u32; 4] = uaccess::read(arg)?;
            let end = r[0].checked_add(r[1]).ok_or(EOVERFLOW)? as usize;
            let len = i.files.as_ref().map_or(0, |t| t.len());
            if r[2] != 0 || r[3] != 0 || end > len {
                return Err(EINVAL);
            }
            i.range = r[0] as usize..end;
            i.hint = i.range.start;
            Ok(0)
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
            if ring.flags & SETUP_SINGLE_ISSUER != 0 {
                (ring.issuer).store(crate::task::current().tid(), Ordering::Relaxed);
            }
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}
