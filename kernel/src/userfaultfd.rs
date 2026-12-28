//! Linux userfaultfd(2): userspace page-fault handling.
use crate::errno::*;
use crate::fd::{File, O_CLOEXEC, O_NONBLOCK, O_RDWR};
use crate::fs::{Node, POLLERR, POLLIN, Stat, procfs_ino};
use crate::mm::frame;
use crate::mm::paging::{self, U};
use crate::mm::vm::{Mm, PAGE, PROT_WRITE};
use crate::sync::SpinLock;
use crate::task::current;
use crate::task::wait::{WaitError, WaitQueue, poll_wake, wait_event};
use crate::uaccess;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

const UFFD_USER_MODE_ONLY: u32 = 1;
const UFFD_API: u64 = 0xaa;

/// Set in the features fdinfo shows once UFFDIO_API is done.
const UFFD_FEATURE_INITIALIZED: u64 = 1 << 31;
const UFFD_FEATURE_MISSING_SHMEM: u64 = 1 << 5;
const UFFD_FEATURE_SIGBUS: u64 = 1 << 7;
const UFFD_FEATURE_THREAD_ID: u64 = 1 << 8;
const UFFD_FEATURE_EXACT_ADDRESS: u64 = 1 << 11;
const SUPPORTED_FEATURES: u64 = UFFD_FEATURE_MISSING_SHMEM
    | UFFD_FEATURE_SIGBUS
    | UFFD_FEATURE_THREAD_ID
    | UFFD_FEATURE_EXACT_ADDRESS;

const UFFD_API_IOCTLS: u64 = (1 << 0) | (1 << 1) | (1 << 63);
const UFFD_RANGE_IOCTLS: u64 = (1 << 2) | (1 << 3) | (1 << 4); // WAKE | COPY | ZEROPAGE

const UFFDIO_REGISTER: u32 = 0xc020_aa00;
const UFFDIO_UNREGISTER: u32 = 0x8010_aa01;
const UFFDIO_WAKE: u32 = 0x8010_aa02;
const UFFDIO_COPY: u32 = 0xc028_aa03;
const UFFDIO_ZEROPAGE: u32 = 0xc020_aa04;
const UFFDIO_API: u32 = 0xc018_aa3f;

const UFFDIO_REGISTER_MODE_MISSING: u64 = 1;
const UFFDIO_COPY_MODE_DONTWAKE: u64 = 1;
const UFFDIO_ZEROPAGE_MODE_DONTWAKE: u64 = 1;

const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
const UFFD_PAGEFAULT_FLAG_WRITE: u64 = 1 << 0;

pub enum FaultAction {
    None,
    Handled,
    Sigbus,
}

struct UffdState {
    initialized: bool,
    closed: bool,
    features: u64,
    ranges: Vec<(u64, u64)>,
    /// Unread fault messages, each tagged with its waiter: as Linux's
    /// fault_pending_wqh, a message goes away when its fault is resolved
    /// (or its thread stops waiting) before it is read.
    msgs: VecDeque<(u64, [u8; 32])>,
    next_msg: u64,
    /// Faulting threads waiting for a wake (fdinfo's total; the unread
    /// messages are its pending).
    waiting: usize,
    /// Incremented on UFFDIO_WAKE so blocked fault waiters recheck.
    wake_seq: u64,
    last_wake: (u64, u64),
}

pub struct UserfaultFd {
    ino: u64,
    mm: Weak<Mm>,
    state: SpinLock<UffdState>,
    read_wq: WaitQueue,
    head: crate::epoll::PollHead,
    fault_wq: WaitQueue,
}

impl UserfaultFd {
    fn contains_locked(ranges: &[(u64, u64)], addr: u64) -> bool {
        ranges.iter().any(|&(s, e)| addr >= s && addr < e)
    }

    fn covers_locked(ranges: &[(u64, u64)], start: u64, end: u64) -> bool {
        let mut a = start;
        while a < end {
            match ranges.iter().find(|&&(s, e)| a >= s && a < e) {
                Some(&(_, e)) => a = e,
                None => return false,
            }
        }
        true
    }

    fn add_range(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
        ranges.push((start, end));
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges.drain(..) {
            if let Some(last) = merged.last_mut()
                && s <= last.1
            {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        *ranges = merged;
    }

    fn remove_range(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
        let mut next = Vec::with_capacity(ranges.len());
        for &(s, e) in ranges.iter() {
            if e <= start || s >= end {
                next.push((s, e));
            } else {
                if s < start {
                    next.push((s, start));
                }
                if e > end {
                    next.push((end, e));
                }
            }
        }
        *ranges = next;
    }

    pub fn covers(&self, addr: u64) -> bool {
        let st = self.state.lock();
        !st.closed && Self::contains_locked(&st.ranges, addr)
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        let st = self.state.lock();
        !st.closed && st.ranges.iter().any(|&(s, e)| s < end && e > start)
    }

    fn unmap_range(&self, start: u64, end: u64) {
        let changed = {
            let mut st = self.state.lock();
            if st.closed || !st.ranges.iter().any(|&(s, e)| s < end && e > start) {
                false
            } else {
                Self::remove_range(&mut st.ranges, start, end);
                true
            }
        };
        if changed {
            self.fault_wq.wake_all();
        }
    }

    fn encode_fault(flags: u64, address: u64, ptid: u32) -> [u8; 32] {
        let mut m = [0u8; 32];
        m[0] = UFFD_EVENT_PAGEFAULT;
        m[8..16].copy_from_slice(&flags.to_le_bytes());
        m[16..24].copy_from_slice(&address.to_le_bytes());
        m[24..28].copy_from_slice(&ptid.to_le_bytes());
        m
    }
}

/// Remove `[start, end)` from every userfaultfd attached to `mm` (on munmap/remap)
/// and wake any threads blocked on faults in that range.
pub fn notify_unmap(mm: &Mm, start: u64, end: u64) {
    let list: Vec<Arc<UserfaultFd>> = {
        let mut u = mm.uffds.lock();
        u.retain(|w| w.strong_count() > 0);
        u.iter().filter_map(|w| w.upgrade()).collect()
    };
    for uffd in list {
        uffd.unmap_range(start, end);
    }
}

/// Handle a missing-page user fault if `addr` is registered on a userfaultfd.
pub fn handle_fault(mm: &Arc<Mm>, addr: u64, write: bool) -> FaultAction {
    let page = addr & !(PAGE - 1);
    {
        let m = mm.inner.lock();
        let Some(v) = m.find(addr) else {
            return FaultAction::None;
        };
        // A guard page isn't missing.
        if v.prot == 0 || (write && v.prot & PROT_WRITE == 0) || m.guarded(page) {
            return FaultAction::None;
        }
    }
    let uffd = {
        let mut list = mm.uffds.lock();
        list.retain(|w| w.strong_count() > 0);
        list.iter()
            .filter_map(|w| w.upgrade())
            .find(|u| u.covers(page))
    };
    let Some(uffd) = uffd else {
        return FaultAction::None;
    };

    let (wake_seq, id) = {
        let mut st = uffd.state.lock();
        if st.closed || !UserfaultFd::contains_locked(&st.ranges, page) {
            return FaultAction::None;
        }
        if st.features & UFFD_FEATURE_SIGBUS != 0 {
            return FaultAction::Sigbus;
        }
        let fault_addr = if st.features & UFFD_FEATURE_EXACT_ADDRESS != 0 {
            addr
        } else {
            page
        };
        let ptid = if st.features & UFFD_FEATURE_THREAD_ID != 0 {
            crate::pidns::vnr(current().tid())
        } else {
            0
        };
        let flags = if write { UFFD_PAGEFAULT_FLAG_WRITE } else { 0 };
        let id = st.next_msg;
        st.next_msg += 1;
        st.msgs
            .push_back((id, UserfaultFd::encode_fault(flags, fault_addr, ptid)));
        st.waiting += 1;
        (st.wake_seq, id)
    };
    uffd.read_wq.wake_all();
    uffd.head.wake(0);

    let _ = wait_event(&[&uffd.fault_wq], None, true, || {
        if paging::get_pte(mm.root(), page).is_some() {
            return Some(());
        }
        let st = uffd.state.lock();
        if st.closed || !UserfaultFd::contains_locked(&st.ranges, page) {
            return Some(());
        }
        if st.wake_seq != wake_seq && page >= st.last_wake.0 && page < st.last_wake.1 {
            return Some(());
        }
        None
    });
    {
        let mut st = uffd.state.lock();
        st.waiting -= 1;
        st.msgs.retain(|m| m.0 != id);
    }
    FaultAction::Handled
}

fn check_range(start: u64, len: u64) -> KResult<u64> {
    if start & (PAGE - 1) != 0 || len == 0 || len & (PAGE - 1) != 0 {
        return Err(EINVAL);
    }
    let end = start.checked_add(len).ok_or(EINVAL)?;
    if end > crate::mm::vm::STACK_TOP {
        return Err(EINVAL);
    }
    Ok(end)
}

fn map_page(mm: &Arc<Mm>, va: u64, data: Option<&[u8]>) -> KResult<()> {
    let mut m = mm.inner.lock();
    let v = m.find(va).ok_or(ENOENT)?.clone();
    if m.guarded(va) || paging::get_pte(m.root, va).is_some() {
        return Err(EEXIST);
    }
    if !frame::user_reserve_ok() {
        return Err(ENOMEM);
    }
    let fp = frame::alloc_user().ok_or(ENOMEM)?;
    crate::oom::charged();
    if let Some(src) = data {
        // SAFETY: `fp` is a freshly allocated user frame mapped through HHDM.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                (fp + crate::HHDM) as *mut u8,
                PAGE as usize,
            );
        }
    }
    let writable = v.prot & PROT_WRITE != 0;
    if !paging::map(m.root, va, fp, v.pte_flags(writable)) {
        frame::decref(fp);
        return Err(ENOMEM);
    }
    if v.prot == 0 {
        if let Some(e) = paging::walk(m.root, va, false) {
            unsafe { *e &= !U };
        }
    }
    paging::invlpg(va);
    m.mark_stale();
    Ok(())
}

impl Node for UserfaultFd {
    fn stat(&self) -> Stat {
        Stat {
            dev: 10,
            ino: self.ino,
            mode: 0o600,
            nlink: 1,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        if !self.state.lock().initialized {
            return Err(EINVAL);
        }
        if buf.len() < 32 {
            return Err(EINVAL);
        }
        let max_msgs = buf.len() / 32;
        let r = wait_event(&[&self.read_wq], None, true, || {
            let mut st = self.state.lock();
            if st.msgs.is_empty() {
                return if nb { Some(Err(EAGAIN)) } else { None };
            }
            let mut n = 0;
            while n < max_msgs {
                let Some((_, m)) = st.msgs.pop_front() else {
                    break;
                };
                buf[n * 32..(n + 1) * 32].copy_from_slice(&m);
                n += 1;
            }
            Some(Ok(n * 32))
        });
        match r {
            Ok(res) => res,
            Err(WaitError::Interrupted) => Err(ERESTARTSYS),
            Err(WaitError::TimedOut) => Err(EAGAIN),
        }
    }
    fn fdinfo(&self) -> alloc::string::String {
        let st = self.state.lock();
        let features = if st.initialized {
            st.features | UFFD_FEATURE_INITIALIZED
        } else {
            0
        };
        alloc::format!(
            "pending:\t{}\ntotal:\t{}\nAPI:\t{:x}:{:x}:{:x}\n",
            st.msgs.len(),
            st.waiting,
            UFFD_API,
            features,
            UFFD_API_IOCTLS | UFFD_RANGE_IOCTLS
        )
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.head)
    }
    fn poll(&self) -> u16 {
        let st = self.state.lock();
        if !st.initialized {
            POLLERR
        } else if st.msgs.is_empty() {
            0
        } else {
            POLLIN
        }
    }
    fn release(&self) {
        {
            let mut st = self.state.lock();
            st.closed = true;
            st.ranges.clear();
        }
        self.fault_wq.wake_all();
        self.read_wq.wake_all();
        poll_wake();
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        match cmd {
            UFFDIO_API => {
                let [api, features]: [u64; 2] = uaccess::read(arg)?;
                if api != UFFD_API || features & !SUPPORTED_FEATURES != 0 {
                    return Err(EINVAL);
                }
                let mut st = self.state.lock();
                if st.initialized {
                    return Err(EINVAL);
                }
                st.initialized = true;
                st.features = features;
                drop(st);
                uaccess::write::<[u64; 3]>(arg, [UFFD_API, SUPPORTED_FEATURES, UFFD_API_IOCTLS])?;
                Ok(0)
            }
            UFFDIO_REGISTER => {
                let [start, len, mode]: [u64; 3] = uaccess::read(arg)?;
                let end = check_range(start, len)?;
                if mode == 0 || mode & !UFFDIO_REGISTER_MODE_MISSING != 0 {
                    return Err(EINVAL);
                }
                let mm = self.mm.upgrade().ok_or(EINVAL)?;
                // The mappings there; not what comes into the holes later.
                let there: Vec<(u64, u64)> = {
                    let m = mm.inner.lock();
                    let v = m
                        .vmas
                        .range(..end)
                        .map(|(_, v)| (v.start.max(start), v.end.min(end)));
                    v.filter(|r| r.0 < r.1).collect()
                };
                if there.is_empty() {
                    return Err(EINVAL);
                }
                // Cross-context overlap fails EBUSY; same-context re-registration merges.
                let others: Vec<Arc<UserfaultFd>> = {
                    let mut u = mm.uffds.lock();
                    u.retain(|w| w.strong_count() > 0);
                    u.iter()
                        .filter_map(|w| w.upgrade())
                        .filter(|o| o.ino != self.ino)
                        .collect()
                };
                if others.iter().any(|o| o.overlaps(start, end)) {
                    return Err(EBUSY);
                }
                {
                    let mut st = self.state.lock();
                    if !st.initialized {
                        return Err(EINVAL);
                    }
                    for (start, end) in there {
                        Self::add_range(&mut st.ranges, start, end);
                    }
                }
                uaccess::write::<u64>(arg + 24, UFFD_RANGE_IOCTLS)?;
                Ok(0)
            }
            UFFDIO_UNREGISTER => {
                let [start, len]: [u64; 2] = uaccess::read(arg)?;
                let end = check_range(start, len)?;
                {
                    let mut st = self.state.lock();
                    if !st.initialized {
                        return Err(EINVAL);
                    }
                    Self::remove_range(&mut st.ranges, start, end);
                }
                self.fault_wq.wake_all();
                Ok(0)
            }
            UFFDIO_WAKE => {
                let [start, len]: [u64; 2] = uaccess::read(arg)?;
                let end = check_range(start, len)?;
                {
                    let mut st = self.state.lock();
                    if !st.initialized {
                        return Err(EINVAL);
                    }
                    st.wake_seq = st.wake_seq.wrapping_add(1);
                    st.last_wake = (start, end);
                }
                self.fault_wq.wake_all();
                Ok(0)
            }
            UFFDIO_COPY => {
                let [dst, src, len, mode]: [u64; 4] = uaccess::read(arg)?;
                let end = check_range(dst, len)?;
                if mode & !UFFDIO_COPY_MODE_DONTWAKE != 0 {
                    return Err(EINVAL);
                }
                {
                    let st = self.state.lock();
                    if !st.initialized {
                        return Err(EINVAL);
                    }
                    if !Self::covers_locked(&st.ranges, dst, end) {
                        return Err(ENOENT);
                    }
                }
                let mm = self.mm.upgrade().ok_or(ESRCH)?;
                let mut copied = 0u64;
                let mut err = None;
                while copied < len {
                    let page_data = match uaccess::read_vec(src.wrapping_add(copied), PAGE as usize)
                    {
                        Ok(d) => d,
                        Err(_) => {
                            // Linux mfill_atomic_copy reports EAGAIN for an inaccessible source page.
                            err = Some(EAGAIN);
                            break;
                        }
                    };
                    if let Err(e) = map_page(&mm, dst + copied, Some(&page_data)) {
                        err = Some(e);
                        break;
                    }
                    copied += PAGE;
                }
                let out_val = if copied > 0 {
                    copied as i64
                } else {
                    -(err.unwrap_or(EAGAIN).0 as i64)
                };
                uaccess::write::<i64>(arg + 32, out_val)?;
                if copied > 0 && mode & UFFDIO_COPY_MODE_DONTWAKE == 0 {
                    self.fault_wq.wake_all();
                }
                match err {
                    None => Ok(0),
                    Some(e) => Err(e),
                }
            }
            UFFDIO_ZEROPAGE => {
                let [start, len, mode]: [u64; 3] = uaccess::read(arg)?;
                let end = check_range(start, len)?;
                if mode & !UFFDIO_ZEROPAGE_MODE_DONTWAKE != 0 {
                    return Err(EINVAL);
                }
                {
                    let st = self.state.lock();
                    if !st.initialized {
                        return Err(EINVAL);
                    }
                    if !Self::covers_locked(&st.ranges, start, end) {
                        return Err(ENOENT);
                    }
                }
                let mm = self.mm.upgrade().ok_or(ESRCH)?;
                let mut done = 0u64;
                let mut err = None;
                while done < len {
                    if let Err(e) = map_page(&mm, start + done, None) {
                        err = Some(e);
                        break;
                    }
                    done += PAGE;
                }
                let out_val = if done > 0 {
                    done as i64
                } else {
                    -(err.unwrap_or(EAGAIN).0 as i64)
                };
                uaccess::write::<i64>(arg + 24, out_val)?;
                if done > 0 && mode & UFFDIO_ZEROPAGE_MODE_DONTWAKE == 0 {
                    self.fault_wq.wake_all();
                }
                match err {
                    None => Ok(0),
                    Some(e) => Err(e),
                }
            }
            _ => Err(ENOTTY),
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// userfaultfd(2): create a file descriptor for handling page faults in user space.
pub fn sys_userfaultfd(flags: u32) -> KResult<u64> {
    if flags & UFFD_USER_MODE_ONLY == 0
        && !crate::task::cred::capable(crate::task::cred::CAP_SYS_PTRACE)
    {
        return Err(EPERM);
    }
    if flags & !(O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY) != 0 {
        return Err(EINVAL);
    }
    let mm = current().mm();
    let uffd = Arc::new(UserfaultFd {
        ino: procfs_ino(),
        mm: Arc::downgrade(&mm),
        state: SpinLock::new(UffdState {
            initialized: false,
            closed: false,
            features: 0,
            waiting: 0,
            ranges: Vec::new(),
            msgs: VecDeque::new(),
            next_msg: 0,
            wake_seq: 0,
            last_wake: (0, 0),
        }),
        read_wq: WaitQueue::new(),
        head: crate::epoll::PollHead::new(),
        fault_wq: WaitQueue::new(),
    });
    mm.uffds.lock().push(Arc::downgrade(&uffd));
    let file = File::new(
        uffd,
        O_RDWR | (flags & O_NONBLOCK),
        "anon_inode:[userfaultfd]".into(),
    );
    crate::syscall::fs::install_fd(file, flags & O_CLOEXEC != 0)
}
