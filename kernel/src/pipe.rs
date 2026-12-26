//! Pipes and FIFOs.
use crate::epoll::PollHead;
use crate::errno::*;
use crate::fd::{O_ACCMODE, O_NONBLOCK, O_RDONLY, O_WRONLY};
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitError, WaitQueue, poll_wake, wait_event};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// Default capacity in bytes (16 page slots), the most `take` returns.
pub const PIPE_BUF_SIZE: usize = 65536;
const PAGE: usize = 4096;
/// Linux PIPE_DEF_BUFFERS and PIPE_MIN_DEF_BUFFERS.
const DEF_SLOTS: usize = 16;
const MIN_DEF_SLOTS: usize = 2;
static PIPE_INO: AtomicU64 = AtomicU64::new(1);

/// /proc/sys/fs/pipe-max-size, pipe-user-pages-soft, pipe-user-pages-hard.
pub static PIPE_MAX_SIZE: AtomicU64 = AtomicU64::new(1 << 20);
pub static USER_PAGES_SOFT: AtomicU64 = AtomicU64::new(16384);
pub static USER_PAGES_HARD: AtomicU64 = AtomicU64::new(0);
/// Pipe pages (slots) per user (real uid), as Linux's user_struct.
static USER_PAGES: SpinLock<alloc::collections::BTreeMap<u32, u64>> =
    SpinLock::new(alloc::collections::BTreeMap::new());

/// Add `new - old` pages to `user`'s count; the new total.
fn account(user: u32, old: usize, new: usize) -> u64 {
    let mut m = USER_PAGES.lock();
    let v = m.entry(user).or_insert(0);
    *v = (*v + new as u64).saturating_sub(old as u64);
    let r = *v;
    if r == 0 {
        m.remove(&user);
    }
    r
}

/// Over a per-user limit (0: none) without CAP_SYS_RESOURCE or
/// CAP_SYS_ADMIN (Linux pipe_is_unprivileged_user).
fn over(limit: &AtomicU64, pages: u64) -> bool {
    let l = limit.load(Ordering::Relaxed);
    l != 0 && pages > l && !crate::task::cred::capable(24) && !crate::task::cred::capable(21)
}

/// Linux round_pipe_size: a power of two of at least a page; 0 if too big.
pub fn round_size(size: u64) -> u64 {
    if size > 1 << 31 {
        0
    } else if size < PAGE as u64 {
        PAGE as u64
    } else {
        size.next_power_of_two()
    }
}

/// One slot: a page, read from `off`; small writes merge into the last
/// one (`merge`); a packet (O_DIRECT) is read whole or truncated.
struct PBuf {
    data: Vec<u8>,
    off: usize,
    merge: bool,
    packet: bool,
}

impl PBuf {
    fn len(&self) -> usize {
        self.data.len() - self.off
    }
}

struct State {
    bufs: VecDeque<PBuf>,
    /// Bytes buffered.
    len: usize,
    /// Capacity in slots (Linux max_usage).
    slots: usize,
    readers: usize,
    writers: usize,
    /// Total opens per side: a blocked FIFO open succeeds once the other side
    /// was opened, even if it already closed again (as Linux's r/w_counter).
    r_opens: u64,
    w_opens: u64,
}

impl State {
    fn join(&mut self, read: bool, write: bool) {
        self.readers += read as usize;
        self.writers += write as usize;
        self.r_opens += read as u64;
        self.w_opens += write as u64;
    }
    fn full(&self) -> bool {
        self.bufs.len() >= self.slots
    }
    /// Append `data` in new page slots (no merging), while there is room.
    fn push(&mut self, data: &[u8], merge: bool, packet: bool) -> usize {
        let mut done = 0;
        while done < data.len() && !self.full() {
            let n = PAGE.min(data.len() - done);
            self.bufs.push_back(PBuf {
                data: data[done..done + n].to_vec(),
                off: 0,
                merge,
                packet,
            });
            self.len += n;
            done += n;
        }
        done
    }
    /// Remove up to `out.len()` bytes; a packet ends the read.
    fn pop(&mut self, out: &mut [u8]) -> usize {
        let mut n = 0;
        while n < out.len() {
            let Some(b) = self.bufs.front_mut() else {
                break;
            };
            let k = b.len().min(out.len() - n);
            out[n..n + k].copy_from_slice(&b.data[b.off..b.off + k]);
            b.off += k;
            n += k;
            let packet = b.packet;
            if packet || b.len() == 0 {
                self.len -= k + b.len();
                self.bufs.pop_front();
            } else {
                self.len -= k;
            }
            if packet {
                break;
            }
        }
        n
    }
}

pub struct Pipe {
    st: SpinLock<State>,
    rq: WaitQueue,
    wq: WaitQueue,
    /// Who polls the read and the write end.
    r_head: PollHead,
    w_head: PollHead,
    ino: u64,
    uid: u32,
    gid: u32,
    /// The creator's real uid, charged for its slots.
    user: u32,
    /// O_NOTIFICATION_PIPE (a watch queue): not written by users; sized
    /// once by IOC_WATCH_QUEUE_SET_SIZE.
    notify: bool,
    notes_sized: core::sync::atomic::AtomicBool,
}

impl Pipe {
    /// Linux alloc_pipe_info: 16 slots (fewer under a small pipe-max-size
    /// or past the user's soft limit); ENFILE past the hard limit.
    fn new(notify: bool) -> KResult<Arc<Pipe>> {
        // Reopening /proc/self/fd/N checks the original pipe owner's permissions.
        let cred = *crate::task::current().process.cred.lock();
        let max = PIPE_MAX_SIZE.load(Ordering::Relaxed) as usize;
        let mut slots = DEF_SLOTS;
        if slots * PAGE > max && !crate::task::cred::capable(24) {
            slots = max / PAGE;
        }
        let mut pages = account(cred.uid, 0, slots);
        if over(&USER_PAGES_SOFT, pages) {
            pages = account(cred.uid, slots, MIN_DEF_SLOTS);
            slots = MIN_DEF_SLOTS;
        }
        if over(&USER_PAGES_HARD, pages) {
            account(cred.uid, slots, 0);
            return Err(ENFILE);
        }
        Ok(Arc::new(Pipe {
            uid: cred.fsuid,
            gid: cred.fsgid,
            user: cred.uid,
            notify,
            notes_sized: core::sync::atomic::AtomicBool::new(false),
            st: SpinLock::new(State {
                bufs: VecDeque::new(),
                len: 0,
                slots,
                readers: 0,
                writers: 0,
                r_opens: 0,
                w_opens: 0,
            }),
            rq: WaitQueue::new(),
            wq: WaitQueue::new(),
            r_head: PollHead::new(),
            w_head: PollHead::new(),
            ino: PIPE_INO.fetch_add(1, Ordering::Relaxed),
        }))
    }
    /// An end came or went, or the size changed.
    fn changed(&self) {
        self.rq.wake_all();
        self.wq.wake_all();
        self.r_head.tell(0);
        self.w_head.tell(0);
        poll_wake();
    }
    /// There is more to read.
    fn filled(&self) {
        self.rq.wake_all();
        self.r_head.wake(POLL_READ);
    }
    /// Something was read; writers hear of it if the pipe was full and
    /// isn't now.
    fn drained(&self, freed: bool) {
        self.wq.wake_all();
        if freed {
            self.w_head.wake(POLL_WRITE);
        }
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        account(self.user, self.st.get_mut().slots, 0);
    }
}

/// One end of a pipe (a FIFO opened O_RDWR is both).
pub struct End {
    pipe: Arc<Pipe>,
    read: bool,
    write: bool,
    /// Writes make packets (O_DIRECT, which F_SETFL can change).
    packet: core::sync::atomic::AtomicBool,
    /// The file of a named FIFO, whose attributes these are.
    inode: Option<Arc<dyn Node>>,
    /// No longer counted as an end (an interrupted open).
    left: bool,
}

impl End {
    fn new(
        pipe: Arc<Pipe>,
        read: bool,
        write: bool,
        packet: bool,
        inode: Option<Arc<dyn Node>>,
    ) -> Arc<End> {
        {
            let mut s = pipe.st.lock();
            s.join(read, write);
        }
        pipe.changed();
        Arc::new(End {
            pipe,
            read,
            write,
            packet: core::sync::atomic::AtomicBool::new(packet),
            inode,
            left: false,
        })
    }

    /// F_SETFL O_DIRECT.
    pub fn set_packet(&self, on: bool) {
        self.packet.store(on, Ordering::Relaxed);
    }

    fn packet(&self) -> bool {
        self.packet.load(Ordering::Relaxed)
    }

    /// fasync list keys: the pipe's readers, and its writers (+1).
    fn key(&self, writers: bool) -> usize {
        Arc::as_ptr(&self.pipe) as usize + writers as usize
    }

    /// F_GETPIPE_SZ.
    pub fn size(&self) -> u64 {
        (self.pipe.st.lock().slots * PAGE) as u64
    }

    /// F_SETPIPE_SZ (Linux pipe_set_size): EPERM past pipe-max-size or the
    /// user's limits when growing unprivileged, EBUSY below the slots in use.
    pub fn set_size(&self, arg: u32) -> KResult<u64> {
        let size = round_size(arg as u64);
        let slots = (size / PAGE as u64) as usize;
        if slots == 0 {
            return Err(EINVAL);
        }
        let p = &self.pipe;
        if p.notify {
            return Err(EBUSY);
        }
        let old = p.st.lock().slots;
        if slots > old
            && size > PIPE_MAX_SIZE.load(Ordering::Relaxed)
            && !crate::task::cred::capable(24)
        {
            return Err(EPERM);
        }
        let pages = account(p.user, old, slots);
        if slots > old && (over(&USER_PAGES_HARD, pages) || over(&USER_PAGES_SOFT, pages)) {
            account(p.user, slots, old);
            return Err(EPERM);
        }
        let mut s = p.st.lock();
        if slots < s.bufs.len() {
            drop(s);
            account(p.user, slots, old);
            return Err(EBUSY);
        }
        s.slots = slots;
        drop(s);
        p.changed();
        Ok(size)
    }
}

pub fn as_end(node: &dyn Node) -> Option<&End> {
    node.as_any().downcast_ref::<End>()
}

/// Copy (tee) or move (splice) a prefix between two distinct pipes, slot by
/// slot (Linux link_pipe, splice_pipe_to_pipe). Acquire both locks in inode
/// order so simultaneous opposite transfers are safe.
pub fn transfer(from: &End, to: &End, len: usize, nonblock: bool, consume: bool) -> KResult<usize> {
    if !from.read || !to.write {
        return Err(EBADF);
    }
    let (src, dst) = (&from.pipe, &to.pipe);
    if Arc::ptr_eq(src, dst) || src.notify || (dst.notify && !consume) {
        return Err(EINVAL);
    }
    if dst.notify {
        return Err(EXDEV);
    }
    let mut freed = false;
    let result = wait_event(&[&src.rq, &dst.wq], None, true, || {
        let (mut a, mut b) = if src.ino < dst.ino {
            (src.st.lock(), dst.st.lock())
        } else {
            let b = dst.st.lock();
            (src.st.lock(), b)
        };
        if a.bufs.is_empty() && a.writers != 0 {
            return nonblock.then_some(Err(EAGAIN));
        }
        if b.readers == 0 {
            return Some(Err(EPIPE));
        }
        if b.full() {
            return nonblock.then_some(Err(EAGAIN));
        }
        let mut moved = 0;
        let mut i = 0;
        let full = a.full();
        while moved < len && !b.full() {
            let want = len - moved;
            if consume {
                let Some(f) = a.bufs.front_mut() else {
                    break;
                };
                let n = f.len();
                if n <= want {
                    // The whole slot moves, flags and all.
                    let pb = a.bufs.pop_front().unwrap();
                    a.len -= n;
                    b.len += n;
                    b.bufs.push_back(pb);
                    moved += n;
                } else {
                    let chunk = f.data[f.off..f.off + want].to_vec();
                    let packet = f.packet;
                    f.off += want;
                    a.len -= want;
                    b.len += want;
                    b.bufs.push_back(PBuf {
                        data: chunk,
                        off: 0,
                        merge: false,
                        packet,
                    });
                    moved += want;
                }
            } else {
                let Some(f) = a.bufs.get(i) else {
                    break;
                };
                let n = f.len().min(want);
                let pb = PBuf {
                    data: f.data[f.off..f.off + n].to_vec(),
                    off: 0,
                    merge: false,
                    packet: f.packet,
                };
                b.len += n;
                b.bufs.push_back(pb);
                moved += n;
                i += 1;
            }
        }
        freed = full && !a.full();
        Some(Ok(moved))
    })
    .map_err(|_| ERESTARTSYS)?;
    if matches!(result, Ok(n) if n > 0) {
        dst.filled();
        crate::fasync::kill(to.key(false), crate::fasync::POLL_IN);
        if consume {
            src.drained(freed);
            crate::fasync::kill(from.key(true), crate::fasync::POLL_OUT);
        }
    }
    result
}

impl End {
    /// Remove up to `max` bytes once any are buffered; empty at EOF.
    pub fn take(&self, max: usize, nonblock: bool) -> KResult<Vec<u8>> {
        if !self.read {
            return Err(EBADF);
        }
        if self.pipe.notify {
            return Err(EINVAL);
        }
        let p = &self.pipe;
        let mut freed = false;
        let r = wait_event(&[&p.rq], None, true, || {
            let mut s = p.st.lock();
            if s.len > 0 {
                let mut v = alloc::vec![0u8; max.min(s.len)];
                let full = s.full();
                let n = s.pop(&mut v);
                freed = full && !s.full();
                v.truncate(n);
                Some(Ok(v))
            } else if s.writers == 0 {
                Some(Ok(Vec::new()))
            } else if nonblock {
                Some(Err(EAGAIN))
            } else {
                None
            }
        })
        .map_err(|_| ERESTARTSYS)?;
        p.drained(freed);
        crate::fasync::kill(self.key(true), crate::fasync::POLL_OUT);
        r
    }

    /// Return bytes that `take` removed but the consumer did not accept.
    pub fn untake(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut s = self.pipe.st.lock();
        s.bufs.push_front(PBuf {
            data: data.to_vec(),
            off: 0,
            merge: false,
            packet: false,
        });
        s.len += data.len();
        drop(s);
        self.pipe.filled();
    }

    /// Wait until the pipe has a free slot; return the free space.
    pub fn wait_space(&self, nonblock: bool) -> KResult<usize> {
        if !self.write {
            return Err(EBADF);
        }
        if self.pipe.notify {
            return Err(EINVAL);
        }
        let p = &self.pipe;
        wait_event(&[&p.wq], None, true, || {
            let s = p.st.lock();
            if s.readers == 0 {
                return Some(Err(EPIPE));
            }
            if !s.full() {
                Some(Ok((s.slots - s.bufs.len()) * PAGE))
            } else if nonblock {
                Some(Err(EAGAIN))
            } else {
                None
            }
        })
        .map_err(|_| ERESTARTSYS)?
    }

    /// Append bytes read after `wait_space`, in page slots that don't merge
    /// (splice, vmsplice). A racing writer may leave the pipe briefly above
    /// capacity rather than losing data.
    pub fn put(&self, data: &[u8]) -> KResult<()> {
        let mut s = self.pipe.st.lock();
        if s.readers == 0 {
            return Err(EPIPE);
        }
        for c in data.chunks(PAGE) {
            s.bufs.push_back(PBuf {
                data: c.to_vec(),
                off: 0,
                merge: false,
                packet: false,
            });
            s.len += c.len();
        }
        drop(s);
        self.pipe.filled();
        crate::fasync::kill(self.key(false), crate::fasync::POLL_IN);
        Ok(())
    }
}

impl Node for End {
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        Some(match w {
            crate::fs::Wait::Write => "anon_pipe_write",
            _ => "anon_pipe_read",
        })
    }
    fn stat(&self) -> Stat {
        if let Some(i) = &self.inode {
            return i.stat();
        }
        Stat {
            dev: 9,
            ino: self.pipe.ino,
            uid: self.pipe.uid,
            gid: self.pipe.gid,
            mode: S_IFIFO | 0o600,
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
    fn read_at(&self, _off: u64, buf: &mut [u8], nonblock: bool) -> KResult<usize> {
        let r = (|| -> KResult<usize> {
            if !self.read {
                return Err(EBADF);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let p = &self.pipe;
            let mut freed = false;
            let r = wait_event(&[&p.rq], None, true, || {
                let mut s = p.st.lock();
                if s.len > 0 {
                    let full = s.full();
                    let n = s.pop(buf);
                    freed = full && !s.full();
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
            p.drained(freed);
            r
        })();
        // pipe_read: writers hear of every read attempt (even EAGAIN).
        if self.read && !buf.is_empty() {
            crate::fasync::kill(self.key(true), crate::fasync::POLL_OUT);
        }
        r
    }
    /// Linux pipe_write: the sub-page remainder of the write merges into
    /// the last slot if it fits, the rest fills new page slots; a write of
    /// up to a page is thus atomic.
    fn write_at(&self, _off: u64, buf: &[u8], nonblock: bool) -> KResult<usize> {
        let r = (|| -> KResult<usize> {
            if !self.write {
                return Err(EBADF);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let p = &self.pipe;
            let total = buf.len();
            let mut done = 0;
            let more;
            {
                let mut s = p.st.lock();
                if s.readers == 0 {
                    return Err(EPIPE);
                }
                if p.notify {
                    return Err(EXDEV);
                }
                let chars = total & (PAGE - 1);
                if chars != 0 && !self.packet() {
                    if let Some(last) = s.bufs.back_mut() {
                        if last.merge && last.data.len() + chars <= PAGE {
                            last.data.extend_from_slice(&buf[..chars]);
                            s.len += chars;
                            done = chars;
                        }
                    }
                }
                more = done < total && !s.full();
            }
            // Once for all of it.
            if done > 0 && !more {
                p.filled();
            }
            while done < total {
                let r = wait_event(&[&p.wq], None, true, || {
                    let mut s = p.st.lock();
                    if s.readers == 0 {
                        return Some(Err(EPIPE));
                    }
                    if !s.full() {
                        return Some(Ok(s.push(&buf[done..], !self.packet(), self.packet())));
                    }
                    if nonblock { Some(Err(EAGAIN)) } else { None }
                });
                match r {
                    Ok(Ok(n)) => {
                        done += n;
                        p.filled();
                    }
                    Ok(Err(e)) => {
                        return if done > 0 { Ok(done) } else { Err(e) };
                    }
                    Err(WaitError::Interrupted) => {
                        return if done > 0 { Ok(done) } else { Err(ERESTARTSYS) };
                    }
                    Err(_) => return Err(EINTR),
                }
            }
            Ok(done)
        })();
        if let (Ok(1..), Some(i)) = (&r, &self.inode) {
            let _ = i.set_times(None, Some(Timespec::now()));
        }
        // pipe_write: readers hear of every write attempt (even EAGAIN).
        if self.write && !buf.is_empty() {
            crate::fasync::kill(self.key(false), crate::fasync::POLL_IN);
        }
        r
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&PollHead)) {
        if self.read {
            f(&self.pipe.r_head);
        }
        if self.write {
            f(&self.pipe.w_head);
        }
    }
    fn poll(&self) -> u16 {
        // As Linux pipe_poll: readable and writable with their NORM bits.
        let s = self.pipe.st.lock();
        let mut m = 0;
        if self.write {
            if s.readers == 0 {
                m |= POLLERR | POLLOUT | POLLWRNORM;
            } else if !s.full() {
                m |= POLLOUT | POLLWRNORM;
            }
        }
        if self.read {
            if s.len > 0 {
                m |= POLLIN | POLLRDNORM;
            }
            if s.writers == 0 {
                m |= POLLHUP;
            }
        }
        m
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        let p = &self.pipe;
        match cmd {
            0x541b => {
                crate::uaccess::write::<i32>(arg, p.st.lock().len as i32)?;
                Ok(0)
            }
            // IOC_WATCH_QUEUE_SET_SIZE: notes of 128 bytes, 32 a page.
            0x5760 => {
                if !p.notify {
                    return Err(ENODEV);
                }
                if !(1..=512).contains(&arg) {
                    return Err(EINVAL);
                }
                if p.notes_sized.swap(true, Ordering::Relaxed) {
                    return Err(EBUSY);
                }
                let pages = (arg as usize).div_ceil(32);
                let mut s = p.st.lock();
                account(p.user, s.slots, pages);
                s.slots = pages;
                Ok(0)
            }
            // IOC_WATCH_QUEUE_SET_FILTER: none (NULL) or up to 16 filters.
            0x5761 => {
                if !p.notify {
                    return Err(ENODEV);
                }
                if arg != 0 {
                    let h: [u32; 2] = crate::uaccess::read(arg)?;
                    if h[0] == 0 || h[0] > 16 || h[1] != 0 {
                        return Err(EINVAL);
                    }
                }
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }
    fn release(&self) {}
    fn set_mode(&self, mode: u32) -> KResult<()> {
        self.inode.as_ref().map_or(Ok(()), |i| i.set_mode(mode))
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
        self.inode
            .as_ref()
            .map_or(Ok(()), |i| i.set_owner(uid, gid))
    }
    fn set_times(&self, atime: Option<Timespec>, mtime: Option<Timespec>) -> KResult<()> {
        self.inode
            .as_ref()
            .map_or(Ok(()), |i| i.set_times(atime, mtime))
    }
    fn btime(&self) -> Option<Timespec> {
        self.inode.as_ref().and_then(|i| i.btime())
    }
    fn access_times(&self) -> Option<[Timespec; 3]> {
        self.inode.as_ref()?.access_times()
    }
    fn set_atime(&self, now: Timespec) {
        if let Some(i) = &self.inode {
            i.set_atime(now);
        }
    }
    fn fasync_keys(&self) -> Vec<usize> {
        let mut v = Vec::new();
        if self.read {
            v.push(self.key(false));
        }
        if self.write {
            v.push(self.key(true));
        }
        v
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Bytes in the pipe `node` is an end of.
pub fn queued(node: &dyn Node) -> usize {
    let end = node.as_any().downcast_ref::<End>();
    end.map_or(0, |e| e.pipe.st.lock().len)
}

impl Drop for End {
    fn drop(&mut self) {
        if !self.left {
            let mut s = self.pipe.st.lock();
            s.readers -= self.read as usize;
            s.writers -= self.write as usize;
        }
        self.pipe.changed();
        // pipe_release.
        crate::fasync::kill(self.key(false), crate::fasync::POLL_IN);
        crate::fasync::kill(self.key(true), crate::fasync::POLL_OUT);
    }
}

/// A pipe's read and write ends; `packet`: O_DIRECT writes.
/// `notify`: an O_NOTIFICATION_PIPE.
pub fn new_pair(packet: bool, notify: bool) -> KResult<(Arc<dyn Node>, Arc<dyn Node>)> {
    let p = Pipe::new(notify)?;
    Ok((
        End::new(p.clone(), true, false, false, None),
        End::new(p, false, true, packet, None),
    ))
}

/// Open named FIFOs by (dev, ino) of their inode.
static FIFOS: SpinLock<alloc::vec::Vec<((u64, u64), Arc<Pipe>)>> =
    SpinLock::new(alloc::vec::Vec::new());

/// Open a named FIFO: blocks until the other side is opened (unless O_NONBLOCK).
pub fn open_fifo(n: Arc<dyn Node>, flags: u32) -> KResult<Arc<dyn Node>> {
    let st = n.stat();
    let ino = (st.dev, st.ino);
    let pipe = {
        let mut f = FIFOS.lock();
        f.retain(|(_, p)| Arc::strong_count(p) > 1);
        match f.iter().find(|(i, _)| *i == ino) {
            Some((_, p)) => p.clone(),
            None => {
                let p = Pipe::new(false)?;
                f.push((ino, p.clone()));
                p
            }
        }
    };
    let mode = flags & O_ACCMODE;
    let (read, write) = (mode != O_WRONLY, mode != O_RDONLY);
    // The other side's ends and opens so far.
    let other = |s: &State| {
        if write {
            (s.readers, s.r_opens)
        } else {
            (s.writers, s.w_opens)
        }
    };
    // Joining and looking for a partner are one step (Linux holds the pipe's
    // mutex): a partner that sees this end may write and close at once, and
    // one that gave up before must not count.
    let (there, opens) = {
        let mut s = pipe.st.lock();
        let (n, opens) = other(&s);
        if mode == O_WRONLY && flags & O_NONBLOCK != 0 && n == 0 {
            return Err(ENXIO);
        }
        s.join(read, write);
        (n > 0, opens)
    };
    pipe.changed();
    let mut end = End {
        pipe: pipe.clone(),
        read,
        write,
        packet: core::sync::atomic::AtomicBool::new(flags & crate::fd::O_DIRECT != 0),
        inode: Some(n),
        left: false,
    };
    // O_RDWR never blocks: the opener is both reader and writer.
    if flags & O_NONBLOCK == 0 && !(read && write) && !there {
        let r = wait_event(&[&pipe.rq, &pipe.wq], None, true, || {
            (other(&pipe.st.lock()).1 != opens).then_some(())
        });
        if r.is_err() {
            // A signal doesn't undo an open that a partner already saw; else
            // none sees it from here on.
            let mut s = pipe.st.lock();
            if other(&s).1 == opens {
                s.readers -= read as usize;
                s.writers -= write as usize;
                end.left = true;
                drop(s);
                return Err(ERESTARTSYS);
            }
        }
    }
    let end = Arc::new(end);
    Ok(end)
}
