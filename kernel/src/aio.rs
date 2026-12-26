//! Linux asynchronous I/O (io_setup, io_destroy, io_submit, io_cancel,
//! io_getevents, io_pgetevents).
use crate::errno::*;
use crate::eventfd::EventFd;
use crate::fd::File;
use crate::fs::{Node, POLLERR, POLLHUP, POLLNVAL, tmpfs::TmpNode};
use crate::mm::vm::{MAP_SHARED, PROT_READ, PROT_WRITE, page_up};
use crate::sync::SpinLock;
use crate::syscall::fs::{io_file, sys_pread, sys_preadv2, sys_pwrite, sys_pwritev2};
use crate::syscall::mount::sys_fsync;
use crate::task::current;
use crate::task::wait::{POLL_WAIT, WaitError, WaitQueue, wait_event};
use crate::uaccess;
use alloc::sync::Arc;
use alloc::sync::Weak;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

const AIO_RING_MAGIC: u32 = 0xa10a_10a1;
const AIO_RING_COMPAT: u32 = 1;
const AIO_RING_HDR: usize = 32;
const IO_EVENT_SIZE: usize = 32;
const AIO_MAX_NR: u32 = 65536;

const IOCB_CMD_PREAD: u16 = 0;
const IOCB_CMD_PWRITE: u16 = 1;
const IOCB_CMD_FSYNC: u16 = 2;
const IOCB_CMD_FDSYNC: u16 = 3;
const IOCB_CMD_POLL: u16 = 5;
const IOCB_CMD_PREADV: u16 = 7;
const IOCB_CMD_PWRITEV: u16 = 8;

const IOCB_FLAG_RESFD: u32 = 1 << 0;

static NEXT_ID: AtomicU32 = AtomicU32::new(0);

/// Contexts with deferred IOCB_CMD_POLLs, re-polled by `kick` once
/// readiness may have changed (Linux completes them from the file's
/// wakeup, without io_getevents).
static WATCHED: SpinLock<Vec<Weak<AioCtx>>> = SpinLock::new(Vec::new());
static WATCHING: AtomicUsize = AtomicUsize::new(0);
/// The poll generation `kick` last saw.
static KICKED: AtomicU64 = AtomicU64::new(0);

/// Complete deferred polls whose files became ready. Called where no
/// locks are held (on the way back to user mode and from the idle loop),
/// since a file's poll may take its own locks; cheap when nothing waits.
pub fn kick() {
    if WATCHING.load(Ordering::Relaxed) == 0 {
        return;
    }
    let seen = crate::task::wait::poll_generation();
    if KICKED.swap(seen, Ordering::AcqRel) == seen {
        return;
    }
    let ctxs: Vec<Arc<AioCtx>> = WATCHED.lock().iter().filter_map(|w| w.upgrade()).collect();
    for c in &ctxs {
        c.poll_pending();
    }
    let mut w = WATCHED.lock();
    w.retain(|x| {
        x.upgrade()
            .is_some_and(|c| !c.state.lock().polls.is_empty())
    });
    WATCHING.store(w.len(), Ordering::Relaxed);
}

fn watch(ctx: &Arc<AioCtx>) {
    let mut w = WATCHED.lock();
    if !w.iter().any(|x| x.as_ptr() == Arc::as_ptr(ctx)) {
        w.push(Arc::downgrade(ctx));
        WATCHING.store(w.len(), Ordering::Relaxed);
    }
}

#[derive(Clone, Copy)]
struct IoEvent {
    data: u64,
    obj: u64,
    res: i64,
    res2: i64,
}

impl IoEvent {
    fn to_bytes(self) -> [u8; IO_EVENT_SIZE] {
        let mut b = [0u8; IO_EVENT_SIZE];
        b[0..8].copy_from_slice(&self.data.to_le_bytes());
        b[8..16].copy_from_slice(&self.obj.to_le_bytes());
        b[16..24].copy_from_slice(&self.res.to_le_bytes());
        b[24..32].copy_from_slice(&self.res2.to_le_bytes());
        b
    }

    fn from_bytes(b: &[u8; IO_EVENT_SIZE]) -> Self {
        let u = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        Self {
            data: u(0),
            obj: u(8),
            res: u(16) as i64,
            res2: u(24) as i64,
        }
    }
}

struct PendingPoll {
    obj: u64,
    data: u64,
    file: Arc<File>,
    mask: u16,
    resfd: Option<Arc<dyn Node>>,
}

fn signal_resfd(r: Option<&Arc<dyn Node>>) {
    if let Some(efd) = r.and_then(|n| n.as_any().downcast_ref::<EventFd>()) {
        efd.signal(1);
    }
}

struct AioState {
    dead: bool,
    in_flight: usize,
    polls: Vec<PendingPoll>,
}

pub struct AioCtx {
    ring: Arc<TmpNode>,
    ring_addr: u64,
    ring_len: u64,
    cap: u32,
    wq: WaitQueue,
    state: SpinLock<AioState>,
}

impl AioCtx {
    fn read_u32(&self, off: u64) -> u32 {
        let mut b = [0u8; 4];
        let _ = self.ring.read_at(off, &mut b, true);
        u32::from_le_bytes(b)
    }

    fn write_u32(&self, off: u64, v: u32) {
        let _ = self.ring.write_at(off, &v.to_le_bytes(), true);
    }

    fn head_tail(&self) -> (u32, u32) {
        let h = self.read_u32(8);
        let t = self.read_u32(12);
        if h >= self.cap || t >= self.cap {
            (0, 0)
        } else {
            (h, t)
        }
    }

    fn ring_used(&self, polls: usize) -> usize {
        let (h, t) = self.head_tail();
        let queued = if t >= h { t - h } else { self.cap - h + t } as usize;
        queued + polls
    }

    /// Append a completed event to the shared ring; returns false if full.
    fn push_event_locked(&self, st: &AioState, ev: IoEvent) -> bool {
        if st.dead {
            return false;
        }
        let (h, t) = self.head_tail();
        let next = (t + 1) % self.cap;
        if next == h {
            return false;
        }
        let off = AIO_RING_HDR as u64 + t as u64 * IO_EVENT_SIZE as u64;
        let _ = self.ring.write_at(off, &ev.to_bytes(), true);
        self.write_u32(12, next);
        true
    }

    /// Reserve one ring slot before executing an I/O request so a full ring
    /// fails with EAGAIN before side effects occur.
    fn reserve_slot(&self) -> KResult<()> {
        let mut st = self.state.lock();
        if st.dead || self.ring_used(st.polls.len() + st.in_flight) + 1 >= self.cap as usize {
            return Err(EAGAIN);
        }
        st.in_flight += 1;
        Ok(())
    }

    fn complete_reserved(&self, ev: IoEvent, resfd: Option<Arc<dyn Node>>) {
        {
            let mut st = self.state.lock();
            st.in_flight = st.in_flight.saturating_sub(1);
            let _ = self.push_event_locked(&st, ev);
        }
        self.wq.wake_all();
        signal_resfd(resfd.as_ref());
    }

    /// Re-poll any pending IOCB_CMD_POLL requests and complete ready ones.
    fn poll_pending(&self) {
        let mut wakes = Vec::new();
        {
            let mut st = self.state.lock();
            let mut i = 0;
            while i < st.polls.len() {
                let ready = crate::io_uring::poll_only(&st.polls[i].file);
                let rev = ready & (st.polls[i].mask | POLLERR | POLLHUP | POLLNVAL);
                if rev != 0 {
                    let p = st.polls.remove(i);
                    // As Linux's aio_poll_wake, the result is the wakeup's
                    // mask, not filtered by the requested events; files that
                    // tell of changes give none (aio_poll_complete_work).
                    let res = if p.file.node.is_stream() { ready } else { rev };
                    let ev = IoEvent {
                        data: p.data,
                        obj: p.obj,
                        res: res as i64,
                        res2: 0,
                    };
                    if self.push_event_locked(&st, ev) {
                        wakes.push(p.resfd);
                    }
                } else {
                    i += 1;
                }
            }
        }
        if !wakes.is_empty() {
            self.wq.wake_all();
            for r in wakes {
                signal_resfd(r.as_ref());
            }
        }
    }

    fn pop_events(&self, out: &mut Vec<IoEvent>, max: usize) -> bool {
        let st = self.state.lock();
        let (mut h, t) = self.head_tail();
        while out.len() < max && h != t {
            let mut b = [0u8; IO_EVENT_SIZE];
            let off = AIO_RING_HDR as u64 + h as u64 * IO_EVENT_SIZE as u64;
            let _ = self.ring.read_at(off, &mut b, true);
            out.push(IoEvent::from_bytes(&b));
            h = (h + 1) % self.cap;
        }
        self.write_u32(8, h);
        st.dead
    }
}

fn lookup_ctx(ctx_id: u64) -> KResult<Arc<AioCtx>> {
    current()
        .mm()
        .aio
        .lock()
        .get(&ctx_id)
        .cloned()
        .ok_or(EINVAL)
}

/// io_setup(2): create an AIO context and map its completion ring.
pub fn sys_io_setup(nr_events: u32, ctx_idp: u64) -> KResult<u64> {
    let cur: u64 = uaccess::read(ctx_idp)?;
    if cur != 0 || nr_events == 0 || (nr_events as i32) < 0 || nr_events > AIO_MAX_NR {
        return Err(EINVAL);
    }
    let want_bytes = AIO_RING_HDR + (nr_events as usize + 1) * IO_EVENT_SIZE;
    let ring_len = page_up(want_bytes as u64);
    let cap = ((ring_len as usize - AIO_RING_HDR) / IO_EVENT_SIZE) as u32;
    let ring = TmpNode::new_anon_file();
    ring.truncate(ring_len)?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut hdr = [0u8; AIO_RING_HDR];
    hdr[0..4].copy_from_slice(&id.to_le_bytes());
    hdr[4..8].copy_from_slice(&cap.to_le_bytes());
    hdr[16..20].copy_from_slice(&AIO_RING_MAGIC.to_le_bytes());
    hdr[20..24].copy_from_slice(&AIO_RING_COMPAT.to_le_bytes());
    hdr[28..32].copy_from_slice(&(AIO_RING_HDR as u32).to_le_bytes());
    ring.write_at(0, &hdr, true)?;

    let mm = current().mm();
    let ring_node: Arc<dyn Node> = ring.clone();
    let addr = mm.inner.lock().mmap(
        0,
        ring_len,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        Some(ring_node),
        0,
        "[aio]".into(),
    )?;
    let ctx = Arc::new(AioCtx {
        ring,
        ring_addr: addr,
        ring_len,
        cap,
        wq: WaitQueue::new(),
        state: SpinLock::new(AioState {
            dead: false,
            in_flight: 0,
            polls: Vec::new(),
        }),
    });
    mm.aio.lock().insert(addr, ctx);
    if let Err(e) = uaccess::write::<u64>(ctx_idp, addr) {
        mm.aio.lock().remove(&addr);
        mm.inner.lock().unmap(addr, addr + ring_len);
        return Err(e);
    }
    Ok(0)
}

/// io_destroy(2): destroy an AIO context and unmap its ring.
pub fn sys_io_destroy(ctx_id: u64) -> KResult<u64> {
    let mm = current().mm();
    let ctx = mm.aio.lock().remove(&ctx_id).ok_or(EINVAL)?;
    {
        let mut st = ctx.state.lock();
        st.dead = true;
        st.polls.clear();
    }
    ctx.wq.wake_all();
    mm.inner
        .lock()
        .unmap(ctx.ring_addr, ctx.ring_addr + ctx.ring_len);
    Ok(0)
}

struct Iocb {
    data: u64,
    rw_flags: u32,
    opcode: u16,
    fildes: i32,
    buf: u64,
    nbytes: u64,
    offset: i64,
    reserved2: u64,
    flags: u32,
    resfd: i32,
}

fn read_iocb(ptr: u64) -> KResult<Iocb> {
    let b: [u8; 64] = uaccess::read(ptr)?;
    let u64le = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let u32le = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u16le = |o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap());
    Ok(Iocb {
        data: u64le(0),
        rw_flags: u32le(12),
        opcode: u16le(16),
        fildes: u32le(20) as i32,
        buf: u64le(24),
        nbytes: u64le(32),
        offset: u64le(40) as i64,
        reserved2: u64le(48),
        flags: u32le(56),
        resfd: u32le(60) as i32,
    })
}

fn submit_one(ctx: &Arc<AioCtx>, cb_ptr: u64) -> KResult<()> {
    let cb = read_iocb(cb_ptr)?;
    if cb.reserved2 != 0 {
        return Err(EINVAL);
    }
    let resfd = if cb.flags & IOCB_FLAG_RESFD != 0 {
        let rf = io_file(cb.resfd)?;
        if rf.node.as_any().downcast_ref::<EventFd>().is_none() {
            return Err(EINVAL);
        }
        Some(rf.node.clone())
    } else {
        None
    };

    let f = io_file(cb.fildes)?;
    match cb.opcode {
        IOCB_CMD_PREAD => {
            if !f.readable() {
                return Err(EBADF);
            }
            if cb.offset < 0 {
                return Err(EINVAL);
            }
            if cb.rw_flags & !0x1f != 0 {
                return Err(EOPNOTSUPP);
            }
            ctx.reserve_slot()?;
            let res = match sys_pread(cb.fildes, cb.buf, cb.nbytes, cb.offset) {
                Ok(n) => n as i64,
                Err(e) => -(e.0 as i64),
            };
            ctx.complete_reserved(
                IoEvent {
                    data: cb.data,
                    obj: cb_ptr,
                    res,
                    res2: 0,
                },
                resfd,
            );
            Ok(())
        }
        IOCB_CMD_PWRITE => {
            if !f.writable() {
                return Err(EBADF);
            }
            if cb.offset < 0 {
                return Err(EINVAL);
            }
            if cb.rw_flags & !0x1f != 0 {
                return Err(EOPNOTSUPP);
            }
            ctx.reserve_slot()?;
            let res = match sys_pwrite(cb.fildes, cb.buf, cb.nbytes, cb.offset) {
                Ok(n) => n as i64,
                Err(e) => -(e.0 as i64),
            };
            ctx.complete_reserved(
                IoEvent {
                    data: cb.data,
                    obj: cb_ptr,
                    res,
                    res2: 0,
                },
                resfd,
            );
            Ok(())
        }
        IOCB_CMD_PREADV => {
            if !f.readable() {
                return Err(EBADF);
            }
            if cb.offset < 0 {
                return Err(EINVAL);
            }
            ctx.reserve_slot()?;
            let res = match sys_preadv2(cb.fildes, cb.buf, cb.nbytes, cb.offset, cb.rw_flags) {
                Ok(n) => n as i64,
                Err(e) => -(e.0 as i64),
            };
            ctx.complete_reserved(
                IoEvent {
                    data: cb.data,
                    obj: cb_ptr,
                    res,
                    res2: 0,
                },
                resfd,
            );
            Ok(())
        }
        IOCB_CMD_PWRITEV => {
            if !f.writable() {
                return Err(EBADF);
            }
            if cb.offset < 0 {
                return Err(EINVAL);
            }
            ctx.reserve_slot()?;
            let res = match sys_pwritev2(cb.fildes, cb.buf, cb.nbytes, cb.offset, cb.rw_flags) {
                Ok(n) => n as i64,
                Err(e) => -(e.0 as i64),
            };
            ctx.complete_reserved(
                IoEvent {
                    data: cb.data,
                    obj: cb_ptr,
                    res,
                    res2: 0,
                },
                resfd,
            );
            Ok(())
        }
        IOCB_CMD_FSYNC | IOCB_CMD_FDSYNC => {
            ctx.reserve_slot()?;
            let res = match sys_fsync(cb.fildes) {
                Ok(_) => 0,
                Err(e) => -(e.0 as i64),
            };
            ctx.complete_reserved(
                IoEvent {
                    data: cb.data,
                    obj: cb_ptr,
                    res,
                    res2: 0,
                },
                resfd,
            );
            Ok(())
        }
        IOCB_CMD_POLL => {
            if cb.nbytes != 0 || cb.offset != 0 || cb.buf > u32::MAX as u64 {
                return Err(EINVAL);
            }
            ctx.reserve_slot()?;
            let mask = cb.buf as u16;
            let rev = f.poll() & (mask | POLLERR | POLLHUP | POLLNVAL);
            if rev != 0 {
                ctx.complete_reserved(
                    IoEvent {
                        data: cb.data,
                        obj: cb_ptr,
                        res: rev as i64,
                        res2: 0,
                    },
                    resfd,
                );
                return Ok(());
            }
            let mut st = ctx.state.lock();
            st.in_flight = st.in_flight.saturating_sub(1);
            if st.dead {
                return Err(EINVAL);
            }
            st.polls.push(PendingPoll {
                obj: cb_ptr,
                data: cb.data,
                file: f,
                mask,
                resfd,
            });
            drop(st);
            watch(ctx);
            // Ready between the check above and `watch`, the file's wakeup
            // may have run `kick` before this context was registered: look
            // again now that any later change will rescan it.
            ctx.poll_pending();
            Ok(())
        }
        _ => Err(EINVAL),
    }
}

/// io_submit(2): submit `nr` AIO control blocks.
pub fn sys_io_submit(ctx_id: u64, nr: i64, iocbpp: u64) -> KResult<u64> {
    if nr < 0 {
        return Err(EINVAL);
    }
    let ctx = lookup_ctx(ctx_id)?;
    if nr == 0 {
        return Ok(0);
    }
    let mut done = 0u64;
    for i in 0..nr as u64 {
        let cb_ptr = match uaccess::read::<u64>(iocbpp + i * 8) {
            Ok(p) => p,
            Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
        };
        if let Err(e) = submit_one(&ctx, cb_ptr) {
            return if done > 0 { Ok(done) } else { Err(e) };
        }
        done += 1;
    }
    Ok(done)
}

/// io_cancel(2): cancel a pending asynchronous request (IOCB_CMD_POLL).
pub fn sys_io_cancel(ctx_id: u64, iocb: u64, _result: u64) -> KResult<u64> {
    // Linux reads aio_key first (KIOCB_KEY is 0), then looks up the context.
    let key: u32 = uaccess::read(iocb.wrapping_add(8))?;
    if key != 0 {
        return Err(EINVAL);
    }
    let ctx = lookup_ctx(ctx_id)?;
    let resfd = {
        let mut st = ctx.state.lock();
        let Some(pos) = st.polls.iter().position(|p| p.obj == iocb) else {
            return Err(EINVAL);
        };
        let p = st.polls.remove(pos);
        let _ = ctx.push_event_locked(
            &st,
            IoEvent {
                data: p.data,
                obj: p.obj,
                res: 0,
                res2: 0,
            },
        );
        p.resfd
    };
    ctx.wq.wake_all();
    signal_resfd(resfd.as_ref());
    Err(EINPROGRESS)
}

fn do_getevents(ctx_id: u64, min_nr: i64, nr: i64, events: u64, timeout: u64) -> KResult<u64> {
    let (deadline, poll_only) = if timeout == 0 {
        (None, false)
    } else {
        let [s, ns]: [i64; 2] = uaccess::read(timeout)?;
        if s < 0 {
            (None, false)
        } else if s == 0 && ns <= 0 {
            (Some(0), true)
        } else {
            let dur = (s as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ns.max(0) as u64);
            (
                Some(crate::arch::time::monotonic_ns().saturating_add(dur)),
                false,
            )
        }
    };
    // Linux copies the timeout before looking up the context and checking
    // 0 <= min_nr <= nr.
    let ctx = lookup_ctx(ctx_id)?;
    if min_nr < 0 || min_nr > nr {
        return Err(EINVAL);
    }
    if nr == 0 {
        return Ok(0);
    }
    let want_min = min_nr as usize;
    let want_max = nr as usize;
    let mut got = Vec::new();

    let wait_res = wait_event(&[&ctx.wq, &POLL_WAIT], deadline, true, || {
        ctx.poll_pending();
        let dead = ctx.pop_events(&mut got, want_max);
        if got.len() >= want_min
            || dead
            || poll_only
            || deadline.is_some_and(|d| d <= crate::arch::time::monotonic_ns())
        {
            Some(())
        } else {
            None
        }
    });

    for (i, ev) in got.iter().enumerate() {
        uaccess::write_bytes(events + i as u64 * IO_EVENT_SIZE as u64, &ev.to_bytes())?;
    }
    if got.is_empty() && matches!(wait_res, Err(WaitError::Interrupted)) {
        return Err(EINTR);
    }
    Ok(got.len() as u64)
}

/// io_getevents(2): reap completed AIO events.
pub fn sys_io_getevents(
    ctx_id: u64,
    min_nr: i64,
    nr: i64,
    events: u64,
    timeout: u64,
) -> KResult<u64> {
    do_getevents(ctx_id, min_nr, nr, events, timeout)
}

/// io_pgetevents(2): reap completed AIO events with temporary signal mask.
pub fn sys_io_pgetevents(
    ctx_id: u64,
    min_nr: i64,
    nr: i64,
    events: u64,
    timeout: u64,
    usig: u64,
) -> KResult<u64> {
    let sigmask = if usig == 0 {
        0
    } else {
        let [mask_ptr, sigsetsize]: [u64; 2] = uaccess::read(usig)?;
        if mask_ptr != 0 && sigsetsize != 8 {
            return Err(EINVAL);
        }
        mask_ptr
    };
    crate::syscall::fs::with_sigmask(sigmask, || {
        do_getevents(ctx_id, min_nr, nr, events, timeout)
    })
}
