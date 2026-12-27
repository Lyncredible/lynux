//! signalfd(2): read blocked signals as `struct signalfd_siginfo`.
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::current;
use crate::task::signal::{SIGCHLD, SIGKILL, SIGSTOP, bit};
use crate::task::wait::{WaitError, wait_event};
use alloc::sync::Arc;

const INFO: usize = 128;

pub struct SignalFd {
    mask: SpinLock<u64>,
    ino: u64,
}

impl SignalFd {
    pub fn new(mask: u64) -> Arc<SignalFd> {
        let s = Arc::new(SignalFd {
            mask: SpinLock::new(0),
            ino: procfs_ino(),
        });
        s.set_mask(mask);
        s
    }

    pub fn set_mask(&self, m: u64) {
        *self.mask.lock() = m & !(bit(SIGKILL) | bit(SIGSTOP));
        current().process.sig_head.wake(0);
    }

    /// Dequeue one signal in the mask pending for the caller.
    fn take(&self) -> Option<(u32, Option<crate::task::signal::Info>)> {
        let want = *self.mask.lock();
        let t = current();
        let mut i = t.inner.lock();
        let mut s = t.process.sig.lock();
        let sig = crate::task::signal::next(i.pending, s.shared_pending, want)?;
        let info = crate::task::signal::take_pending(t, &mut i, &mut s, sig);
        Some((sig, info))
    }

    fn pending(&self) -> bool {
        let want = *self.mask.lock();
        let t = current();
        let p = t.inner.lock().pending;
        (p | t.process.sig.lock().shared_pending) & want != 0
    }
}

impl Node for SignalFd {
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        (w == crate::fs::Wait::Read).then_some("signalfd_dequeue")
    }
    fn fdinfo(&self) -> alloc::string::String {
        alloc::format!("sigmask:\t{:016x}\n", *self.mask.lock())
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
        INFO
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        if buf.len() < INFO {
            return Err(EINVAL);
        }
        let t = current();
        let first = if nb {
            self.take().ok_or(EAGAIN)?
        } else {
            // Interruptible: signal delivery kicks interruptible sleepers
            // (and every thread when the signal is blocked in all of them).
            match wait_event(&[], None, true, || {
                if let Some(s) = self.take() {
                    return Some(Ok(s));
                }
                t.signal_pending().then_some(Err(ERESTARTSYS))
            }) {
                Ok(r) => r?,
                Err(WaitError::TimedOut) => return Err(EAGAIN),
                Err(_) => return Err(ERESTARTSYS),
            }
        };
        let mut n = 0;
        let mut sig = Some(first);
        while let Some((s, timer)) = sig {
            let rec = &mut buf[n..n + INFO];
            rec.fill(0);
            rec[0..4].copy_from_slice(&s.to_le_bytes()); // ssi_signo
            if let Some(i) = timer {
                let (code, a, b, value) = crate::task::signal::info_fields(i);
                // SIL_POLL: SIGPOLL's, or by si_code (other exit signals).
                let poll = matches!(i, crate::task::signal::Info::Sender(x)
                    if x.poll || s != SIGCHLD && (1..=6).contains(&code));
                rec[8..12].copy_from_slice(&code.to_le_bytes());
                if let crate::task::signal::Info::Timer(_) = i {
                    rec[24..28].copy_from_slice(&a.to_le_bytes()); // ssi_tid
                    rec[32..36].copy_from_slice(&b.to_le_bytes()); // ssi_overrun
                } else if poll {
                    // ssi_fd and ssi_band only.
                    rec[20..24].copy_from_slice(&(value as u32).to_le_bytes()); // ssi_fd
                    rec[28..32].copy_from_slice(&a.to_le_bytes()); // ssi_band
                } else {
                    rec[12..16].copy_from_slice(&a.to_le_bytes()); // ssi_pid
                    rec[16..20].copy_from_slice(&b.to_le_bytes()); // ssi_uid
                }
                if s == SIGCHLD
                    && code > 0
                    && let crate::task::signal::Info::Sender(x) = i
                {
                    rec[56..64].copy_from_slice(&x.times.0.to_le_bytes()); // ssi_utime
                    rec[64..72].copy_from_slice(&x.times.1.to_le_bytes()); // ssi_stime
                }
                if s == SIGCHLD && code > 0 {
                    rec[40..44].copy_from_slice(&(value as u32).to_le_bytes()); // ssi_status
                } else if !poll {
                    rec[44..48].copy_from_slice(&(value as i32).to_le_bytes()); // ssi_int
                    rec[48..56].copy_from_slice(&value.to_le_bytes()); // ssi_ptr
                }
            } else {
                rec[8..12].copy_from_slice(&0i32.to_le_bytes()); // SI_USER
            }
            n += INFO;
            sig = if buf.len() - n >= INFO {
                self.take()
            } else {
                None
            };
        }
        Ok(n)
    }
    /// Of who asks: signals of another process that has it don't count.
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&current().process.sig_head)
    }
    fn poll(&self) -> u16 {
        if self.pending() { POLLIN } else { 0 }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
