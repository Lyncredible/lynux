//! Signal syscalls.
use crate::arch::TrapFrame;
use crate::errno::*;
use crate::task::signal::*;
use crate::task::wait::{WaitError, wait_event};
use crate::task::{current, current_arc};
use crate::uaccess;

pub fn sys_rt_sigaction(sig: u32, act: u64, old: u64, size: u64) -> KResult<u64> {
    if sig == 0 || sig > 64 || size != 8 {
        return Err(EINVAL);
    }
    let p = &current().process;
    let prev = p.sig.lock().actions[sig as usize];
    if act != 0 {
        if sig == SIGKILL || sig == SIGSTOP {
            return Err(EINVAL);
        }
        let a: SigAction = uaccess::read(act)?;
        p.sig.lock().actions[sig as usize] = SigAction {
            mask: a.mask & !UNBLOCKABLE,
            ..a
        };
        // Setting SIG_IGN discards pending instances.
        if a.handler == SIG_IGN {
            crate::task::signal::flush(p, bit(sig), true);
        }
    }
    if old != 0 {
        uaccess::write(old, prev)?;
    }
    Ok(0)
}

pub fn sys_rt_sigprocmask(how: u32, set: u64, old: u64, size: u64) -> KResult<u64> {
    if size != 8 {
        return Err(EINVAL);
    }
    let t = current();
    let cur = t.inner.lock().sigmask;
    if set != 0 {
        let s: u64 = uaccess::read(set)?;
        let n = match how {
            0 => cur | s,
            1 => cur & !s,
            2 => s,
            _ => return Err(EINVAL),
        };
        t.inner.lock().sigmask = n & !UNBLOCKABLE;
    }
    if old != 0 {
        uaccess::write(old, cur)?;
    }
    Ok(0)
}

pub fn sys_rt_sigreturn(tf: &mut TrapFrame) -> KResult<u64> {
    if sigreturn(tf).is_err() {
        crate::task::exit::exit_group(SIGSEGV as i32);
    }
    Ok(0)
}

pub fn sys_rt_sigpending(set: u64) -> KResult<u64> {
    let t = current();
    let p = t.inner.lock().pending | t.process.sig.lock().shared_pending;
    uaccess::write(set, p)?;
    Ok(0)
}

pub fn sys_rt_sigsuspend(set: u64, size: u64) -> KResult<u64> {
    if size != 8 {
        return Err(EINVAL);
    }
    let m: u64 = uaccess::read(set)?;
    let t = current();
    {
        let mut i = t.inner.lock();
        i.saved_mask = Some(i.sigmask);
        i.sigmask = m & !UNBLOCKABLE;
    }
    let _ = wait_event::<()>(&[], None, true, || None);
    Err(EINTR)
}

pub fn sys_pause() -> KResult<u64> {
    let _ = wait_event::<()>(&[], None, true, || None);
    Err(EINTR)
}

pub fn sys_rt_sigtimedwait(set: u64, info: u64, ts: u64, size: u64) -> KResult<u64> {
    if size != 8 {
        return Err(EINVAL);
    }
    let want: u64 = uaccess::read(set)?;
    let deadline = if ts != 0 {
        let s: i64 = uaccess::read(ts)?;
        let ns: i64 = uaccess::read(ts + 8)?;
        Some(crate::arch::time::monotonic_ns() + s as u64 * 1_000_000_000 + ns as u64)
    } else {
        None
    };
    let t = current();
    // Consumes the timer notification too, even when `info` is NULL.
    let take = || -> Option<(u32, Option<crate::task::itimer::TimerInfo>)> {
        let mut i = t.inner.lock();
        let mut s = t.process.sig.lock();
        let avail = (i.pending | s.shared_pending) & want;
        if avail == 0 {
            return None;
        }
        let sig = avail.trailing_zeros() + 1;
        let info = crate::task::signal::take_pending(t, &mut i, &mut s, sig);
        Some((sig, info))
    };
    // Temporarily unblock nothing: signals in `want` are normally blocked.
    let r = wait_event(&[], deadline, true, || {
        if let Some(s) = take() {
            return Some(Ok(s));
        }
        if t.signal_pending() {
            return Some(Err(EINTR));
        }
        None
    });
    let (sig, timer) = match r {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e),
        Err(WaitError::TimedOut) => return Err(EAGAIN),
        Err(_) => return Err(EINTR),
    };
    if info != 0 {
        let mut b = [0u8; 128];
        crate::task::signal::fill_siginfo(&t.process, sig, timer, None, &mut b);
        uaccess::write_bytes(info, &b)?;
    }
    Ok(sig as u64)
}

pub fn sys_sigaltstack(ss: u64, old: u64) -> KResult<u64> {
    let t = current();
    let cur = t.inner.lock().altstack;
    if old != 0 {
        let rsp = t.trap_frame().rsp;
        let on = cur.size != 0 && rsp >= cur.sp && rsp < cur.sp + cur.size;
        let flags = if cur.size == 0 {
            2
        } else if on {
            1
        } else {
            0
        };
        uaccess::write::<u64>(old, cur.sp)?;
        uaccess::write::<i32>(old + 8, flags)?;
        uaccess::write::<u64>(old + 16, cur.size)?;
    }
    if ss != 0 {
        const SS_ONSTACK: i32 = 1;
        const SS_DISABLE: i32 = 2;
        const SS_AUTODISARM: i32 = 1 << 31;
        const MINSIGSTKSZ: u64 = 2048;
        let sp: u64 = uaccess::read(ss)?;
        let flags: i32 = uaccess::read(ss + 8)?;
        let size: u64 = uaccess::read(ss + 16)?;
        // Not while running on it (as Linux do_sigaltstack).
        let rsp = t.trap_frame().rsp;
        if cur.size != 0 && rsp > cur.sp && rsp - cur.sp <= cur.size {
            return Err(EPERM);
        }
        let mode = flags & !SS_AUTODISARM;
        if !matches!(mode, 0 | SS_ONSTACK | SS_DISABLE) {
            return Err(EINVAL);
        }
        let n = if mode == SS_DISABLE {
            AltStack::default()
        } else if size < MINSIGSTKSZ {
            return Err(ENOMEM);
        } else {
            AltStack { sp, flags, size }
        };
        t.inner.lock().altstack = n;
    }
    Ok(0)
}

pub fn sys_kill(pid: i32, sig: u32) -> KResult<u64> {
    kill_pid(pid, sig)?;
    Ok(0)
}

pub fn sys_tgkill(tgid: i32, tid: i32, sig: u32) -> KResult<u64> {
    let t = crate::pidns::find_task(tid as u32).ok_or(ESRCH)?;
    if tgid > 0 && crate::pidns::vnr(t.pid()) != tgid as u32 {
        return Err(ESRCH);
    }
    if sig > 64 {
        return Err(EINVAL);
    }
    if !crate::task::cred::may_signal(&current_arc().process, &t.process, sig) {
        return Err(EPERM);
    }
    if sig != 0 && !crate::task::signal::init_drops(&t.process, sig) {
        send_thread(&t, sig);
    }
    Ok(0)
}
