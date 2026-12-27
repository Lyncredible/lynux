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
        crate::task::signal::mask_changed(false);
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

pub fn sys_rt_sigpending(set: u64, size: u64) -> KResult<u64> {
    // Up to 8 bytes; a shorter size copies only that much (Linux).
    if size > 8 {
        return Err(EINVAL);
    }
    let t = current();
    let p = t.inner.lock().pending | t.process.sig.lock().shared_pending;
    uaccess::write_bytes(set, &p.to_le_bytes()[..size as usize])?;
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
    crate::task::signal::mask_changed(false);
    let _ = wait_event::<()>(&[], None, true, || None);
    // Restarts (with the mask restored) when no handler runs.
    Err(ERESTARTNOHAND)
}

pub fn sys_pause() -> KResult<u64> {
    let _ = wait_event::<()>(&[], None, true, || None);
    Err(ERESTARTNOHAND)
}

pub fn sys_rt_sigtimedwait(set: u64, info: u64, ts: u64, size: u64) -> KResult<u64> {
    if size != 8 {
        return Err(EINVAL);
    }
    let want = uaccess::read::<u64>(set)? & !UNBLOCKABLE;
    let deadline = if ts != 0 {
        let [s, ns]: [i64; 2] = uaccess::read(ts)?;
        if s < 0 || !(0..1_000_000_000).contains(&ns) {
            return Err(EINVAL);
        }
        let ns = (s as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ns as u64);
        Some(crate::arch::time::monotonic_ns().saturating_add(ns))
    } else {
        None
    };
    let t = current();
    // Consumes the timer notification too, even when `info` is NULL.
    let take = || -> Option<(u32, Option<crate::task::signal::Info>)> {
        let mut i = t.inner.lock();
        let mut s = t.process.sig.lock();
        let sig = crate::task::signal::next(i.pending, s.shared_pending, want)?;
        let info = crate::task::signal::take_pending(t, &mut i, &mut s, sig);
        Some((sig, info))
    };
    let mut r = take().map(Ok).ok_or(WaitError::TimedOut);
    if r.is_err() && deadline.is_none_or(|d| d > crate::arch::time::monotonic_ns()) {
        // Open for it meanwhile, so that it can be the one picked.
        {
            let mut i = t.inner.lock();
            i.real_blocked = i.sigmask;
            i.sigmask &= !want;
        }
        r = wait_event(&[], deadline, true, || {
            if let Some(s) = take() {
                return Some(Ok(s));
            }
            t.signal_pending().then_some(Err(EINTR))
        });
        {
            let mut i = t.inner.lock();
            i.sigmask = core::mem::take(&mut i.real_blocked);
        }
        // One that came since it looked.
        if !matches!(r, Ok(Ok(_)))
            && let Some(s) = take()
        {
            r = Ok(Ok(s));
        }
        crate::task::signal::mask_changed(false);
    }
    let (sig, timer) = match r {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e),
        Err(WaitError::TimedOut) => return Err(EAGAIN),
        Err(_) => return Err(EINTR),
    };
    if info != 0 {
        let mut b = [0u8; 128];
        crate::task::signal::fill_siginfo(sig, timer, None, &mut b);
        uaccess::write_bytes(info, &b)?;
    }
    Ok(sig as u64)
}

pub fn sys_sigaltstack(ss: u64, old: u64) -> KResult<u64> {
    // Linux reads the new stack first, sets it, and writes the old one
    // only if that worked (the two may share a buffer).
    let new = if ss != 0 {
        let b: [u8; 24] = uaccess::read(ss)?;
        Some((
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            i32::from_le_bytes(b[8..12].try_into().unwrap()),
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
        ))
    } else {
        None
    };
    let t = current();
    let cur = t.inner.lock().altstack;
    let rsp = t.trap_frame().rsp;
    if let Some((sp, flags, size)) = new {
        const SS_ONSTACK: i32 = 1;
        const SS_DISABLE: i32 = 2;
        const SS_AUTODISARM: i32 = 1 << 31;
        const MINSIGSTKSZ: u64 = 2048;
        // Not while running on it (as Linux do_sigaltstack).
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
    if old != 0 {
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
    Ok(0)
}

pub fn sys_kill(pid: i32, sig: u32) -> KResult<u64> {
    kill_pid(pid, sig)?;
    Ok(0)
}

pub fn sys_tkill(tid: i32, sig: u32) -> KResult<u64> {
    if tid <= 0 {
        return Err(EINVAL);
    }
    tkill(0, tid, sig)
}

pub fn sys_tgkill(tgid: i32, tid: i32, sig: u32) -> KResult<u64> {
    if tid <= 0 || tgid <= 0 {
        return Err(EINVAL);
    }
    tkill(tgid, tid, sig)
}

fn tkill(tgid: i32, tid: i32, sig: u32) -> KResult<u64> {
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
        let s = crate::task::signal::sender(&t.process, crate::task::signal::SI_TKILL);
        crate::task::signal::send_thread_info(&t, sig, Some(s))?;
    }
    Ok(0)
}

/// rt_sigqueueinfo / rt_tgsigqueueinfo (`tid` Some): queue `sig` with the
/// caller's siginfo (si_code, si_pid, si_uid, si_value). Only kernel-like
/// codes (>= 0, SI_TKILL) are refused, and only toward others (as Linux).
pub fn sys_sigqueueinfo(tgid: i32, tid: Option<i32>, sig: u32, uinfo: u64) -> KResult<u64> {
    use crate::task::signal::{SI_TKILL, Sender, init_drops, send_process_via, send_thread_info};
    let b: [u8; 32] = uaccess::read(uinfo)?;
    let w = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let info = Sender {
        code: w(8) as i32,
        pid: w(16),
        uid: w(20),
        value: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        poll: false,
        times: (0, 0),
    };
    // Linux's order: the ids (rt_tgsigqueueinfo), the self-only si_code
    // rule against the caller's own thread id, the target (ESRCH), then
    // the signal number.
    let me = current_arc();
    if tid.is_some_and(|t| t <= 0) || tid.is_some() && tgid <= 0 {
        return Err(EINVAL);
    }
    let own = crate::pidns::vnr(me.tid()) as i32;
    if (info.code >= 0 || info.code == SI_TKILL) && tid.unwrap_or(tgid) != own {
        return Err(EPERM);
    }
    let (proc_, thread, via) = match tid {
        Some(tid) => {
            let t = crate::pidns::find_task(tid as u32).ok_or(ESRCH)?;
            if crate::pidns::vnr(t.pid()) != tgid as u32 {
                return Err(ESRCH);
            }
            (t.process.clone(), Some(t), None)
        }
        None => {
            let (p, via) = crate::task::signal::by_number(tgid as u32).ok_or(ESRCH)?;
            (p, None, via)
        }
    };
    if sig > 64 {
        return Err(EINVAL);
    }
    if !crate::task::cred::may_signal(&me.process, &proc_, sig) {
        return Err(EPERM);
    }
    if sig == 0 || init_drops(&proc_, sig) {
        return Ok(0);
    }
    match thread {
        Some(t) => send_thread_info(&t, sig, Some(info))?,
        None => send_process_via(&proc_, via.as_ref(), sig, Some(info))?,
    }
    Ok(0)
}
