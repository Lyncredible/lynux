//! Miscellaneous syscalls.
use crate::arch::msr;
use crate::errno::*;
use crate::task::{current, find_process};
use crate::uaccess;

pub fn sys_uname(buf: u64) -> KResult<u64> {
    let mut b = [0u8; 65 * 6];
    let fields = [
        "Linux",
        "lynux",
        "6.8.0-lynux",
        "#1 SMP Lynux",
        "x86_64",
        "(none)",
    ];
    for (i, f) in fields.iter().enumerate() {
        b[i * 65..i * 65 + f.len()].copy_from_slice(f.as_bytes());
    }
    uaccess::write_bytes(buf, &b)?;
    Ok(0)
}

pub fn sys_arch_prctl(code: i32, addr: u64) -> KResult<u64> {
    let t = current();
    match code {
        0x1002 => {
            t.inner.lock().fs_base = addr;
            msr::wrmsr(msr::FS_BASE, addr);
            Ok(0)
        }
        0x1003 => {
            uaccess::write(addr, t.inner.lock().fs_base)?;
            Ok(0)
        }
        0x1001 => {
            t.inner.lock().gs_base = addr;
            msr::wrmsr(msr::KERNEL_GS_BASE, addr);
            Ok(0)
        }
        0x1004 => {
            uaccess::write(addr, t.inner.lock().gs_base)?;
            Ok(0)
        }
        0x3001 => Err(EINVAL), // ARCH_CET_STATUS
        _ => Err(EINVAL),
    }
}

pub fn sys_prlimit64(pid: u32, res: u32, new: u64, old: u64) -> KResult<u64> {
    if res >= 16 {
        return Err(EINVAL);
    }
    let p = if pid == 0 {
        current().process.clone()
    } else {
        find_process(pid).ok_or(ESRCH)?
    };
    let cur = p.rlimits.lock()[res as usize];
    if old != 0 {
        uaccess::write::<[u64; 2]>(old, [cur.0, cur.1])?;
    }
    if new != 0 {
        let [s, h]: [u64; 2] = uaccess::read(new)?;
        if s > h {
            return Err(EINVAL);
        }
        p.rlimits.lock()[res as usize] = (s, h);
    }
    Ok(0)
}

pub fn sys_getrusage(who: i32, buf: u64) -> KResult<u64> {
    use crate::task::acct;
    let t = current();
    let p = &t.process;
    let b = match who {
        0 => acct::rusage(acct::process_times(p), acct::note_rss(p, &t.mm())),
        -1 => acct::rusage(
            p.child_times.get(),
            p.cmaxrss_kb.load(core::sync::atomic::Ordering::Relaxed),
        ),
        1 => acct::rusage(t.times.get(), acct::note_rss(p, &t.mm())),
        _ => return Err(EINVAL),
    };
    uaccess::write_bytes(buf, &b)?;
    Ok(0)
}

pub fn sys_sysinfo(buf: u64) -> KResult<u64> {
    let (free, total) = crate::mm::frame::stats();
    let mut b = [0u8; 112];
    let up = crate::arch::time::monotonic_ns() / 1_000_000_000;
    b[0..8].copy_from_slice(&up.to_le_bytes());
    b[32..40].copy_from_slice(&(total as u64 * 4096).to_le_bytes());
    b[40..48].copy_from_slice(&(free as u64 * 4096).to_le_bytes());
    b[80..82].copy_from_slice(&(crate::task::all_processes().len() as u16).to_le_bytes());
    b[104..108].copy_from_slice(&1u32.to_le_bytes());
    uaccess::write_bytes(buf, &b)?;
    Ok(0)
}

pub fn sys_getrandom(buf: u64, len: u64, _flags: u32) -> KResult<u64> {
    let len = len.min(1 << 20) as usize;
    let mut v = alloc::vec![0u8; len];
    crate::dev::fill_random(&mut v);
    uaccess::write_bytes(buf, &v)?;
    Ok(len as u64)
}

pub fn sys_getgroups(size: i32, _list: u64) -> KResult<u64> {
    if size < 0 {
        return Err(EINVAL);
    }
    Ok(0)
}

pub fn sys_getresid(a: u64, b: u64, c: u64, gid: bool) -> KResult<u64> {
    let cr = *current().process.cred.lock();
    let ids = if gid {
        [cr.gid, cr.egid, cr.sgid]
    } else {
        [cr.uid, cr.euid, cr.suid]
    };
    for (p, v) in [a, b, c].into_iter().zip(ids) {
        uaccess::write::<u32>(p, v)?;
    }
    Ok(0)
}

/// getuid (102), getgid (104), geteuid (107), getegid (108).
pub fn sys_getid(nr: u64) -> u64 {
    let c = *current().process.cred.lock();
    (match nr {
        102 => c.uid,
        104 => c.gid,
        107 => c.euid,
        _ => c.egid,
    }) as u64
}

pub fn sys_setid(v: u32, gid: bool) -> KResult<u64> {
    crate::task::cred::setid(&current().process, v, gid)?;
    Ok(0)
}

pub fn sys_setreid(r: u32, e: u32, gid: bool) -> KResult<u64> {
    crate::task::cred::setreid(&current().process, r, e, gid)?;
    Ok(0)
}

pub fn sys_setresid(r: u32, e: u32, s: u32, gid: bool) -> KResult<u64> {
    crate::task::cred::setresid(&current().process, r, e, s, gid)?;
    Ok(0)
}

pub fn sys_setfsid(v: u32, gid: bool) -> KResult<u64> {
    Ok(crate::task::cred::setfsid(&current().process, v, gid) as u64)
}

/// Supplementary groups aren't kept; setting them needs privilege.
pub fn sys_setgroups() -> KResult<u64> {
    if current().process.cred.lock().privileged() {
        Ok(0)
    } else {
        Err(EPERM)
    }
}

pub fn sys_capget(_hdr: u64, data: u64) -> KResult<u64> {
    if data != 0 {
        uaccess::write_bytes(data, &[0xffu8; 24])?;
    }
    Ok(0)
}

pub fn sys_prctl(op: i32, a2: u64, _a3: u64) -> KResult<u64> {
    let t = current();
    match op {
        15 => {
            // PR_SET_NAME
            let n = uaccess::read_cstr(a2, 16).unwrap_or_default();
            t.inner.lock().comm = n;
            Ok(0)
        }
        3 => Ok(t
            .process
            .dumpable
            .load(core::sync::atomic::Ordering::Relaxed) as u64), // PR_GET_DUMPABLE
        4 => {
            // PR_SET_DUMPABLE
            if a2 > 1 {
                return Err(EINVAL);
            }
            t.process
                .dumpable
                .store(a2 == 1, core::sync::atomic::Ordering::Relaxed);
            Ok(0)
        }
        16 => {
            let mut b = [0u8; 16];
            let c = t.inner.lock().comm.clone();
            b[..c.len().min(15)].copy_from_slice(&c.as_bytes()[..c.len().min(15)]);
            uaccess::write_bytes(a2, &b)?;
            Ok(0)
        }
        _ => Ok(0),
    }
}

pub fn sys_sched_getaffinity(_pid: u64, len: u64, mask: u64) -> KResult<u64> {
    if len < 8 {
        return Err(EINVAL);
    }
    uaccess::write::<u64>(mask, 1)?;
    Ok(8)
}

// Scheduling priority: nice values are recorded per process but don't affect scheduling.
// Every process runs as uid 0, so PRIO_USER matches all processes for uid 0.
fn prio_targets(
    which: u32,
    who: u32,
) -> KResult<alloc::vec::Vec<alloc::sync::Arc<crate::task::Process>>> {
    let me = &current().process;
    let all = crate::task::all_processes()
        .into_iter()
        .filter(|p| p.pid > 0 && p.zombie.lock().is_none());
    let v: alloc::vec::Vec<_> = match which {
        0 => {
            let pid = if who == 0 { me.pid } else { who };
            find_process(pid).into_iter().collect()
        }
        1 => {
            let pg = if who == 0 { me.pgid() } else { who };
            all.filter(|p| p.pgid() == pg).collect()
        }
        2 => {
            if who != 0 {
                return Err(ESRCH); // no other users exist
            }
            all.collect()
        }
        _ => return Err(EINVAL),
    };
    if v.is_empty() {
        return Err(ESRCH);
    }
    Ok(v)
}

/// Highest priority (lowest nice) among the targets, as 20 - nice (kernel ABI).
pub fn sys_getpriority(which: u32, who: u32) -> KResult<u64> {
    let n = prio_targets(which, who)?
        .iter()
        .map(|p| p.nice.load(core::sync::atomic::Ordering::Relaxed))
        .min()
        .unwrap();
    Ok((20 - n) as u64)
}

pub fn sys_setpriority(which: u32, who: u32, prio: i32) -> KResult<u64> {
    for p in prio_targets(which, who)? {
        p.nice
            .store(prio.clamp(-20, 19), core::sync::atomic::Ordering::Relaxed);
    }
    Ok(0)
}

// Scheduling policy: everything runs SCHED_OTHER under the round-robin scheduler.
fn sched_target(pid: u32) -> KResult<()> {
    if pid != 0 && find_process(pid).is_none() && crate::task::find_task(pid).is_none() {
        return Err(ESRCH);
    }
    Ok(())
}

pub fn sys_sched_getscheduler(pid: u32) -> KResult<u64> {
    sched_target(pid)?;
    Ok(0) // SCHED_OTHER
}

pub fn sys_sched_getparam(pid: u32, param: u64) -> KResult<u64> {
    sched_target(pid)?;
    uaccess::write::<i32>(param, 0)?;
    Ok(0)
}

/// sched_setparam (policy None) / sched_setscheduler: only SCHED_OTHER with
/// priority 0 is supported; other policies are rejected.
pub fn sys_sched_set(pid: u32, policy: Option<u32>, param: u64) -> KResult<u64> {
    sched_target(pid)?;
    let policy = policy.map(|p| p & !0x4000_0000).unwrap_or(0); // strip SCHED_RESET_ON_FORK
    let prio: i32 = uaccess::read(param)?;
    match (policy, prio) {
        (0, 0) => Ok(0),
        _ => Err(EINVAL),
    }
}

pub fn sys_sched_prio_limit(policy: u32, max: bool) -> KResult<u64> {
    match policy {
        0 | 3 | 5 => Ok(0),
        1 | 2 => Ok(if max { 99 } else { 1 }),
        _ => Err(EINVAL),
    }
}

pub fn sys_sched_rr_get_interval(pid: u32, ts: u64) -> KResult<u64> {
    sched_target(pid)?;
    uaccess::write::<[i64; 2]>(ts, [0, 10_000_000])?;
    Ok(0)
}
