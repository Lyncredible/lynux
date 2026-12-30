//! Miscellaneous syscalls.
use crate::arch::{gdt, msr};
use crate::errno::*;
use alloc::sync::Arc;
// User-supplied pids are numbers in the caller's PID namespace.
use crate::pidns::find_process;
use crate::task::current;
use crate::uaccess;

pub fn sys_uname(buf: u64) -> KResult<u64> {
    let mut b = [0u8; 65 * 6];
    let (node, domain) = crate::ns::current().uts.names.lock().clone();
    let fields: [&[u8]; 6] = [
        b"Linux",
        &node,
        b"6.8.0-lynux",
        b"#1 SMP Lynux",
        b"x86_64",
        &domain,
    ];
    // Each field is 65 bytes with room for the terminator.
    for (i, f) in fields.iter().enumerate() {
        let n = f.len().min(64);
        b[i * 65..i * 65 + n].copy_from_slice(&f[..n]);
    }
    uaccess::write_bytes(buf, &b)?;
    Ok(0)
}

/// sethostname / setdomainname.
pub fn sys_setname(name: u64, len: u64, domain: bool) -> KResult<u64> {
    if len > 64 {
        return Err(EINVAL);
    }
    let mut b = alloc::vec![0u8; len as usize];
    uaccess::read_bytes(name, &mut b)?;
    crate::ns::set_name(&b, domain)?;
    Ok(0)
}

/// Highest user address + 1 that FS/GS bases may take (TASK_SIZE_MAX).
const TASK_SIZE_MAX: u64 = 0x7fff_ffff_f000;
/// XSAVE features enabled only on request (AMX tile data).
const XFEATURE_DYNAMIC: u64 = 1 << 18;
/// Shadow-stack features (ARCH_SHSTK_SHSTK, ARCH_SHSTK_WRSS).
const SHSTK_SHSTK: u64 = 1;
const SHSTK_WRSS: u64 = 2;

pub fn sys_arch_prctl(code: i32, addr: u64) -> KResult<u64> {
    let t = current();
    match code {
        // ARCH_SET_FS/GS null the selector so the base MSR rules
        // (do_arch_prctl_64).
        0x1001 | 0x1002 if addr >= TASK_SIZE_MAX => Err(EPERM),
        0x1002 => {
            if addr >= crate::mm::paging::USER_TOP {
                return Err(EPERM);
            }
            let irq = crate::sync::irq_save();
            t.inner.lock().fs_base = addr;
            gdt::clear_segs(gdt::Segs {
                fs: 1,
                ..Default::default()
            });
            msr::wrmsr(msr::FS_BASE, addr);
            crate::sync::irq_restore(irq);
            Ok(0)
        }
        // ARCH_GET_FS/GS read the live base (it may come from a descriptor).
        0x1003 => {
            let v = msr::rdmsr(msr::FS_BASE);
            uaccess::write(addr, v)?;
            Ok(0)
        }
        0x1001 => {
            if addr >= crate::mm::paging::USER_TOP {
                return Err(EPERM);
            }
            let irq = crate::sync::irq_save();
            t.inner.lock().gs_base = addr;
            gdt::clear_segs(gdt::Segs {
                gs: 1,
                ..Default::default()
            });
            msr::wrmsr(msr::KERNEL_GS_BASE, addr);
            crate::sync::irq_restore(irq);
            Ok(0)
        }
        0x1004 => {
            let v = msr::rdmsr(msr::KERNEL_GS_BASE);
            uaccess::write(addr, v)?;
            Ok(0)
        }
        // ARCH_GET_CPUID / ARCH_SET_CPUID
        0x1011 => Ok(!t.inner.lock().arch.nocpuid as u64),
        0x1012 => {
            if !crate::arch::CPUID_FAULT.load(core::sync::atomic::Ordering::Relaxed) {
                return Err(ENODEV);
            }
            let off = addr == 0;
            t.inner.lock().arch.nocpuid = off;
            crate::arch::set_cpuid_fault(off);
            Ok(0)
        }
        // ARCH_GET_XCOMP_SUPP, ARCH_GET_XCOMP_PERM, ARCH_GET_XCOMP_GUEST_PERM:
        // the XCR0 features (no dynamic ones are offered, so none to permit).
        0x1021 | 0x1022 | 0x1024 => {
            let supp = crate::task::switch::xcr0() | 3;
            let v = if code == 0x1021 {
                supp
            } else {
                supp & !XFEATURE_DYNAMIC
            };
            uaccess::write(addr, v)?;
            Ok(0)
        }
        // ARCH_REQ_XCOMP_PERM / ARCH_REQ_XCOMP_GUEST_PERM: only dynamic
        // features need permission, and none are supported.
        0x1023 | 0x1025 => {
            if addr > 20 {
                Err(EINVAL)
            } else {
                Err(EOPNOTSUPP)
            }
        }
        // ARCH_MAP_VDSO_X32 (no x32); _32/_64: the vDSO is already mapped.
        0x2001 => Err(EINVAL),
        0x2002 | 0x2003 => Err(EEXIST),
        0x5001..=0x5005 => shstk_prctl(code, addr),
        _ => Err(EINVAL),
    }
}

/// Shadow stacks are not supported (no user CET): status 0, lock records
/// features, enabling needs hardware. Order of checks as Linux's shstk_prctl.
fn shstk_prctl(code: i32, features: u64) -> KResult<u64> {
    let t = current();
    match code {
        0x5005 => {
            uaccess::write(features, 0u64)?;
            return Ok(0);
        }
        0x5003 => {
            t.inner.lock().arch.shstk_locked |= features;
            return Ok(0);
        }
        _ => {}
    }
    if features & t.inner.lock().arch.shstk_locked != 0 {
        return Err(EPERM);
    }
    if features.count_ones() > 1 {
        return Err(EINVAL);
    }
    if features & (SHSTK_SHSTK | SHSTK_WRSS) != 0 {
        return Err(EOPNOTSUPP);
    }
    Err(EINVAL)
}

pub fn sys_prlimit64(pid: u32, res: u32, new: u64, old: u64) -> KResult<u64> {
    use crate::task::cred::{self, CAP_SYS_RESOURCE};
    // Linux's order: read the new limit, find the process, check
    // permission, check the resource and the new limit, then set it and
    // write the old one.
    let newl = if new != 0 {
        Some(uaccess::read::<[u64; 2]>(new)?)
    } else {
        None
    };
    let p = if pid == 0 {
        current().process.clone()
    } else {
        crate::task::signal::by_number(pid).ok_or(ESRCH)?.0
    };
    let me = current().process.clone();
    if !alloc::sync::Arc::ptr_eq(&p, &me) {
        let c = *me.cred.lock();
        let t = *p.cred.lock();
        let ids = [t.uid, t.euid, t.suid].iter().all(|&u| u == c.uid)
            && [t.gid, t.egid, t.sgid].iter().all(|&g| g == c.gid);
        let tns = p.ns.lock().user.clone();
        if !ids && !cred::ns_capable(&tns, CAP_SYS_RESOURCE) {
            return Err(EPERM);
        }
    }
    if res >= 16 {
        return Err(EINVAL);
    }
    let cur = {
        let mut rl = p.rlimits.lock();
        let cur = rl[res as usize];
        if let Some([s, h]) = newl {
            if s > h {
                return Err(EINVAL);
            }
            // RLIMIT_NOFILE past fs.nr_open, or a raised hard limit
            // without CAP_SYS_RESOURCE: EPERM.
            if res == 7
                && h > crate::fs::procfs::NR_OPEN.load(core::sync::atomic::Ordering::Relaxed)
                || h > cur.1 && !cred::capable(CAP_SYS_RESOURCE)
            {
                return Err(EPERM);
            }
            rl[res as usize] = (s, h);
        }
        cur
    };
    if old != 0 {
        uaccess::write::<[u64; 2]>(old, [cur.0, cur.1])?;
    }
    Ok(0)
}

pub fn sys_getrusage(who: i32, buf: u64) -> KResult<u64> {
    use crate::task::acct;
    let t = current();
    let p = &t.process;
    let b = match who {
        0 => acct::rusage(
            acct::process_times(p),
            acct::note_rss(p, &t.mm()),
            acct::process_counters(p),
        ),
        -1 => acct::rusage(
            p.child_times.get(),
            p.cmaxrss_kb.load(core::sync::atomic::Ordering::Relaxed),
            p.child_ctr.get(),
        ),
        1 => acct::rusage(t.cputime(), acct::note_rss(p, &t.mm()), t.ctr.get()),
        _ => return Err(EINVAL),
    };
    uaccess::write_bytes(buf, &b)?;
    Ok(0)
}

pub fn sys_sysinfo(buf: u64) -> KResult<u64> {
    let (free, total) = crate::mm::frame::stats();
    let mut b = [0u8; 112];
    let up = crate::ns::clock_to_ns(7, crate::arch::time::monotonic_ns()) / 1_000_000_000;
    b[0..8].copy_from_slice(&up.to_le_bytes());
    b[32..40].copy_from_slice(&(total as u64 * 4096).to_le_bytes());
    b[40..48].copy_from_slice(&(free as u64 * 4096).to_le_bytes());
    b[80..82].copy_from_slice(&(crate::task::all_processes().len() as u16).to_le_bytes());
    b[104..108].copy_from_slice(&1u32.to_le_bytes());
    uaccess::write_bytes(buf, &b)?;
    Ok(0)
}

pub fn sys_getrandom(buf: u64, len: u64, flags: u32) -> KResult<u64> {
    const GRND_NONBLOCK: u32 = 1;
    const GRND_RANDOM: u32 = 2;
    const GRND_INSECURE: u32 = 4;
    if flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE) != 0
        || flags & (GRND_RANDOM | GRND_INSECURE) == GRND_RANDOM | GRND_INSECURE
    {
        return Err(EINVAL);
    }
    let len = len.min(uaccess::MAX_RW_COUNT);
    if !uaccess::access_ok(buf, len) {
        return Err(EFAULT);
    }
    // A page at a time, as Linux: a fault or a signal after some bytes
    // returns what was copied.
    let mut done = 0u64;
    let mut v = [0u8; 4096];
    while done < len {
        if done > 0 && crate::task::current().signal_pending() {
            break;
        }
        let n = (len - done).min(4096) as usize;
        crate::dev::fill_random(&mut v[..n]);
        if let Err(e) = uaccess::write_bytes(buf + done, &v[..n]) {
            if done == 0 {
                return Err(e);
            }
            break;
        }
        done += n as u64;
    }
    Ok(done)
}

pub fn sys_getgroups(size: i32, list: u64) -> KResult<u64> {
    if size < 0 {
        return Err(EINVAL);
    }
    let g = current().process.groups.lock().clone();
    if size == 0 {
        return Ok(g.len() as u64);
    }
    if (size as usize) < g.len() {
        return Err(EINVAL);
    }
    let ns = crate::userns::current();
    for (i, v) in g.iter().enumerate() {
        uaccess::write::<u32>(list + 4 * i as u64, ns.munge(*v, true))?;
    }
    Ok(g.len() as u64)
}

// Credentials hold kernel ids; these syscalls take and return ids of the
// caller's user namespace (unmapped ones read as the overflow id).

pub fn sys_getresid(a: u64, b: u64, c: u64, gid: bool) -> KResult<u64> {
    let cr = *current().process.cred.lock();
    let ids = if gid {
        [cr.gid, cr.egid, cr.sgid]
    } else {
        [cr.uid, cr.euid, cr.suid]
    };
    let ns = crate::userns::current();
    for (p, v) in [a, b, c].into_iter().zip(ids) {
        uaccess::write::<u32>(p, ns.munge(v, gid))?;
    }
    Ok(0)
}

/// getuid (102), getgid (104), geteuid (107), getegid (108).
pub fn sys_getid(nr: u64) -> u64 {
    let c = *current().process.cred.lock();
    let (v, gid) = match nr {
        102 => (c.uid, false),
        104 => (c.gid, true),
        107 => (c.euid, false),
        _ => (c.egid, true),
    };
    crate::userns::munge(v, gid) as u64
}

const KEEP: u32 = u32::MAX;

pub fn sys_setid(v: u32, gid: bool) -> KResult<u64> {
    let k = crate::userns::down(v, gid).ok_or(EINVAL)?;
    crate::task::cred::setid(&current().process, k, gid)?;
    Ok(0)
}

pub fn sys_setreid(r: u32, e: u32, gid: bool) -> KResult<u64> {
    let (r, e) = (
        crate::userns::arg(r, gid, KEEP)?,
        crate::userns::arg(e, gid, KEEP)?,
    );
    crate::task::cred::setreid(&current().process, r, e, gid)?;
    Ok(0)
}

pub fn sys_setresid(r: u32, e: u32, s: u32, gid: bool) -> KResult<u64> {
    let a = |v| crate::userns::arg(v, gid, KEEP);
    let (r, e, s) = (a(r)?, a(e)?, a(s)?);
    crate::task::cred::setresid(&current().process, r, e, s, gid)?;
    Ok(0)
}

/// setfsuid/setfsgid: an unmapped id changes nothing; returns the old one.
pub fn sys_setfsid(v: u32, gid: bool) -> KResult<u64> {
    let k = crate::userns::down(v, gid).unwrap_or(KEEP);
    let old = crate::task::cred::setfsid(&current().process, k, gid);
    Ok(crate::userns::munge(old, gid) as u64)
}

/// setgroups: CAP_SETGID in the caller's user namespace, which must allow
/// it (/proc/<pid>/setgroups); at most NGROUPS_MAX (65536) mapped groups.
pub fn sys_setgroups(size: i32, list: u64) -> KResult<u64> {
    let ns = crate::userns::current();
    if !crate::task::cred::own_capable(crate::task::cred::CAP_SETGID) || !ns.may_setgroups() {
        return Err(EPERM);
    }
    if !(0..=65536).contains(&size) {
        return Err(EINVAL);
    }
    let mut g = alloc::vec::Vec::with_capacity(size as usize);
    for i in 0..size as u64 {
        let v = uaccess::read::<u32>(list + 4 * i)?;
        g.push(ns.down(v, true).ok_or(EINVAL)?);
    }
    g.sort_unstable();
    g.dedup();
    *current().process.groups.lock() = g;
    Ok(0)
}

const CAP_V1: u32 = 0x1998_0330;
const CAP_V2: u32 = 0x2007_1026;
const CAP_V3: u32 = 0x2008_0522;

/// Number of 32-bit data words for a capability header version. An
/// unknown version is answered with the preferred one: `None` for a probe
/// without data, EINVAL otherwise.
fn cap_words(hdr: u64, data: u64) -> KResult<Option<usize>> {
    match uaccess::read::<u32>(hdr)? {
        CAP_V1 => Ok(Some(1)),
        CAP_V2 | CAP_V3 => Ok(Some(2)),
        _ => {
            uaccess::write::<u32>(hdr, CAP_V3)?;
            if data == 0 { Ok(None) } else { Err(EINVAL) }
        }
    }
}

pub fn sys_capget(hdr: u64, data: u64) -> KResult<u64> {
    let Some(n) = cap_words(hdr, data)? else {
        return Ok(0);
    };
    let pid = uaccess::read::<i32>(hdr + 4)?;
    if pid < 0 {
        return Err(EINVAL);
    }
    let c = if pid == 0 || pid as u32 == crate::pidns::vnr(current().pid()) {
        *current().process.cred.lock()
    } else {
        let (p, _) = crate::task::signal::by_number(pid as u32).ok_or(ESRCH)?;
        *p.cred.lock()
    };
    if data == 0 {
        return Ok(0);
    }
    for i in 0..n {
        let sh = 32 * i;
        for (k, v) in [c.eff, c.prm, c.inh].into_iter().enumerate() {
            uaccess::write::<u32>(data + 12 * i as u64 + 4 * k as u64, (v >> sh) as u32)?;
        }
    }
    Ok(0)
}

pub fn sys_capset(hdr: u64, data: u64) -> KResult<u64> {
    let Some(n) = cap_words(hdr, data)? else {
        return Err(EINVAL);
    };
    let pid = uaccess::read::<i32>(hdr + 4)?;
    if pid != 0 && pid as u32 != crate::pidns::vnr(current().pid()) {
        return Err(EPERM);
    }
    let mut sets = [0u64; 3];
    for i in 0..n {
        for (k, s) in sets.iter_mut().enumerate() {
            let v = uaccess::read::<u32>(data + 12 * i as u64 + 4 * k as u64)? as u64;
            *s |= v << (32 * i);
        }
    }
    crate::task::cred::capset(&current().process, sets[0], sets[1], sets[2])?;
    Ok(0)
}
pub fn sys_sched_getaffinity(pid: u64, len: u64, mask: u64) -> KResult<u64> {
    if len < 8 || !len.is_multiple_of(8) {
        return Err(EINVAL);
    }
    let t = sched_target(pid as u32)?;
    let m = t.affinity.load(core::sync::atomic::Ordering::Relaxed) & crate::smp::online_mask();
    uaccess::write::<u64>(mask, m)?;
    Ok(8)
}

/// sched_setaffinity(2): the CPUs (of those online) a thread may run on.
/// Takes effect at its next scheduling point.
pub fn sys_sched_setaffinity(pid: u64, len: u64, mask: u64) -> KResult<u64> {
    use core::sync::atomic::Ordering::SeqCst;
    let mut b = [0u8; 8];
    let n = (len as usize).min(8);
    uaccess::read_bytes(mask, &mut b[..n])?;
    let m = u64::from_le_bytes(b) & crate::smp::online_mask();
    if m == 0 {
        return Err(EINVAL);
    }
    let t = sched_target(pid as u32)?;
    if !core::ptr::eq(&*t, current()) {
        let me = *current().process.cred.lock();
        let them = *t.process.cred.lock();
        if me.euid != 0 && me.euid != them.uid && me.euid != them.euid {
            return Err(EPERM);
        }
    }
    t.affinity.store(m, SeqCst);
    if core::ptr::eq(&*t, current()) {
        if m & (1 << crate::smp::cpu_id()) == 0 {
            crate::task::yield_now();
        }
        return Ok(0);
    }
    // Another thread running on an excluded CPU: have it reschedule and
    // wait until it is off that CPU (the scheduler then honours the mask).
    let mut kicked = u32::MAX;
    let mut spins = 0u32;
    while t.on_cpu.load(SeqCst) {
        let c = t.cpu.load(SeqCst);
        if m & (1 << c) != 0 {
            break;
        }
        if c != kicked || spins >= 100_000 {
            crate::smp::send_resched(c);
            (kicked, spins) = (c, 0);
        }
        spins += 1;
        crate::task::yield_now();
    }
    // Queued: a CPU it may run on now takes it.
    if t.state() == crate::task::State::Runnable {
        crate::smp::kick_idle(m);
    }
    Ok(0)
}

// Scheduling priority: nice values are recorded per thread but don't affect scheduling.

/// A thread whose priority is asked for or set; None: the process's first, which ended.
struct PrioTarget(Arc<crate::task::Process>, Option<Arc<crate::task::Task>>);

impl PrioTarget {
    fn nice(&self) -> &core::sync::atomic::AtomicI32 {
        self.1.as_ref().map_or(&self.0.nice, |t| &t.nice)
    }
    fn ioprio(&self) -> Arc<core::sync::atomic::AtomicU32> {
        use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
        match &self.1 {
            Some(t) => t.ioprio.lock().clone(),
            None => Arc::new(AtomicU32::new(self.0.ioprio.load(Relaxed))),
        }
    }
}

fn prio_targets(which: u32, who: u32) -> KResult<alloc::vec::Vec<PrioTarget>> {
    let me = &current().process;
    let all = crate::task::all_processes()
        .into_iter()
        .filter(|p| p.pid > 0 && p.zombie.lock().is_none());
    let threads = |p: Arc<crate::task::Process>| {
        let v = p.threads.lock().clone();
        v.into_iter().map(move |t| PrioTarget(p.clone(), Some(t)))
    };
    let v: alloc::vec::Vec<_> = match which {
        0 => {
            if who == 0 {
                alloc::vec![PrioTarget(me.clone(), Some(crate::task::current_arc()))]
            } else {
                crate::task::signal::by_number(who)
                    .map(|(p, t)| PrioTarget(p, t))
                    .into_iter()
                    .collect()
            }
        }
        1 => {
            let pg = if who == 0 {
                me.pgid()
            } else {
                crate::pidns::global_id(who)
            };
            all.filter(|p| p.pgid() == pg).flat_map(threads).collect()
        }
        2 => {
            let uid = if who == 0 {
                me.cred.lock().uid
            } else {
                crate::userns::down(who, false).unwrap_or(crate::userns::INVALID)
            };
            // Only processes the caller's PID namespace can see (Linux
            // task_pid_vnr); groups, by contrast, include hidden members.
            let ns = crate::pidns::current();
            all.filter(|p| p.cred.lock().uid == uid && ns.nr(p.pid) != 0)
                .flat_map(threads)
                .collect()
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
        .map(|p| p.nice().load(core::sync::atomic::Ordering::Relaxed))
        .min()
        .unwrap();
    Ok((20 - n) as u64)
}

/// Changing another process's scheduling needs the caller's effective uid
/// to match its real or effective uid, or CAP_SYS_NICE (Linux set_one_prio).
fn may_renice(p: &crate::task::Process) -> KResult<()> {
    let me = &current().process;
    let tns = p.ns.lock().user.clone();
    if core::ptr::eq(me.as_ref(), p) || crate::task::cred::ns_capable(&tns, CAP_SYS_NICE) {
        return Ok(());
    }
    let c = *me.cred.lock();
    let t = *p.cred.lock();
    if c.euid == t.uid || c.euid == t.euid {
        Ok(())
    } else {
        Err(EPERM)
    }
}

const CAP_SYS_NICE: u32 = 23;

pub fn sys_setpriority(which: u32, who: u32, prio: i32) -> KResult<u64> {
    use core::sync::atomic::Ordering::Relaxed;
    let nice = prio.clamp(-20, 19);
    let mut err = None;
    for p in prio_targets(which, who)? {
        if let Err(e) = may_renice(&p.0) {
            err = Some(e);
            continue;
        }
        // Raising priority (lower nice) needs CAP_SYS_NICE.
        if nice < p.nice().load(Relaxed) && !crate::task::cred::capable(CAP_SYS_NICE) {
            err = Some(EACCES);
            continue;
        }
        p.nice().store(nice, Relaxed);
    }
    err.map_or(Ok(0), Err)
}

/// ioprio_set(2): IOPRIO_WHO_PROCESS/PGRP/USER (1-3). Classes: none (0,
/// level 0), RT (1, needs CAP_SYS_ADMIN or CAP_SYS_NICE), BE (2), idle
/// (3). The level is the low 3 bits, the rest hints. Stored only.
pub fn sys_ioprio_set(which: u32, who: u32, ioprio: u32) -> KResult<u64> {
    let (class, level) = (ioprio >> 13, ioprio & 7);
    if class > 3 || (class == 0 && level != 0) {
        return Err(EINVAL);
    }
    if class == 1
        && !crate::task::cred::capable(crate::ns::CAP_SYS_ADMIN)
        && !crate::task::cred::capable(CAP_SYS_NICE)
    {
        return Err(EPERM);
    }
    if which == 0 || which > 3 {
        return Err(EINVAL);
    }
    for p in prio_targets(which - 1, who)? {
        may_renice(&p.0)?;
        p.ioprio()
            .store(ioprio, core::sync::atomic::Ordering::Relaxed);
    }
    Ok(0)
}

/// ioprio_get(2): the best (highest) priority among the targets.
pub fn sys_ioprio_get(which: u32, who: u32) -> KResult<u64> {
    if which == 0 || which > 3 {
        return Err(EINVAL);
    }
    let v: alloc::vec::Vec<u32> = prio_targets(which - 1, who)?
        .iter()
        .map(|p| p.ioprio().load(core::sync::atomic::Ordering::Relaxed))
        .collect();
    if v.len() == 1 {
        return Ok(v[0] as u64);
    }
    // Ranking: class RT < BE (none counts as BE level 4) < idle, then level.
    let rank = |x: u32| {
        let (c, l) = (x >> 13, x & 0x1fff);
        if c == 0 { (2, 4) } else { (c, l) }
    };
    Ok(v.into_iter().min_by_key(|&x| rank(x)).unwrap_or(0) as u64)
}

// Scheduling policy: stored per thread; the scheduler is round-robin for
// every policy.
fn sched_target(pid: u32) -> KResult<alloc::sync::Arc<crate::task::Task>> {
    if (pid as i32) < 0 {
        return Err(EINVAL);
    }
    if pid == 0 {
        return Ok(crate::task::current_arc());
    }
    crate::pidns::find_task(pid)
        .or_else(|| find_process(pid).and_then(|p| p.main_thread()))
        .ok_or(ESRCH)
}

const SCHED_RESET_ON_FORK: u32 = 0x4000_0000;

pub fn sys_sched_getscheduler(pid: u32) -> KResult<u64> {
    Ok(sched_target(pid)?.sched.lock().0 as u64)
}

pub fn sys_sched_getparam(pid: u32, param: u64) -> KResult<u64> {
    // Linux: a null param or negative pid is EINVAL before the lookup.
    if param == 0 || (pid as i32) < 0 {
        return Err(EINVAL);
    }
    let t = sched_target(pid)?;
    let prio = t.sched.lock().1;
    uaccess::write::<i32>(param, prio as i32)?;
    Ok(0)
}

/// sched_setscheduler / sched_setparam (policy None keeps the current one).
/// SCHED_FIFO/RR take priority 1-99 and need CAP_SYS_NICE; the others 0.
pub fn sys_sched_set(pid: u32, policy: Option<u32>, param: u64) -> KResult<u64> {
    // Linux's do_sched_setscheduler: the parameters are copied (EFAULT)
    // before the target is looked up (ESRCH).
    if param == 0 || (pid as i32) < 0 {
        return Err(EINVAL);
    }
    let prio: i32 = uaccess::read(param)?;
    let t = sched_target(pid)?;
    set_sched(&t, policy, prio, None)
}

/// Validate a complete scheduling update against the current state and
/// commit it, all under the task's policy lock. `nice` (sched_setattr with a
/// normal policy) is part of the same update.
fn set_sched(
    t: &crate::task::Task,
    policy: Option<u32>,
    prio: i32,
    nice: Option<i32>,
) -> KResult<u64> {
    use core::sync::atomic::Ordering::Relaxed;
    may_renice(&t.process)?;
    let privileged = crate::task::cred::capable(CAP_SYS_NICE);
    crate::task::update_sched(t, |cur| {
        let full = policy.unwrap_or(cur.0);
        let pol = full & !SCHED_RESET_ON_FORK;
        let ok = match pol {
            0 | 3 | 5 => prio == 0,
            1 | 2 => (1..=99).contains(&prio),
            _ => return Err(EINVAL),
        };
        if !ok {
            return Err(EINVAL);
        }
        let rt = matches!(pol, 1 | 2);
        let raising = rt && (cur.0 & !SCHED_RESET_ON_FORK != pol || prio as u32 > cur.1);
        // Clearing RESET_ON_FORK is also privileged, and so is leaving
        // SCHED_IDLE (treated as nice 20; RLIMIT_NICE is 0).
        let unreset = cur.0 & SCHED_RESET_ON_FORK != 0 && full & SCHED_RESET_ON_FORK == 0;
        let unidle = cur.0 & !SCHED_RESET_ON_FORK == 5 && pol != 5;
        let nice = nice.filter(|_| !rt).map(|n| n.clamp(-20, 19));
        let lowering = nice.is_some_and(|n| n < t.nice.load(Relaxed));
        if (raising || unreset || unidle || lowering) && !privileged {
            return Err(EPERM);
        }
        if let Some(n) = nice {
            t.nice.store(n, Relaxed);
        }
        Ok((full, prio as u32))
    })?;
    Ok(0)
}

const SCHED_FLAG_RESET_ON_FORK: u64 = 1;

/// EEVDF's base slice, scaled as Linux SCHED_TUNABLESCALING_LOG:
/// 0.7 ms * (1 + ilog2(min(CPUs, 8))).
fn fair_slice_ns() -> u64 {
    let n = crate::smp::ncpus().clamp(1, 8) as u64;
    700_000 * (1 + n.ilog2() as u64)
}

/// SCHED_OTHER, SCHED_BATCH and SCHED_IDLE run in the fair class.
fn fair_policy(pol: u32) -> bool {
    matches!(pol & !SCHED_RESET_ON_FORK, 0 | 3 | 5)
}

/// sched_getattr(2): struct sched_attr (VER0 48 bytes, VER1 56).
pub fn sys_sched_getattr(pid: u32, attr: u64, size: u32, flags: u32) -> KResult<u64> {
    if attr == 0 || flags != 0 || !(48..=4096).contains(&size) {
        return Err(EINVAL);
    }
    let t = sched_target(pid)?;
    let (pol, prio) = *t.sched.lock();
    let nice = t.nice.load(core::sync::atomic::Ordering::Relaxed);
    let n = (size as usize).min(56);
    let mut b = [0u8; 56];
    b[0..4].copy_from_slice(&(n as u32).to_le_bytes());
    b[4..8].copy_from_slice(&(pol & !SCHED_RESET_ON_FORK).to_le_bytes());
    let fl = if pol & SCHED_RESET_ON_FORK != 0 {
        SCHED_FLAG_RESET_ON_FORK
    } else {
        0
    };
    b[8..16].copy_from_slice(&fl.to_le_bytes());
    b[16..20].copy_from_slice(&nice.to_le_bytes());
    b[20..24].copy_from_slice(&prio.to_le_bytes());
    // Linux reports a fair task's slice; real-time policies have none.
    let runtime = if fair_policy(pol) { fair_slice_ns() } else { 0 };
    b[24..32].copy_from_slice(&runtime.to_le_bytes());
    b[52..56].copy_from_slice(&1024u32.to_le_bytes()); // util_max
    uaccess::write_bytes(attr, &b[..n])?;
    Ok(0)
}

/// sched_setattr(2): policies as sched_setscheduler (no SCHED_DEADLINE),
/// RESET_ON_FORK, and the nice value for the normal policies.
pub fn sys_sched_setattr(pid: u32, attr: u64, flags: u32) -> KResult<u64> {
    if attr == 0 || flags != 0 {
        return Err(EINVAL);
    }
    let size: u32 = uaccess::read(attr)?;
    let size = if size == 0 { 48 } else { size };
    if !(48..=4096).contains(&size) {
        return Err(E2BIG);
    }
    let mut b = [0u8; 48];
    uaccess::read_bytes(attr, &mut b)?;
    let g32 = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let fl = u64::from_le_bytes(b[8..16].try_into().unwrap());
    if fl & !SCHED_FLAG_RESET_ON_FORK != 0 {
        return Err(EINVAL);
    }
    let pol = g32(4);
    if pol == 6 {
        return Err(EINVAL); // SCHED_DEADLINE: not supported
    }
    let t = sched_target(pid)?;
    let full = if fl != 0 {
        pol | SCHED_RESET_ON_FORK
    } else {
        pol
    };
    set_sched(&t, Some(full), g32(20) as i32, Some(g32(16) as i32))
}

pub fn sys_sched_prio_limit(policy: u32, max: bool) -> KResult<u64> {
    match policy {
        // SCHED_DEADLINE (6) and SCHED_EXT (7) have no priorities.
        0 | 3 | 5 | 6 | 7 => Ok(0),
        1 | 2 => Ok(if max { 99 } else { 1 }),
        _ => Err(EINVAL),
    }
}

pub fn sys_sched_rr_get_interval(pid: u32, ts: u64) -> KResult<u64> {
    let t = sched_target(pid)?;
    let pol = t.sched.lock().0;
    // As Linux: RR_TIMESLICE for SCHED_RR, none for SCHED_FIFO, and a fair
    // task's slice in whole jiffies (HZ 1000).
    let ns = match pol & !SCHED_RESET_ON_FORK {
        2 => {
            i64::from(crate::task::rt::SLICE_MS.load(core::sync::atomic::Ordering::Relaxed))
                * 1_000_000
        }
        1 => 0,
        _ => (fair_slice_ns() / 1_000_000 * 1_000_000) as i64,
    };
    uaccess::write::<[i64; 2]>(ts, [ns / 1_000_000_000, ns % 1_000_000_000])?;
    Ok(0)
}

/// syslog(2) (klogctl): the kernel log ring.
pub fn sys_syslog(ty: i32, buf: u64, len: i32) -> KResult<u64> {
    crate::kmsg::may_syslog(ty)?;
    let copy = |v: &[u8]| -> KResult<u64> {
        uaccess::write_bytes(buf, v)?;
        Ok(v.len() as u64)
    };
    match ty {
        0 | 1 => Ok(0), // CLOSE, OPEN
        6 => {
            crate::console::console_off();
            Ok(0)
        }
        7 => {
            crate::console::console_on();
            Ok(0)
        }
        8 => {
            // CONSOLE_LEVEL
            if !(1..=8).contains(&len) {
                return Err(EINVAL);
            }
            crate::console::console_level(len);
            Ok(0)
        }
        2..=4 => {
            if buf == 0 || len < 0 {
                return Err(EINVAL);
            }
            if len == 0 {
                return Ok(0);
            }
            let v = if ty == 2 {
                // READ: wait for unread bytes, then consume them.
                let r =
                    crate::task::wait::wait_event(&[&crate::console::READERS], None, true, || {
                        let mut log = crate::console::log();
                        (log.unread() > 0).then(|| log.take(len as usize))
                    });
                r.map_err(|_| ERESTARTSYS)?
            } else {
                let mut log = crate::console::log();
                let v = log.tail(len as usize);
                if ty == 4 {
                    log.clear();
                }
                v
            };
            copy(&v)
        }
        5 => {
            crate::console::log().clear();
            Ok(0)
        }
        9 => Ok(crate::console::log().unread() as u64), // SIZE_UNREAD
        10 => Ok(crate::console::LOG_SIZE as u64),      // SIZE_BUFFER
        _ => Err(EINVAL),
    }
}

/// membarrier(2). One CPU: every barrier is already satisfied, so the
/// commands only validate their arguments.
pub fn sys_membarrier(cmd: i32, flags: u32, _cpu: i32) -> KResult<u64> {
    // GLOBAL, GLOBAL_EXPEDITED (+REGISTER), PRIVATE_EXPEDITED (+REGISTER),
    // the SYNC_CORE and RSEQ variants.
    const SUPPORTED: i32 = 0x1ff;
    const FLAG_CPU: u32 = 1;
    match cmd {
        0 if flags == 0 => Ok(SUPPORTED as u64), // QUERY
        c if c > 0 && c & (c - 1) == 0 && c & SUPPORTED != 0 => {
            if flags & !FLAG_CPU != 0 || (flags != 0 && c != 0x80) {
                return Err(EINVAL);
            }
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

/// personality(2): 0xffffffff queries; only PER_LINUX (0) with flags.
pub fn sys_personality(v: u32) -> KResult<u64> {
    let p = &current().process.personality;
    if v == 0xffff_ffff {
        return Ok(p.load(core::sync::atomic::Ordering::Relaxed) as u64);
    }
    Ok(p.swap(v, core::sync::atomic::Ordering::Relaxed) as u64)
}

/// iopl(2): emulate x86 I/O privilege level via the TSS bitmap and CLI/STI fixup.
pub fn sys_iopl(level: u32) -> KResult<u64> {
    if level > 3 {
        return Err(EINVAL);
    }
    let me = current();
    let mut inner = me.inner.lock();
    if level as u8 > inner.io.iopl && !crate::task::cred::capable(crate::task::cred::CAP_SYS_RAWIO)
    {
        return Err(EPERM);
    }
    inner.io.iopl = level as u8;
    inner.io.update();
    crate::arch::gdt::set_io_bitmap(inner.io.active.as_ref());
    Ok(0)
}

/// ioperm(2): grant or revoke user-mode access to I/O ports `[from, from + num)`.
pub fn sys_ioperm(from: u64, num: u64, turn_on: i32) -> KResult<u64> {
    if num == 0 || from.checked_add(num).is_none_or(|e| e > 65536) {
        return Err(EINVAL);
    }
    if turn_on != 0 && !crate::task::cred::capable(crate::task::cred::CAP_SYS_RAWIO) {
        return Err(EPERM);
    }
    let me = current();
    let mut inner = me.inner.lock();
    inner
        .io
        .set_range(from as usize, num as usize, turn_on != 0);
    crate::arch::gdt::set_io_bitmap(inner.io.active.as_ref());
    Ok(0)
}

// ---- LSM syscalls: only the capability module, which has no attributes ----

const LSM_ID_CAPABILITY: u64 = 100;
const LSM_FLAG_SINGLE: u32 = 1;

pub fn sys_lsm_list_modules(ids: u64, size: u64, flags: u32) -> KResult<u64> {
    if flags != 0 {
        return Err(EINVAL);
    }
    let have: u32 = uaccess::read(size)?;
    let need = 8u32;
    uaccess::write::<u32>(size, need)?;
    if have < need {
        return Err(E2BIG);
    }
    uaccess::write::<u64>(ids, LSM_ID_CAPABILITY)?;
    Ok(1)
}

pub fn sys_lsm_get_self_attr(attr: u32, ctx: u64, size: u64, flags: u32) -> KResult<u64> {
    // Linux security_getselfattr's order.
    if attr == 0 || size == 0 {
        return Err(EINVAL);
    }
    uaccess::read::<u32>(size)?;
    if flags != 0 {
        if flags != LSM_FLAG_SINGLE || ctx == 0 {
            return Err(EINVAL);
        }
        // struct lsm_ctx: id, flags, len, ctx_len; LSM_ID_UNDEF is 0.
        let [id, _, _, _]: [u64; 4] = uaccess::read(ctx)?;
        if id == 0 {
            return Err(EINVAL);
        }
    }
    Err(EOPNOTSUPP)
}

pub fn sys_lsm_set_self_attr(_attr: u32, ctx: u64, size: u32, flags: u32) -> KResult<u64> {
    if flags != 0 || size < 32 {
        return Err(EINVAL);
    }
    if size > 4096 {
        return Err(E2BIG);
    }
    let c = uaccess::read_vec(ctx, size as usize)?;
    let get = |o: usize| u64::from_le_bytes(c[o..o + 8].try_into().unwrap());
    let (len, ctx_len) = (get(16), get(24));
    let fits = |n: u64| ctx_len.checked_add(32).is_some_and(|m| m <= n);
    if (size as u64) < len || !fits(size as u64) || !fits(len) {
        return Err(EINVAL);
    }
    Err(EOPNOTSUPP)
}

/// cachestat(2): page cache state of a file range. Nothing is ever dirty,
/// under writeback or evicted here.
pub fn sys_cachestat(fd: u32, range: u64, out: u64, flags: u32) -> KResult<u64> {
    let f = crate::syscall::fs::io_file(fd as i32)?;
    let [off, len]: [u64; 2] = uaccess::read(range)?;
    if flags != 0 {
        return Err(EINVAL);
    }
    let first = off / 4096;
    let last = if len == 0 {
        u64::MAX
    } else {
        off.saturating_add(len - 1) / 4096
    };
    let cached = f.node.cached_pages(first, last);
    uaccess::write::<[u64; 5]>(out, [cached, 0, 0, 0, 0])?;
    Ok(0)
}

/// process_mrelease(2): reap a dying process's memory. Lynux frees it at
/// exit already, so there is nothing left to do for one that is exiting.
pub fn sys_process_mrelease(pidfd: i32, flags: u32) -> KResult<u64> {
    if flags != 0 {
        return Err(EINVAL);
    }
    let p = crate::pidfd::with(pidfd, |p| p.live())?.ok_or(ESRCH)?;
    if p.group_exiting.load(core::sync::atomic::Ordering::Relaxed) {
        Ok(0)
    } else {
        Err(EINVAL)
    }
}

/// ustat(2): free blocks and inodes of the mounted filesystem on `dev`.
pub fn sys_ustat(dev: u32, buf: u64) -> KResult<u64> {
    let node = crate::fs::path::mount_entries()
        .into_iter()
        .find(|m| dev != 0 && m.info.dev == dev as u64)
        .map(|m| m.root)
        .ok_or(EINVAL)?;
    let s = crate::syscall::mount::statfs_of(&node);
    let mut b = [0u8; 32];
    b[0..8].copy_from_slice(&s.bfree.to_le_bytes());
    b[8..16].copy_from_slice(&s.ffree.to_le_bytes());
    uaccess::write_bytes(buf, &b)?;
    Ok(0)
}

/// Filesystem types in /proc/filesystems order (Linux 7.0's registration
/// order, of those Lynux has), for sysfs(2).
const FS_TYPES: [&str; 13] = [
    "sysfs", "tmpfs", "proc", "cgroup2", "devtmpfs", "sockfs", "pipefs", "ramfs", "devpts", "ext3",
    "ext2", "ext4", "mqueue",
];

/// FS_TYPES, then binfmt_misc once mounted (Linux's module registers it
/// then, at the end of the list).
pub fn fs_types() -> alloc::vec::Vec<&'static str> {
    let mut v = FS_TYPES.to_vec();
    if crate::fs::binfmt_misc::LOADED.load(core::sync::atomic::Ordering::Relaxed) {
        v.push("binfmt_misc");
    }
    v
}

/// quotactl(2): quotas are not enabled; validate type, Q_SYNC(NULL) and block device.
pub fn sys_quotactl(cmd: u32, special: u64, _id: u32, _addr: u64) -> KResult<u64> {
    const Q_SYNC: u32 = 0x800001;
    let ty = cmd & 0xff;
    let subcmd = cmd >> 8;
    if ty >= 3 {
        return Err(EINVAL);
    }
    if special == 0 {
        // Only Q_SYNC works without a device (Linux).
        return if subcmd == Q_SYNC { Ok(0) } else { Err(ENODEV) };
    }
    let path = uaccess::read_cstr(special, 4096)?;
    let r = super::fs::lookup_at(super::fs::AT_FDCWD, &path, true)?;
    if r.node.kind() != crate::fs::Kind::BlockDev {
        return Err(ENOTBLK);
    }
    Err(ENOSYS)
}

/// quotactl_fd(2): quotas are not enabled; validate fd and quota type.
pub fn sys_quotactl_fd(fd: i32, cmd: u32, _id: u32, _addr: u64) -> KResult<u64> {
    let _ = super::fs::io_file(fd)?;
    if cmd & 0xff >= 3 {
        return Err(EINVAL);
    }
    Err(ENOSYS)
}

/// modify_ldt(2): the per-address-space x86-64 Local Descriptor Table,
/// loaded into LDTR on every CPU running the address space.
/// Linux x86-64 returns a 32-bit value (negative errnos are zero-extended
/// from u32 to u64, as in SYSCALL_DEFINE3(modify_ldt)).
pub fn sys_modify_ldt(func: i32, ptr: u64, bytecount: u64) -> KResult<u64> {
    const LDT_SIZE: u64 = (gdt::LDT_ENTRIES * 8) as u64;
    const USER_DESC_SIZE: u64 = 16;

    let ret = (|| -> KResult<u32> {
        match func {
            // read_ldt: the whole (zero-filled) table up to bytecount.
            0 => {
                let mm = current().mm();
                let ldt = mm.ldt.lock();
                let Some(t) = ldt.as_ref() else {
                    return Ok(0);
                };
                let n = bytecount.min(LDT_SIZE) as usize;
                let bytes: alloc::vec::Vec<u8> =
                    t.iter().flat_map(|e| e.to_le_bytes()).take(n).collect();
                drop(ldt);
                uaccess::write_bytes(ptr, &bytes)?;
                Ok(n as u32)
            }
            // read_default_ldt: 128 zero bytes on x86-64.
            2 => {
                let n = bytecount.min(128) as usize;
                uaccess::write_bytes(ptr, &[0u8; 128][..n])?;
                Ok(n as u32)
            }
            1 | 0x11 => {
                let oldmode = func == 1;
                if bytecount != USER_DESC_SIZE {
                    return Err(EINVAL);
                }
                let raw: [u32; 4] = uaccess::read(ptr)?;
                let entry_number = raw[0] as usize;
                let base = raw[1];
                let limit = raw[2];
                let flags = raw[3];
                if entry_number >= gdt::LDT_ENTRIES {
                    return Err(EINVAL);
                }
                let seg_32bit = flags & 1;
                let contents = (flags >> 1) & 3;
                let read_exec_only = (flags >> 3) & 1;
                let limit_in_pages = (flags >> 4) & 1;
                let seg_not_present = (flags >> 5) & 1;
                let useable = (flags >> 6) & 1;
                let lm = (flags >> 7) & 1;
                if contents == 3 && (oldmode || seg_not_present == 0) {
                    return Err(EINVAL);
                }
                // LDT_empty, or a legacy zero base and limit: clear the entry.
                let empty = base == 0
                    && limit == 0
                    && seg_32bit == 0
                    && contents == 0
                    && read_exec_only == 1
                    && limit_in_pages == 0
                    && seg_not_present == 1
                    && useable == 0
                    && lm == 0;
                let desc: u64 = if empty || (oldmode && base == 0 && limit == 0) {
                    0
                } else {
                    // fill_ldt (the L bit is never set).
                    let lo = ((base & 0xffff) << 16) | (limit & 0xffff);
                    let avl = if oldmode { 0 } else { useable };
                    let hi = ((base >> 16) & 0xff)
                        | (1 << 8) // accessed
                        | ((read_exec_only ^ 1) << 9)
                        | (contents << 10)
                        | (1 << 12) // S
                        | (3 << 13) // DPL 3
                        | ((seg_not_present ^ 1) << 15)
                        | (limit & 0xf_0000)
                        | (avl << 20)
                        | (seg_32bit << 22)
                        | (limit_in_pages << 23)
                        | (base & 0xff00_0000);
                    (lo as u64) | ((hi as u64) << 32)
                };
                let mm = current().mm();
                let mut ldt = mm.ldt.lock();
                if let Some(t) = ldt.as_mut() {
                    // SAFETY: an aligned u64 store; CPUs may be reading the
                    // table through LDTR.
                    unsafe { core::ptr::write_volatile(&mut t[entry_number], desc) };
                } else {
                    let mut t = alloc::vec![0u64; gdt::LDT_ENTRIES].into_boxed_slice();
                    t[entry_number] = desc;
                    mm.install_ldt(&mut ldt, t);
                }
                Ok(0)
            }
            _ => Err(ENOSYS),
        }
    })();
    match ret {
        Ok(v) => Ok(v as u64),
        Err(e) => Ok((-(e.0) as u32) as u64),
    }
}

/// sysfs(2): translate between filesystem type names and indexes.
pub fn sys_sysfs(option: i32, a1: u64, a2: u64) -> KResult<u64> {
    match option {
        1 => {
            let name = uaccess::read_cstr(a1, 4096)?;
            fs_types()
                .iter()
                .position(|t| *t == name)
                .map(|i| i as u64)
                .ok_or(EINVAL)
        }
        2 => {
            let types = fs_types();
            let t = types.get(a1 as usize).ok_or(EINVAL)?;
            let mut b = alloc::vec::Vec::from(t.as_bytes());
            b.push(0);
            uaccess::write_bytes(a2, &b)?;
            Ok(0)
        }
        3 => Ok(fs_types().len() as u64),
        _ => Err(EINVAL),
    }
}

const CAP_DAC_READ_SEARCH: u32 = 2;
const CAP_SYS_MODULE: u32 = 16;
const CAP_SYS_PACCT: u32 = 20;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_SYS_BOOT: u32 = 22;
const CAP_SYS_TTY_CONFIG: u32 = 26;

/// vhangup(2): hang up the current session's controlling terminal.
pub fn sys_vhangup() -> KResult<u64> {
    if !crate::task::cred::capable(CAP_SYS_TTY_CONFIG) {
        return Err(EPERM);
    }
    if let Some(t) = crate::tty::ctty(current().process.sid()) {
        t.get().hangup();
    }
    Ok(0)
}

/// acct(2): enable or disable process accounting.
pub fn sys_acct(name: u64) -> KResult<u64> {
    if !crate::task::cred::capable(CAP_SYS_PACCT) {
        return Err(EPERM);
    }
    if name == 0 {
        return Ok(0);
    }
    let path = uaccess::read_cstr(name, 4096)?;
    let r = super::fs::lookup_at(super::fs::AT_FDCWD, &path, true)?;
    match r.node.kind() {
        crate::fs::Kind::Dir => Err(EISDIR),
        crate::fs::Kind::File => Ok(0),
        _ => Err(EACCES),
    }
}

/// swapon(2): Lynux has no swap; validate flags, capability and target path.
pub fn sys_swapon(path: u64, flags: u32) -> KResult<u64> {
    if flags & !0x7ffff != 0 {
        return Err(EINVAL);
    }
    if !crate::task::cred::capable(CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    let p = uaccess::read_cstr(path, 4096)?;
    let r = super::fs::lookup_at(super::fs::AT_FDCWD, &p, true)?;
    if r.node.kind() == crate::fs::Kind::Dir {
        return Err(EISDIR);
    }
    Err(EINVAL)
}

/// swapoff(2): no active swap areas.
pub fn sys_swapoff(path: u64) -> KResult<u64> {
    if !crate::task::cred::capable(CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    let p = uaccess::read_cstr(path, 4096)?;
    let _ = super::fs::lookup_at(super::fs::AT_FDCWD, &p, true)?;
    Err(EINVAL)
}

/// init_module(2): no loadable kernel modules.
pub fn sys_init_module(image: u64, len: u64, _param_values: u64) -> KResult<u64> {
    if !crate::task::cred::capable(CAP_SYS_MODULE) {
        return Err(EPERM);
    }
    if len < 64 {
        return Err(ENOEXEC);
    }
    // Linux vmallocs the whole image first: more than RAM is ENOMEM.
    if len >> 12 > crate::mm::frame::stats().1 as u64 {
        return Err(ENOMEM);
    }
    // Linux copies the whole image in (EFAULT if any of it can't be read)
    // before it looks at the ELF header.
    let mut chunk = alloc::vec![0u8; 4096];
    let mut off = 0;
    while off < len {
        let n = (len - off).min(4096) as usize;
        uaccess::read_bytes(image.wrapping_add(off), &mut chunk[..n])?;
        off += n as u64;
    }
    Err(ENOEXEC)
}

/// finit_module(2): no loadable kernel modules.
pub fn sys_finit_module(fd: i32, _param_values: u64, flags: u32) -> KResult<u64> {
    if !crate::task::cred::capable(CAP_SYS_MODULE) {
        return Err(EPERM);
    }
    if flags & !7 != 0 {
        return Err(EINVAL);
    }
    let f = super::fs::file(fd)?;
    // Linux idempotent_init_module, then kernel_read_file.
    if !f.readable() {
        return Err(EBADF);
    }
    if f.node.kind() != crate::fs::Kind::File {
        return Err(EINVAL);
    }
    if f.writable() {
        return Err(ETXTBSY);
    }
    Err(ENOEXEC)
}

/// delete_module(2): no modules are loaded.
pub fn sys_delete_module(name: u64, _flags: u32) -> KResult<u64> {
    if !crate::task::cred::capable(CAP_SYS_MODULE) {
        return Err(EPERM);
    }
    // Linux copies at most MODULE_NAME_LEN - 1 bytes (a longer name is cut,
    // not refused) and finds no such module.
    for i in 0..55 {
        if uaccess::read::<u8>(name.wrapping_add(i))? == 0 {
            break;
        }
    }
    Err(ENOENT)
}

/// kexec_load(2): unloading (nr_segments == 0) succeeds; loading is unsupported.
pub fn sys_kexec_load(_entry: u64, nr_segments: u64, segments: u64, flags: u64) -> KResult<u64> {
    if !crate::task::cred::capable(CAP_SYS_BOOT) {
        return Err(EPERM);
    }
    if flags & !0xffff_000f != 0 {
        return Err(EINVAL);
    }
    if nr_segments == 0 {
        return Ok(0);
    }
    if nr_segments > 16 {
        return Err(EINVAL);
    }
    let _ = uaccess::read::<[u64; 4]>(segments)?;
    Err(EINVAL)
}

/// kexec_file_load(2): validate flags/fd; no image loader.
pub fn sys_kexec_file_load(kernel_fd: i32, flags: u64) -> KResult<u64> {
    if !crate::task::cred::capable(CAP_SYS_BOOT) {
        return Err(EPERM);
    }
    if flags & !7 != 0 {
        return Err(EINVAL);
    }
    if flags & 1 != 0 {
        return Ok(0);
    }
    let f = super::fs::file(kernel_fd)?;
    if f.node.kind() != crate::fs::Kind::File {
        return Err(EINVAL);
    }
    if f.writable() {
        return Err(ETXTBSY);
    }
    Err(ENOEXEC)
}

const MAX_HANDLE_SZ: u32 = 128;
const FILEID_INVALID: i32 = 255;
const AT_HANDLE_MNT_ID_UNIQUE: u32 = 0x001;
const AT_HANDLE_CONNECTABLE: u32 = 0x002;
const AT_HANDLE_FID: u32 = 0x200;
/// User flags in a handle's type (FILEID_USER_FLAGS_MASK).
const FILEID_IS_CONNECTABLE: i32 = 0x1_0000;
const FILEID_IS_DIR: i32 = 0x2_0000;

/// name_to_handle_at(2): encode a file handle (exportfs) and report the
/// mount it was reached through.
pub fn sys_name_to_handle_at(
    dirfd: i32,
    p: u64,
    handle: u64,
    mnt_id: u64,
    flags: u32,
) -> KResult<u64> {
    use super::fs::{AT_EMPTY_PATH, AT_SYMLINK_FOLLOW};
    if flags
        & !(AT_SYMLINK_FOLLOW
            | AT_EMPTY_PATH
            | AT_HANDLE_FID
            | AT_HANDLE_MNT_ID_UNIQUE
            | AT_HANDLE_CONNECTABLE)
        != 0
        // A connectable handle needs the path's parent: not with a fid,
        // nor from a (possibly disconnected) fd.
        || flags & AT_HANDLE_CONNECTABLE != 0 && flags & (AT_HANDLE_FID | AT_EMPTY_PATH) != 0
    {
        return Err(EINVAL);
    }
    let s = uaccess::read_cstr(p, 4096)?;
    let (node, path, parent) = if s.is_empty() {
        if flags & AT_EMPTY_PATH == 0 {
            return Err(ENOENT);
        }
        if dirfd == super::fs::AT_FDCWD {
            let fs = current().fs();
            let fs = fs.lock();
            (fs.cwd.node.clone(), fs.cwd.path(), None)
        } else {
            let f = super::fs::file(dirfd)?;
            (f.node.clone(), f.cur_path(), None)
        }
    } else {
        let r = super::fs::lookup_at(dirfd, &s, flags & AT_SYMLINK_FOLLOW != 0)?;
        (r.node, r.path, r.parent)
    };
    let connectable = flags & AT_HANDLE_CONNECTABLE != 0;
    let dir = node.kind() == crate::fs::Kind::Dir;
    let (ty, fh) = if connectable {
        // exportfs_encode_fh: the parent of a non-directory as walked.
        let parent = match (dir, parent) {
            (true, _) => None,
            (false, Some(p)) => Some(p),
            (false, None) => return Err(EINVAL),
        };
        node.connectable_handle(parent.as_deref())
            .ok_or(EOPNOTSUPP)?
    } else {
        node.file_handle().ok_or(EOPNOTSUPP)?
    };
    let want: u32 = uaccess::read(handle)?;
    if want > MAX_HANDLE_SZ {
        return Err(EINVAL);
    }
    let fits = fh.len() as u32 <= want;
    let id = crate::fs::path::mount_entry_at(&path).id;
    if flags & AT_HANDLE_MNT_ID_UNIQUE != 0 {
        uaccess::write(mnt_id, crate::fs::path::unique_mnt_id(id))?;
    } else {
        uaccess::write(mnt_id, id as u32)?;
    }
    let ty = if !fits {
        FILEID_INVALID
    } else if connectable {
        ty | FILEID_IS_CONNECTABLE | if dir { FILEID_IS_DIR } else { 0 }
    } else {
        ty
    };
    uaccess::write(handle, [fh.len() as u32, ty as u32])?;
    if !fits {
        return Err(EOVERFLOW);
    }
    uaccess::write_bytes(handle + 8, &fh)?;
    Ok(0)
}

/// Where `target` (by device and inode) is linked below `dir`, searched
/// breadth-first over at most `budget` entries.
fn find_path(
    dir: &alloc::sync::Arc<dyn crate::fs::Node>,
    target: (u64, u64),
    budget: usize,
) -> Option<alloc::string::String> {
    let mut queue =
        alloc::collections::VecDeque::from([(dir.clone(), alloc::string::String::new())]);
    let mut seen = 0usize;
    while let Some((d, at)) = queue.pop_front() {
        for e in d.readdir().ok()? {
            if e.name == "." || e.name == ".." {
                continue;
            }
            seen += 1;
            if seen > budget {
                return None;
            }
            let Ok(n) = d.lookup(&e.name) else {
                continue;
            };
            let st = n.stat();
            let p = alloc::format!("{at}/{}", e.name);
            if (st.dev, st.ino) == target {
                return Some(p);
            }
            if n.kind() == crate::fs::Kind::Dir && st.dev == target.0 {
                queue.push_back((n, p));
            }
        }
    }
    None
}

/// open_by_handle_at(2): open the file a handle names on the filesystem of
/// `mountdirfd`'s mount.
pub fn sys_open_by_handle_at(mountdirfd: i32, handle: u64, flags: u32) -> KResult<u64> {
    let [bytes, ty]: [u32; 2] = uaccess::read(handle)?;
    // Only the connectable and directory user flags (FILEID_VALID_USER_FLAGS).
    let user = ty as i32 as u32 & 0xffff_0000;
    if bytes == 0
        || bytes > MAX_HANDLE_SZ
        || (ty as i32) < 0
        || user & !((FILEID_IS_CONNECTABLE | FILEID_IS_DIR) as u32) != 0
    {
        return Err(EINVAL);
    }
    let dir_only = ty as i32 & FILEID_IS_DIR != 0;
    // The filesystem sees the type without the user flags.
    let ty = ty & 0xffff;
    if !crate::task::cred::capable(CAP_DAC_READ_SEARCH) {
        return Err(EPERM);
    }
    let anchor = if mountdirfd == super::fs::AT_FDCWD {
        current().fs().lock().cwd.path()
    } else {
        super::fs::file(mountdirfd)?.cur_path()
    };
    let fh = uaccess::read_vec(handle + 8, bytes as usize)?;
    let m = crate::fs::path::mount_entry_at(&anchor);
    if m.root.file_handle().is_none() {
        return Err(ESTALE);
    }
    let node = m.root.decode_handle(ty as i32, &fh)?;
    // EXPORT_FH_DIR_ONLY: a handle marked as a directory's names one.
    if dir_only && node.kind() != crate::fs::Kind::Dir {
        return Err(ESTALE);
    }
    let st = node.stat();
    let rel = if (st.dev, st.ino) == {
        let r = m.root.stat();
        (r.dev, r.ino)
    } {
        Some(alloc::string::String::new())
    } else {
        find_path(&m.root, (st.dev, st.ino), 100_000)
    };
    let rel = rel.ok_or(ESTALE)?;
    let path = crate::fs::path::path_join(&m.info.target, rel.trim_start_matches('/'));
    let flags = flags & !(crate::fd::O_CREAT | crate::fd::O_EXCL);
    let f = super::fs::open_node(super::fs::AT_FDCWD, &path, flags | crate::fd::O_NOFOLLOW, 0)?;
    let fs = f.node.stat();
    if (fs.dev, fs.ino) != (st.dev, st.ino) {
        return Err(ESTALE);
    }
    super::fs::install_fd(f, flags & crate::fd::O_CLOEXEC != 0)
}
