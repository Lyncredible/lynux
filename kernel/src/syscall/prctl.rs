//! prctl(2), as Linux 7.0 on x86-64: every option with its argument
//! checks, and the state behind them (per thread: TaskAttrs; per process:
//! Process). Options for other architectures, or needing what Lynux lacks
//! (Yama, core scheduling, RSEQ slice extension), fail as Linux does there.
use crate::errno::*;
use crate::task::{Task, current, current_arc};
use crate::uaccess;
use core::sync::atomic::Ordering::Relaxed;

// TaskAttrs::flags (per thread, inherited by clone).
pub const MCE_PROCESS: u32 = 1;
pub const MCE_EARLY: u32 = 2;
pub const IO_FLUSHER: u32 = 4;
/// rdtsc faults (PR_TSC_SIGSEGV): CR4.TSD while the thread runs.
pub const NOTSC: u32 = 8;
pub const SSB_DISABLE: u32 = 16;
pub const SSB_FORCE: u32 = 32;
/// SSB_DISABLE until exec (PR_SPEC_DISABLE_NOEXEC).
pub const SSB_NOEXEC: u32 = 64;
pub const IB_DISABLE: u32 = 128;
pub const IB_FORCE: u32 = 256;

// MemAttrs::flags (Linux keeps these in the mm; kept across fork and
// exec, except MDWE with NO_INHERIT).
pub const MM_THP_DISABLE: u32 = 1;
pub const MM_MERGE_ANY: u32 = 2;
pub const MM_MDWE: u32 = 4;
pub const MM_MDWE_NO_INHERIT: u32 = 8;

/// mm flags a new mm (fork or exec) takes from `old`.
pub fn mm_flags_inherited(old: u32) -> u32 {
    if old & MM_MDWE_NO_INHERIT != 0 {
        old & !(MM_MDWE | MM_MDWE_NO_INHERIT)
    } else {
        old
    }
}

/// Whether MDWE holds in the memory of a new program.
pub fn mdwe_inherited() -> bool {
    mm_flags_inherited(current().process.mem_attrs().flags.load(Relaxed)) & MM_MDWE != 0
}

/// Memory-deny-write-execute (PR_SET_MDWE): may a mapping with protection
/// `old` get `new`? Mappings may not be writable and executable, nor become
/// executable.
pub fn mdwe_denies(old: u32, new: u32) -> bool {
    use crate::mm::vm::{PROT_EXEC, PROT_WRITE};
    current().process.mem_attrs().flags.load(Relaxed) & MM_MDWE != 0
        && new & PROT_EXEC != 0
        && (new & PROT_WRITE != 0 || old & PROT_EXEC == 0)
}

/// Syscall user dispatch (PR_SET_SYSCALL_USER_DISPATCH): syscalls from
/// outside [offset, offset + len) (wrapping) are turned into SIGSYS while
/// the selector byte says BLOCK.
#[derive(Clone, Copy)]
pub struct Dispatch {
    offset: u64,
    len: u64,
    selector: u64,
}

const SIGSYS: u32 = 31;
const SIGSEGV: u32 = 11;

/// Called at syscall entry: true if the syscall was diverted (SIGSYS
/// queued; it does not run and rax keeps the syscall number).
pub fn user_dispatch(tf: &crate::arch::TrapFrame, nr: u64) -> bool {
    let t = current();
    let Some(d) = *t.attrs.dispatch.lock() else {
        return false;
    };
    if tf.rip.wrapping_sub(d.offset) < d.len {
        return false;
    }
    // rt_sigreturn from the vDSO's trampoline always goes through.
    if nr == 15 {
        let m = t.mm();
        let m = m.inner.lock();
        if m.find(tf.rip.wrapping_sub(2))
            .is_some_and(|v| v.name == "[vdso]")
        {
            return false;
        }
    }
    if d.selector != 0 {
        match uaccess::read::<u8>(d.selector) {
            Err(_) => {
                force_exit_sig(SIGSEGV);
                return true;
            }
            Ok(0) => return false, // SYSCALL_DISPATCH_FILTER_ALLOW
            Ok(1) => {}            // SYSCALL_DISPATCH_FILTER_BLOCK
            Ok(_) => {
                force_exit_sig(SIGSYS);
                return true;
            }
        }
    }
    crate::force_signal_info(
        &current_arc(),
        crate::task::signal::Fault {
            sig: SIGSYS,
            code: 2, // SYS_USER_DISPATCH
            addr: tf.rip,
            seccomp: Some((nr as i32, crate::seccomp::AUDIT_ARCH_X86_64, 0)),
        },
    );
    true
}

/// Kill the process with `sig` whatever its disposition (force_exit_sig).
pub fn force_exit_sig(sig: u32) {
    let t = current_arc();
    {
        let mut s = t.process.sig.lock();
        s.actions[sig as usize] = Default::default();
    }
    t.inner.lock().sigmask &= !(1u64 << (sig - 1));
    // Forced: it kills a namespace's init too.
    crate::force_signal_info(
        &t,
        crate::task::signal::Fault {
            sig,
            code: 0x80, // SI_KERNEL
            addr: 0,
            seccomp: None,
        },
    );
}

/// The speculation control state for `which` (PR_GET_SPECULATION_CTRL).
fn spec_get(t: &Task, which: u64) -> KResult<u64> {
    const PRCTL: u64 = 1;
    const ENABLE: u64 = 2;
    const DISABLE: u64 = 4;
    const FORCE_DISABLE: u64 = 8;
    const DISABLE_NOEXEC: u64 = 16;
    let f = t.attrs.flags.load(Relaxed);
    Ok(match which {
        0 if f & SSB_FORCE != 0 => PRCTL | FORCE_DISABLE,
        0 if f & SSB_NOEXEC != 0 => PRCTL | DISABLE_NOEXEC,
        0 if f & SSB_DISABLE != 0 => PRCTL | DISABLE,
        1 if f & IB_FORCE != 0 => PRCTL | FORCE_DISABLE,
        1 if f & IB_DISABLE != 0 => PRCTL | DISABLE,
        0 | 1 => PRCTL | ENABLE,
        // L1D flush on context switch: not enabled (l1d_flush=on is off).
        2 => FORCE_DISABLE,
        _ => return Err(ENODEV),
    })
}

/// /proc/PID/status Speculation_Store_Bypass and SpeculationIndirectBranch.
pub fn spec_status(t: &Task) -> (&'static str, &'static str) {
    let ssb = match spec_get(t, 0) {
        Ok(9) => "thread force mitigated",
        Ok(5) => "thread mitigated",
        Ok(17) => "vulnerable", // DISABLE_NOEXEC: Linux's default case
        _ => "thread vulnerable",
    };
    let ib = match spec_get(t, 1) {
        Ok(9) => "conditional force disabled",
        Ok(5) => "conditional disabled",
        _ => "conditional enabled",
    };
    (ssb, ib)
}

fn spec_set(t: &Task, which: u64, ctrl: u64) -> KResult<u64> {
    let a = &t.attrs.flags;
    let f = a.load(Relaxed);
    let (dis, force, noexec) = match which {
        0 => (SSB_DISABLE, SSB_FORCE, SSB_NOEXEC),
        1 => (IB_DISABLE, IB_FORCE, 0),
        2 => return Err(EPERM),
        _ => return Err(ENODEV),
    };
    let new = match ctrl {
        2 if f & force != 0 => return Err(EPERM),
        2 => f & !(dis | noexec),
        4 => (f | dis) & !noexec,
        8 => (f | dis | force) & !noexec,
        16 if which == 0 && f & force != 0 => return Err(EPERM),
        16 if which == 0 => f | dis | noexec,
        _ => return Err(ERANGE),
    };
    a.store(new, Relaxed);
    Ok(0)
}

/// Exec: PR_SPEC_DISABLE_NOEXEC ends, syscall user dispatch is off.
pub fn exec(t: &Task, secure: bool) {
    let f = t.attrs.flags.load(Relaxed);
    if f & SSB_NOEXEC != 0 {
        t.attrs
            .flags
            .store(f & !(SSB_NOEXEC | SSB_DISABLE), Relaxed);
    }
    *t.attrs.dispatch.lock() = None;
    if secure {
        t.attrs.pdeathsig.store(0, Relaxed);
    }
}

/// Set this thread's TSC-faulting state on the CPU (and remember it).
fn set_notsc(t: &Task, on: bool) {
    let a = &t.attrs.flags;
    if on {
        a.fetch_or(NOTSC, Relaxed);
    } else {
        a.fetch_and(!NOTSC, Relaxed);
    }
    crate::arch::set_tsc_disabled(on);
}

pub fn sys_prctl(op: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> KResult<u64> {
    use crate::task::cred::{self, CAP_LAST_CAP, CAP_SETPCAP};
    const CAP_SYS_RESOURCE: u32 = 24;
    const CAP_SYS_ADMIN: u32 = 21;
    let t = current();
    let p = &t.process;
    let f = &t.attrs.flags;
    let zero = |v: &[u64]| {
        if v.iter().any(|&x| x != 0) {
            Err(EINVAL)
        } else {
            Ok(())
        }
    };
    match op {
        1 => {
            // PR_SET_PDEATHSIG
            if a2 > 64 {
                return Err(EINVAL);
            }
            t.attrs.pdeathsig.store(a2 as u32, Relaxed);
            Ok(0)
        }
        2 => {
            uaccess::write::<i32>(a2, t.attrs.pdeathsig.load(Relaxed) as i32)?;
            Ok(0)
        }
        3 => Ok(p.dumpable() as u64), // PR_GET_DUMPABLE
        4 => {
            // PR_SET_DUMPABLE
            if a2 > 1 {
                return Err(EINVAL);
            }
            p.set_dumpable(a2 == 1);
            Ok(0)
        }
        7 => Ok(p.cred.lock().keepcaps() as u64), // PR_GET_KEEPCAPS
        8 => {
            // PR_SET_KEEPCAPS
            if a2 > 1 {
                return Err(EINVAL);
            }
            cred::modify(p, |c| {
                if c.secbits & cred::SECBIT_KEEP_CAPS_LOCKED != 0 {
                    return Err(EPERM);
                }
                c.secbits = (c.secbits & !cred::SECBIT_KEEP_CAPS) | (a2 as u32) << 4;
                Ok(0)
            })
        }
        13 => Ok(0), // PR_GET_TIMING: PR_TIMING_STATISTICAL
        14 => {
            if a2 != 0 {
                return Err(EINVAL);
            }
            Ok(0)
        }
        15 => {
            // PR_SET_NAME: up to 15 bytes.
            let mut b = alloc::vec::Vec::new();
            for i in 0..15 {
                let c = uaccess::read::<u8>(a2.wrapping_add(i)).map_err(|_| EFAULT)?;
                if c == 0 {
                    break;
                }
                b.push(c);
            }
            t.inner.lock().comm = alloc::string::String::from_utf8_lossy(&b).into_owned();
            Ok(0)
        }
        16 => {
            // PR_GET_NAME
            let mut b = [0u8; 16];
            let c = t.inner.lock().comm.clone();
            let n = c.len().min(15);
            b[..n].copy_from_slice(&c.as_bytes()[..n]);
            uaccess::write_bytes(a2, &b)?;
            Ok(0)
        }
        21 => Ok(crate::seccomp::mode() as u64), // PR_GET_SECCOMP
        22 => match a2 {
            // PR_SET_SECCOMP
            1 => crate::seccomp::sys_seccomp(0, 0, 0),
            2 => crate::seccomp::set_filter(0, a3),
            _ => Err(EINVAL),
        },
        23 | 24 => {
            // PR_CAPBSET_READ / PR_CAPBSET_DROP
            if a2 > CAP_LAST_CAP as u64 {
                return Err(EINVAL);
            }
            if op == 23 {
                return Ok((p.cred.lock().bset >> a2) & 1);
            }
            cred::modify(p, |c| {
                if !c.capable(CAP_SETPCAP) {
                    return Err(EPERM);
                }
                c.bset &= !(1 << a2);
                Ok(0)
            })
        }
        25 => {
            // PR_GET_TSC: PR_TSC_ENABLE 1, PR_TSC_SIGSEGV 2
            let v = if f.load(Relaxed) & NOTSC != 0 { 2 } else { 1 };
            uaccess::write::<i32>(a2, v)?;
            Ok(0)
        }
        26 => match a2 {
            1 | 2 => {
                set_notsc(t, a2 == 2);
                Ok(0)
            }
            _ => Err(EINVAL),
        },
        27 => Ok(p.cred.lock().secbits as u64), // PR_GET_SECUREBITS
        28 => {
            // PR_SET_SECUREBITS: no change of a locked bit, no unlocking,
            // only known bits, CAP_SETPCAP; all EPERM.
            use cred::{SECURE_ALL_BITS, SECURE_ALL_LOCKS};
            cred::modify(p, |c| {
                let old = c.secbits as u64;
                let locks = old & SECURE_ALL_LOCKS as u64;
                if (locks >> 1) & (old ^ a2) != 0
                    || locks & !a2 != 0
                    || a2 & !((SECURE_ALL_BITS | SECURE_ALL_LOCKS) as u64) != 0
                    || !c.capable(CAP_SETPCAP)
                {
                    return Err(EPERM);
                }
                c.secbits = a2 as u32;
                Ok(0)
            })
        }
        29 => {
            // PR_SET_TIMERSLACK: 0 restores the default (the slack at clone).
            let a = &t.attrs;
            if !t.rt_policy() {
                let v = if a2 == 0 {
                    a.default_slack_ns.load(Relaxed)
                } else {
                    a2
                };
                a.slack_ns.store(v, Relaxed);
            }
            Ok(0)
        }
        30 => Ok(t.attrs.slack_ns.load(Relaxed)), // PR_GET_TIMERSLACK
        // PR_TASK_PERF_EVENTS_DISABLE/ENABLE: the events this task created.
        31 | 32 => {
            crate::perf::prctl_enable(op == 32);
            Ok(0)
        }
        33 => {
            // PR_MCE_KILL: CLEAR 0, SET 1 with LATE 0, EARLY 1, DEFAULT 2.
            zero(&[a4, a5])?;
            match (a2, a3) {
                (0, 0) => {
                    f.fetch_and(!MCE_PROCESS, Relaxed);
                }
                (1, 1) => {
                    f.fetch_or(MCE_PROCESS | MCE_EARLY, Relaxed);
                }
                (1, 0) => {
                    f.fetch_or(MCE_PROCESS, Relaxed);
                    f.fetch_and(!MCE_EARLY, Relaxed);
                }
                (1, 2) => {
                    f.fetch_and(!(MCE_PROCESS | MCE_EARLY), Relaxed);
                }
                _ => return Err(EINVAL),
            }
            Ok(0)
        }
        34 => {
            // PR_MCE_KILL_GET
            zero(&[a2, a3, a4, a5])?;
            let v = f.load(Relaxed);
            Ok(match (v & MCE_PROCESS != 0, v & MCE_EARLY != 0) {
                (true, true) => 1,
                (true, false) => 0,
                _ => 2,
            })
        }
        36 => {
            // PR_SET_CHILD_SUBREAPER
            p.subreaper.store(a2 != 0, Relaxed);
            Ok(0)
        }
        37 => {
            uaccess::write::<i32>(a2, p.subreaper.load(Relaxed) as i32)?;
            Ok(0)
        }
        38 => {
            // PR_SET_NO_NEW_PRIVS (one-way)
            if a2 != 1 {
                return Err(EINVAL);
            }
            zero(&[a3, a4, a5])?;
            cred::modify(p, |c| {
                c.no_new_privs = true;
                Ok(0)
            })
        }
        39 => {
            zero(&[a2, a3, a4, a5])?;
            Ok(p.cred.lock().no_new_privs as u64)
        }
        40 => {
            // PR_GET_TID_ADDRESS
            let a = t.inner.lock().clear_child_tid;
            uaccess::write::<u64>(a2, a)?;
            Ok(0)
        }
        41 => {
            // PR_SET_THP_DISABLE
            zero(&[a3, a4, a5])?;
            if a2 != 0 {
                p.mem_attrs().flags.fetch_or(MM_THP_DISABLE, Relaxed);
            } else {
                p.mem_attrs().flags.fetch_and(!MM_THP_DISABLE, Relaxed);
            }
            Ok(0)
        }
        42 => {
            zero(&[a2, a3, a4, a5])?;
            Ok((p.mem_attrs().flags.load(Relaxed) & MM_THP_DISABLE != 0) as u64)
        }
        47 => {
            // PR_CAP_AMBIENT
            if a2 == 4 {
                // CLEAR_ALL
                zero(&[a3, a4, a5])?;
                return cred::modify(p, |c| {
                    c.amb = 0;
                    Ok(0)
                });
            }
            if a3 > CAP_LAST_CAP as u64 || a4 != 0 || a5 != 0 {
                return Err(EINVAL);
            }
            let bit = 1u64 << a3;
            match a2 {
                1 => Ok((p.cred.lock().amb & bit != 0) as u64), // IS_SET
                2 => cred::modify(p, |c| {
                    // RAISE: within permitted and inheritable.
                    if c.prm & bit == 0
                        || c.inh & bit == 0
                        || c.secbits & cred::SECBIT_NO_CAP_AMBIENT_RAISE != 0
                    {
                        return Err(EPERM);
                    }
                    c.amb |= bit;
                    Ok(0)
                }),
                3 => cred::modify(p, |c| {
                    c.amb &= !bit;
                    Ok(0)
                }),
                _ => Err(EINVAL),
            }
        }
        52 => {
            // PR_GET_SPECULATION_CTRL
            zero(&[a3, a4, a5])?;
            spec_get(t, a2)
        }
        53 => {
            zero(&[a4, a5])?;
            spec_set(t, a2, a3)
        }
        57 | 58 => {
            // PR_SET/GET_IO_FLUSHER
            if !cred::capable(CAP_SYS_RESOURCE) {
                return Err(EPERM);
            }
            if op == 58 {
                zero(&[a2, a3, a4, a5])?;
                return Ok((f.load(Relaxed) & IO_FLUSHER != 0) as u64);
            }
            zero(&[a3, a4, a5])?;
            match a2 {
                1 => f.fetch_or(IO_FLUSHER, Relaxed),
                0 => f.fetch_and(!IO_FLUSHER, Relaxed),
                _ => return Err(EINVAL),
            };
            Ok(0)
        }
        59 => {
            // PR_SET_SYSCALL_USER_DISPATCH: OFF 0, EXCLUSIVE_ON 1, INCLUSIVE_ON 2
            let (offset, len) = match a2 {
                0 => {
                    zero(&[a3, a4, a5])?;
                    *t.attrs.dispatch.lock() = None;
                    return Ok(0);
                }
                1 => {
                    if a3 != 0 && a3.checked_add(a4).is_none_or(|e| e <= a3) {
                        return Err(EINVAL);
                    }
                    (a3, a4)
                }
                2 => {
                    if a4 == 0 || a3.checked_add(a4).is_none_or(|e| e <= a3) {
                        return Err(EINVAL);
                    }
                    // The complement, wrapping.
                    (a3 + a4, a4.wrapping_neg())
                }
                _ => return Err(EINVAL),
            };
            if a5 != 0 && a5 >= crate::mm::paging::USER_TOP {
                return Err(EFAULT);
            }
            *t.attrs.dispatch.lock() = Some(Dispatch {
                offset,
                len,
                selector: a5,
            });
            Ok(0)
        }
        // PR_SCHED_CORE: no core scheduling (no SMT siblings to isolate).
        62 => Err(ENODEV),
        65 => {
            // PR_SET_MDWE: REFUSE_EXEC_GAIN 1, NO_INHERIT 2; never unset.
            zero(&[a3, a4, a5])?;
            if a2 & !3 != 0 || a2 == 2 {
                return Err(EINVAL);
            }
            let cur = mdwe_bits(p.mem_attrs().flags.load(Relaxed));
            if cur != 0 && cur != a2 {
                return Err(EPERM);
            }
            if a2 & 2 != 0 {
                p.mem_attrs().flags.fetch_or(MM_MDWE_NO_INHERIT, Relaxed);
            }
            if a2 & 1 != 0 {
                p.mem_attrs().flags.fetch_or(MM_MDWE, Relaxed);
            }
            Ok(0)
        }
        66 => {
            zero(&[a2, a3, a4, a5])?;
            Ok(mdwe_bits(p.mem_attrs().flags.load(Relaxed)))
        }
        67 => {
            // PR_SET_MEMORY_MERGE (KSM is not implemented: recorded only).
            zero(&[a3, a4, a5])?;
            if a2 != 0 {
                p.mem_attrs().flags.fetch_or(MM_MERGE_ANY, Relaxed);
            } else {
                p.mem_attrs().flags.fetch_and(!MM_MERGE_ANY, Relaxed);
            }
            Ok(0)
        }
        68 => {
            zero(&[a2, a3, a4, a5])?;
            Ok((p.mem_attrs().flags.load(Relaxed) & MM_MERGE_ANY != 0) as u64)
        }
        77 => {
            // PR_TIMER_CREATE_RESTORE_IDS: OFF 0, ON 1, GET 2
            zero(&[a3, a4, a5])?;
            match a2 {
                0 | 1 => {
                    if a2 == 1 && !cred::capable(CAP_SYS_ADMIN) && !cred::capable(40) {
                        return Err(EPERM);
                    }
                    p.timer_restore_ids.store(a2 == 1, Relaxed);
                    Ok(0)
                }
                2 => Ok(p.timer_restore_ids.load(Relaxed) as u64),
                _ => Err(EINVAL),
            }
        }
        78 => {
            // PR_FUTEX_HASH: SET_SLOTS 1 (0, or a power of two > 1), GET_SLOTS 2.
            match a2 {
                1 => {
                    if a3 != 0 && (a3 == 1 || !a3.is_power_of_two() || a3 > 1 << 16) {
                        return Err(EINVAL);
                    }
                    p.futex_slots.store(a3 as u32, Relaxed);
                    Ok(0)
                }
                2 => {
                    zero(&[a3, a4])?;
                    Ok(p.futex_slots.load(Relaxed) as u64)
                }
                _ => Err(EINVAL),
            }
        }
        // PR_RSEQ_SLICE_EXTENSION: not configured (ENOTSUPP).
        79 => Err(Errno(524)),
        0x4155_5856 => {
            // PR_GET_AUXV: copies what fits, returns the full size.
            zero(&[a4, a5])?;
            let auxv: alloc::vec::Vec<u8> = {
                let m = t.mm();
                let m = m.inner.lock();
                m.auxv.clone()
            };
            let n = auxv.len().min(a3 as usize);
            if n > 0 {
                uaccess::write_bytes(a2, &auxv[..n])?;
            }
            Ok(SAVED_AUXV as u64)
        }
        0x5356_4d41 => set_vma(a2, a3, a4, a5),
        35 => set_mm(a2, a3, a4, a5),
        // Not on x86-64 (unaligned access, FP emulation/exceptions, endian,
        // MPX, FP mode, SVE/SME, pointer auth, tagged addresses, RISC-V,
        // PowerPC DEXCR, prctl shadow stacks), Yama's PR_SET_PTRACER (not
        // built in), and unknown options.
        _ => Err(EINVAL),
    }
}

/// struct prctl_mm_map: the mm's boundaries as checkpoint/restore sets them.
#[derive(Clone, Copy, Default)]
#[repr(C)]
struct MmMap {
    /// start_code, end_code, start_data, end_data, start_brk, brk,
    /// start_stack, arg_start, arg_end, env_start, env_end
    f: [u64; 11],
    auxv: u64,
    auxv_size: u32,
    exe_fd: u32,
}

/// Linux's validate_prctl_map_addr: every address in [mmap_min_addr,
/// TASK_SIZE), the pairs ordered, the data within RLIMIT_DATA.
fn validate_mm(m: &MmMap) -> KResult<()> {
    const TASK_SIZE: u64 = (1 << 47) - 4096;
    let f = &m.f;
    if f.iter().any(|&v| !(MMAP_MIN_ADDR..TASK_SIZE).contains(&v)) {
        return Err(EINVAL);
    }
    if !(f[0] < f[1] && f[2] <= f[3] && f[4] <= f[5] && f[7] <= f[8] && f[9] <= f[10]) {
        return Err(EINVAL);
    }
    let rlim = current().process.rlimits.lock()[2].0;
    if rlim != u64::MAX && (f[5] - f[4]) + (f[3] - f[2]) > rlim {
        return Err(EINVAL);
    }
    Ok(())
}

const MMAP_MIN_ADDR: u64 = 65536;
/// Linux's mm->saved_auxv: AT_VECTOR_SIZE (56) words.
pub const SAVED_AUXV: usize = 56 * 8;

fn mm_fields(m: &crate::mm::vm::MmInner) -> [u64; 11] {
    let l = &m.layout;
    [
        l.start_code,
        l.end_code,
        l.start_data,
        l.end_data,
        m.brk_start,
        m.brk,
        l.start_stack,
        m.arg_start,
        m.arg_end,
        m.env_start,
        m.env_end,
    ]
}

fn set_mm_fields(m: &mut crate::mm::vm::MmInner, f: &[u64; 11]) {
    let l = &mut m.layout;
    (l.start_code, l.end_code, l.start_data, l.end_data) = (f[0], f[1], f[2], f[3]);
    (m.brk_start, m.brk, l.start_stack) = (f[4], f[5], f[6]);
    (m.arg_start, m.arg_end, m.env_start, m.env_end) = (f[7], f[8], f[9], f[10]);
}

/// Replace the saved auxv's first bytes (the rest kept), its last entry
/// forced to AT_NULL.
fn store_auxv(m: &mut crate::mm::vm::MmInner, b: &[u8], whole: bool) {
    m.auxv.resize(SAVED_AUXV, 0);
    if whole {
        m.auxv.fill(0);
    }
    m.auxv[..b.len()].copy_from_slice(b);
    m.auxv[SAVED_AUXV - 16..].fill(0);
}

/// PR_SET_MM_EXE_FILE: a regular executable file, not while the old one
/// is still mapped.
fn set_exe_file(fd: u32) -> KResult<()> {
    let t = current();
    let f = t.files().lock().get(fd as i32).map_err(|_| EBADF)?;
    if f.node.kind() != crate::fs::Kind::File {
        return Err(EACCES);
    }
    crate::fs::perm::check(&*f.node, crate::fs::perm::MAY_EXEC)?;
    let mm = t.mm();
    let mut m = mm.inner.lock();
    let old = t.process.exe.lock().clone();
    if m.vmas.values().any(|v| v.file.is_some() && v.name == old) {
        return Err(EBUSY);
    }
    *t.process.exe.lock() = f.cur_path();
    *t.process.exe_live.lock() = f.live.clone();
    m.exe = Some(f.cur_path());
    Ok(())
}

/// PR_SET_MM: the mm's code/data/brk/stack/arg/env boundaries, auxv and
/// exe file (CAP_SYS_RESOURCE), or all at once with PR_SET_MM_MAP.
fn set_mm(opt: u64, addr: u64, a4: u64, a5: u64) -> KResult<u64> {
    use crate::task::cred::capable;
    const CAP_SYS_RESOURCE: u32 = 24;
    const CAP_SYS_ADMIN: u32 = 21;
    const CAP_CHECKPOINT_RESTORE: u32 = 40;
    const AUXV: u64 = 12;
    const EXE_FILE: u64 = 13;
    const MAP: u64 = 14;
    const MAP_SIZE: u64 = 15;
    if a5 != 0 || (a4 != 0 && !matches!(opt, AUXV | MAP | MAP_SIZE)) {
        return Err(EINVAL);
    }
    let size = core::mem::size_of::<MmMap>();
    if opt == MAP_SIZE {
        uaccess::write(addr, size as u32)?;
        return Ok(0);
    }
    let mm = current().mm();
    if opt == MAP {
        if a4 as usize != size {
            return Err(EINVAL);
        }
        let map: MmMap = uaccess::read(addr)?;
        validate_mm(&map)?;
        let mut auxv = alloc::vec![0u8; SAVED_AUXV];
        if map.auxv_size != 0 {
            if map.auxv == 0 || map.auxv_size as usize > SAVED_AUXV {
                return Err(EINVAL);
            }
            uaccess::read_bytes(map.auxv, &mut auxv[..map.auxv_size as usize])?;
        }
        if map.exe_fd != u32::MAX {
            if !capable(CAP_SYS_ADMIN) && !capable(CAP_CHECKPOINT_RESTORE) {
                return Err(EPERM);
            }
            set_exe_file(map.exe_fd)?;
        }
        let mut m = mm.inner.lock();
        set_mm_fields(&mut m, &map.f);
        if map.auxv_size != 0 {
            store_auxv(&mut m, &auxv, true);
        }
        return Ok(0);
    }
    if !capable(CAP_SYS_RESOURCE) {
        return Err(EPERM);
    }
    match opt {
        EXE_FILE => return set_exe_file(addr as u32).map(|_| 0),
        AUXV => {
            if a4 as usize > SAVED_AUXV {
                return Err(EINVAL);
            }
            let b = uaccess::read_vec(addr, a4 as usize)?;
            store_auxv(&mut mm.inner.lock(), &b, false);
            return Ok(0);
        }
        1..=11 => {}
        _ => return Err(EINVAL),
    }
    const TASK_SIZE: u64 = (1 << 47) - 4096;
    if !(MMAP_MIN_ADDR..TASK_SIZE).contains(&addr) {
        return Err(EINVAL);
    }
    let mut m = mm.inner.lock();
    let mut map = MmMap {
        f: mm_fields(&m),
        ..Default::default()
    };
    // Option numbers to struct prctl_mm_map order (stack comes later).
    let i = match opt {
        5 => 6,
        6 | 7 => opt as usize - 2,
        _ => opt as usize - 1,
    };
    map.f[i] = addr;
    validate_mm(&map)?;
    // Stack, arguments and environment must lie below some mapping.
    if matches!(opt, 5 | 8..=11) && !m.vmas.values().any(|v| v.end > addr) {
        return Err(EFAULT);
    }
    set_mm_fields(&mut m, &map.f);
    Ok(0)
}

/// PR_SET_VMA, PR_SET_VMA_ANON_NAME: name anonymous memory ("[anon:N]",
/// "[anon_shmem:N]" in maps); a null name clears it.
fn set_vma(opt: u64, addr: u64, len: u64, uname: u64) -> KResult<u64> {
    // Including the NUL.
    const MAX: usize = 80;
    if opt != 0 {
        return Err(EINVAL);
    }
    let name = if uname == 0 {
        None
    } else {
        let n = uaccess::read_cstr(uname, MAX).map_err(|e| if e == EFAULT { e } else { EINVAL })?;
        if n.bytes()
            .any(|b| !(0x20..0x7f).contains(&b) || b"\\`$[]".contains(&b))
        {
            return Err(EINVAL);
        }
        Some(n)
    };
    if addr & 0xfff != 0 {
        return Err(EINVAL);
    }
    let len = len.checked_add(0xfff).ok_or(EINVAL)? & !0xfff;
    let end = addr.checked_add(len).ok_or(EINVAL)?;
    if len == 0 {
        return Ok(0);
    }
    let mm = current().mm();
    let mut m = mm.inner.lock();
    m.set_anon_name(addr, end, name)?;
    Ok(0)
}

fn mdwe_bits(mm: u32) -> u64 {
    let mut b = 0;
    if mm & MM_MDWE != 0 {
        b |= 1;
    }
    if mm & MM_MDWE_NO_INHERIT != 0 {
        b |= 2;
    }
    b
}

/// The `Task` field type for syscall user dispatch.
pub type DispatchSlot = crate::sync::SpinLock<Option<Dispatch>>;

/// A new thread: syscall user dispatch is not inherited.
pub fn new_dispatch() -> DispatchSlot {
    crate::sync::SpinLock::new(None)
}
