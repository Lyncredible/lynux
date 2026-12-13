//! Restartable sequences (rseq(2)).
use crate::arch::TrapFrame;
use crate::errno::*;
use crate::mm::paging::USER_TOP;
use crate::task::current;
use crate::uaccess;
use core::sync::atomic::Ordering;

const RSEQ_FLAG_UNREGISTER: i32 = 1;
const RSEQ_CPU_ID_UNINITIALIZED: u32 = u32::MAX;
const ORIG_RSEQ_SIZE: u32 = 32;

/// Per-thread rseq registration (not inherited across clone/fork, cleared on exec).
#[derive(Clone, Copy, Debug)]
pub struct Rseq {
    pub addr: u64,
    pub len: u32,
    pub sig: u32,
}

fn write_cpu_fields(addr: u64, len: u32, cpu: u32) -> KResult<()> {
    uaccess::write::<u32>(addr, cpu)?; // cpu_id_start
    uaccess::write::<u32>(addr + 4, cpu)?; // cpu_id
    if len >= 24 {
        uaccess::write::<u32>(addr + 20, 0)?; // node_id (single node 0)
    }
    if len >= 28 {
        uaccess::write::<u32>(addr + 24, cpu)?; // mm_cid
    }
    Ok(())
}

/// rseq(2): register or unregister the calling thread's restartable-sequence area.
pub fn sys_rseq(rseq: u64, rseq_len: u32, flags: i32, sig: u32) -> KResult<u64> {
    if flags & !RSEQ_FLAG_UNREGISTER != 0 {
        return Err(EINVAL);
    }
    let me = current();
    if flags & RSEQ_FLAG_UNREGISTER != 0 {
        let cur = {
            let mut i = me.inner.lock();
            let Some(cur) = i.rseq else {
                return Err(EINVAL);
            };
            if cur.addr != rseq || cur.len != rseq_len {
                return Err(EINVAL);
            }
            if cur.sig != sig {
                return Err(EPERM);
            }
            i.rseq = None;
            cur
        };
        me.rseq_notify.store(false, Ordering::Relaxed);
        let _ = uaccess::write::<u32>(cur.addr, 0);
        let _ = uaccess::write::<u32>(cur.addr + 4, RSEQ_CPU_ID_UNINITIALIZED);
        return Ok(0);
    }

    if let Some(cur) = me.inner.lock().rseq {
        if cur.addr != rseq || cur.len != rseq_len {
            return Err(EINVAL);
        }
        if cur.sig != sig {
            return Err(EPERM);
        }
        return Err(EBUSY);
    }
    if rseq_len < ORIG_RSEQ_SIZE || rseq & (ORIG_RSEQ_SIZE as u64 - 1) != 0 {
        return Err(EINVAL);
    }
    if rseq
        .checked_add(rseq_len as u64)
        .is_none_or(|e| e > USER_TOP)
    {
        return Err(EFAULT);
    }
    let cpu = crate::smp::cpu_id();
    write_cpu_fields(rseq, rseq_len, cpu)?;
    me.inner.lock().rseq = Some(Rseq {
        addr: rseq,
        len: rseq_len,
        sig,
    });
    me.rseq_notify.store(true, Ordering::Release);
    Ok(0)
}

/// Update the thread's rseq CPU fields and abort any interrupted critical section.
/// Returns `false` if a malformed/faulting rseq structure raised SIGSEGV.
pub fn notify_resume(tf: &mut TrapFrame) -> bool {
    let me = crate::task::current_arc();
    let Some(r) = me.inner.lock().rseq else {
        return true;
    };
    let fail = || {
        crate::force_signal(&me, crate::task::signal::SIGSEGV, 0x80, 0);
        false
    };
    let Ok(cs_ptr) = uaccess::read::<u64>(r.addr + 8) else {
        return fail();
    };
    if cs_ptr != 0 {
        if cs_ptr >= USER_TOP || cs_ptr.checked_add(32).is_none_or(|e| e > USER_TOP) {
            return fail();
        }
        let Ok([version, _cs_flags]) = uaccess::read::<[u32; 2]>(cs_ptr) else {
            return fail();
        };
        let Ok([start_ip, post_commit_offset, abort_ip]) = uaccess::read::<[u64; 3]>(cs_ptr + 8)
        else {
            return fail();
        };
        if version != 0
            || start_ip >= USER_TOP
            || !(4..USER_TOP).contains(&abort_ip)
            || start_ip
                .checked_add(post_commit_offset)
                .is_none_or(|e| e > USER_TOP)
        {
            return fail();
        }
        if tf.rip >= start_ip && tf.rip - start_ip < post_commit_offset {
            let Ok(got_sig) = uaccess::read::<u32>(abort_ip - 4) else {
                return fail();
            };
            if got_sig != r.sig {
                return fail();
            }
            if uaccess::write::<u64>(r.addr + 8, 0).is_err() {
                return fail();
            }
            tf.rip = abort_ip;
        } else if uaccess::write::<u64>(r.addr + 8, 0).is_err() {
            return fail();
        }
    }
    let cpu = crate::smp::cpu_id();
    if write_cpu_fields(r.addr, r.len, cpu).is_err() {
        return fail();
    }
    true
}
