//! bpf(2): maps (array, hash, queue, stack) with Linux's validation,
//! element semantics, iteration, freezing, object info, IDs, fdinfo and
//! mmap of array maps. Root only: unprivileged_bpf_disabled defaults to 2.
pub mod insn;
pub mod interp;
pub mod map;
pub mod prog;
mod sha256;
pub mod verifier;

use crate::errno::*;
use crate::syscall::fs as sfs;
use crate::task::cred;
use crate::uaccess;
use core::sync::atomic::{AtomicI32, Ordering};

/// sizeof(union bpf_attr) on Linux.
pub const ATTR_SIZE: usize = 168;
const PAGE: usize = 4096;
pub const CAP_BPF: u32 = 39;

const BPF_MAP_CREATE: u32 = 0;
const BPF_MAP_LOOKUP_ELEM: u32 = 1;
const BPF_MAP_UPDATE_ELEM: u32 = 2;
const BPF_MAP_DELETE_ELEM: u32 = 3;
const BPF_MAP_GET_NEXT_KEY: u32 = 4;
const BPF_PROG_LOAD: u32 = 5;
const BPF_PROG_TEST_RUN: u32 = 10;
const BPF_PROG_GET_NEXT_ID: u32 = 11;
const BPF_PROG_GET_FD_BY_ID: u32 = 13;
const BPF_MAP_GET_NEXT_ID: u32 = 12;
const BPF_MAP_GET_FD_BY_ID: u32 = 14;
const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
const BPF_MAP_LOOKUP_AND_DELETE_ELEM: u32 = 21;
const BPF_MAP_FREEZE: u32 = 22;

/// kernel.unprivileged_bpf_disabled: 0 allows, 1 forbids for good, 2
/// forbids but may be changed.
pub static UNPRIV_DISABLED: AtomicI32 = AtomicI32::new(2);

/// The sysctl's write rule: CAP_SYS_ADMIN, 0..=2, and 1 is final.
pub fn set_unpriv(v: i64) -> KResult<()> {
    if !cred::capable(cred::CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    if !(0..=2).contains(&v) {
        return Err(EINVAL);
    }
    if UNPRIV_DISABLED.load(Ordering::Relaxed) == 1 && v != 1 {
        return Err(EPERM);
    }
    UNPRIV_DISABLED.store(v as i32, Ordering::Relaxed);
    Ok(())
}

pub fn bpf_capable() -> bool {
    cred::capable(CAP_BPF) || cred::capable(cred::CAP_SYS_ADMIN)
}

pub struct Attr(pub [u8; ATTR_SIZE]);

impl Attr {
    pub fn u32(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.0[off..off + 4].try_into().unwrap())
    }
    pub fn u64(&self, off: usize) -> u64 {
        u64::from_le_bytes(self.0[off..off + 8].try_into().unwrap())
    }
    /// CHECK_ATTR: what follows the command's last field must be zero.
    pub fn check(&self, end: usize) -> KResult<()> {
        if self.0[end..].iter().any(|&b| b != 0) {
            return Err(EINVAL);
        }
        Ok(())
    }
}

pub fn tail_zero_pub(addr: u64, known: usize, size: usize) -> KResult<()> {
    tail_zero(addr, known, size)
}

/// bpf_check_uarg_tail_zero: bytes the kernel doesn't know must be zero.
fn tail_zero(addr: u64, known: usize, size: usize) -> KResult<()> {
    if size > PAGE {
        return Err(E2BIG);
    }
    if size > known {
        let rest = uaccess::read_vec(addr + known as u64, size - known)?;
        if rest.iter().any(|&b| b != 0) {
            return Err(E2BIG);
        }
    }
    Ok(())
}

pub fn sys_bpf(cmd: u32, uattr: u64, size: u32) -> KResult<u64> {
    if !bpf_capable() && UNPRIV_DISABLED.load(Ordering::Relaxed) != 0 {
        return Err(EPERM);
    }
    let size = size as usize;
    tail_zero(uattr, ATTR_SIZE, size)?;
    let mut a = Attr([0; ATTR_SIZE]);
    let n = size.min(ATTR_SIZE);
    uaccess::read_bytes(uattr, &mut a.0[..n])?;
    match cmd {
        BPF_MAP_CREATE => map::create(&a),
        BPF_MAP_LOOKUP_ELEM => map::lookup(&a),
        BPF_MAP_UPDATE_ELEM => map::update(&a),
        BPF_MAP_DELETE_ELEM => map::delete(&a),
        BPF_MAP_GET_NEXT_KEY => map::next_key(&a),
        BPF_MAP_LOOKUP_AND_DELETE_ELEM => map::lookup_and_delete(&a),
        BPF_MAP_FREEZE => map::freeze(&a),
        BPF_MAP_GET_NEXT_ID => map::next_id(&a, uattr),
        BPF_PROG_LOAD => prog::load(&a, uattr),
        BPF_PROG_TEST_RUN => prog::test_run(&a, uattr),
        BPF_PROG_GET_NEXT_ID => prog::next_id(&a, uattr),
        BPF_PROG_GET_FD_BY_ID => prog::fd_by_id(&a),
        BPF_MAP_GET_FD_BY_ID => map::fd_by_id(&a),
        BPF_OBJ_GET_INFO_BY_FD => obj_info(&a, uattr),
        _ => Err(EINVAL),
    }
}

/// BPF_OBJ_GET_INFO_BY_FD: copy min(info_len, sizeof info) and report
/// the length used.
fn obj_info(a: &Attr, uattr: u64) -> KResult<u64> {
    a.check(16)?;
    let fd = a.u32(0) as i32;
    let len = a.u32(4) as usize;
    let ptr = a.u64(8);
    let f = sfs::file(fd)?;
    let info = if let Some(n) = f.node.as_any().downcast_ref::<map::MapNode>() {
        n.map.info().to_vec()
    } else if let Some(n) = f.node.as_any().downcast_ref::<prog::ProgNode>() {
        prog::obj_info(&n.prog, len, ptr)?
    } else {
        return Err(EINVAL);
    };
    tail_zero(ptr, info.len(), len)?;
    let n = len.min(info.len());
    uaccess::write_bytes(ptr, &info[..n])?;
    uaccess::write::<u32>(uattr + 4, n as u32)?;
    Ok(0)
}
