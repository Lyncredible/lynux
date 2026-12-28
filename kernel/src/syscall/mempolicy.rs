//! NUMA memory policy syscalls on a machine with one node (node 0): policies
//! are validated and reported as on Linux, and every page lives on node 0.
use crate::errno::*;
use crate::mm::vm::{MemPolicy, Mm, PAGE};
use crate::task::current;
use crate::uaccess;
use alloc::sync::Arc;

const MPOL_DEFAULT: u16 = 0;
const MPOL_PREFERRED: u16 = 1;
const MPOL_BIND: u16 = 2;
const MPOL_INTERLEAVE: u16 = 3;
const MPOL_LOCAL: u16 = 4;
const MPOL_PREFERRED_MANY: u16 = 5;
const MPOL_WEIGHTED_INTERLEAVE: u16 = 6;
const MPOL_MAX: u32 = 7;

const MPOL_F_NUMA_BALANCING: u16 = 1 << 13;
const MPOL_F_RELATIVE_NODES: u16 = 1 << 14;
const MPOL_F_STATIC_NODES: u16 = 1 << 15;
const MODE_FLAGS: u32 = 0xe000;

const MPOL_F_NODE: u64 = 1;
const MPOL_F_ADDR: u64 = 2;
const MPOL_F_MEMS_ALLOWED: u64 = 4;

const MPOL_MF_STRICT: u64 = 1;
const MPOL_MF_MOVE: u64 = 2;
const MPOL_MF_MOVE_ALL: u64 = 4;

/// Linux MAX_NUMNODES (CONFIG_NODES_SHIFT=10).
const MAX_NUMNODES: u64 = 1024;
const CAP_SYS_NICE: u32 = 23;

/// A node mask from user space: its first word and whether any later bit
/// is set.
#[derive(Clone, Copy, Default)]
struct Nodes {
    first: u64,
    rest: bool,
}

impl Nodes {
    fn any(self) -> bool {
        self.first != 0 || self.rest
    }
    /// The nodes that exist (node 0) among these.
    fn online(self) -> u64 {
        self.first & 1
    }
}

/// Linux get_nodes(): `maxnode - 1` bits of `mask`.
fn get_nodes(mask: u64, maxnode: u64) -> KResult<Nodes> {
    let bits = maxnode.wrapping_sub(1);
    if bits == 0 || mask == 0 {
        return Ok(Nodes::default());
    }
    if bits > PAGE * 8 {
        return Err(EINVAL);
    }
    let words = bits.div_ceil(64);
    // Word `w`, without bits past `bits`.
    let word = |w: u64| -> KResult<u64> {
        let v: u64 = uaccess::read(mask + w * 8)?;
        let tail = bits % 64;
        Ok(if w == words - 1 && tail != 0 {
            v & ((1 << tail) - 1)
        } else {
            v
        })
    };
    // Bits past MAX_NUMNODES must be clear.
    for w in MAX_NUMNODES / 64..words {
        if word(w)? != 0 {
            return Err(EINVAL);
        }
    }
    let mut n = Nodes::default();
    for w in 0..words.min(MAX_NUMNODES / 64) {
        let v = word(w)?;
        if w == 0 {
            n.first = v;
        } else {
            n.rest |= v != 0;
        }
    }
    Ok(n)
}

/// Linux sanitize_mpol_flags(): split `mode` into mode and flags.
fn split_mode(mode: u64) -> KResult<(u16, u16)> {
    let mode = mode as u32;
    let flags = (mode & MODE_FLAGS) as u16;
    let m = mode & !MODE_FLAGS;
    if m >= MPOL_MAX {
        return Err(EINVAL);
    }
    let m = m as u16;
    if flags & MPOL_F_STATIC_NODES != 0 && flags & MPOL_F_RELATIVE_NODES != 0 {
        return Err(EINVAL);
    }
    if flags & MPOL_F_NUMA_BALANCING != 0 && m != MPOL_BIND && m != MPOL_PREFERRED_MANY {
        return Err(EINVAL);
    }
    Ok((m, flags))
}

/// Linux mpol_new() and mpol_set_nodemask(): the policy for `mode` over
/// `nodes` (MPOL_DEFAULT: none).
fn new_policy(mode: u16, flags: u16, nodes: Nodes) -> KResult<MemPolicy> {
    let user = flags & (MPOL_F_STATIC_NODES | MPOL_F_RELATIVE_NODES) != 0;
    let mut mode = mode;
    match mode {
        MPOL_DEFAULT if nodes.any() => return Err(EINVAL),
        MPOL_DEFAULT => return Ok(MemPolicy::default()),
        MPOL_PREFERRED if !nodes.any() => {
            if user {
                return Err(EINVAL);
            }
            mode = MPOL_LOCAL;
        }
        MPOL_LOCAL if nodes.any() || user => return Err(EINVAL),
        MPOL_LOCAL => {}
        _ if !nodes.any() => return Err(EINVAL),
        _ => {}
    }
    let mut p = MemPolicy {
        mode,
        flags,
        nodes: 0,
    };
    if mode != MPOL_LOCAL {
        // Relative masks fold onto the allowed nodes: any bit means node 0.
        let eff = if flags & MPOL_F_RELATIVE_NODES != 0 {
            nodes.any() as u64
        } else {
            nodes.online()
        };
        if eff == 0 {
            return Err(EINVAL);
        }
        p.nodes = if user { nodes.first } else { eff };
    }
    Ok(p)
}

/// Linux copy_nodes_to_user() with nr_node_ids == 1.
fn put_nodes(mask: u64, maxnode: u64, nodes: u64) -> KResult<()> {
    let copy = maxnode.wrapping_sub(1).wrapping_add(63) / 64 * 8;
    let mut n = copy;
    if copy > 8 {
        if copy > PAGE {
            return Err(EINVAL);
        }
        uaccess::write_bytes(mask + 8, &alloc::vec![0u8; (copy - 8) as usize])?;
        n = 8;
    }
    if n != 0 {
        uaccess::write(mask, nodes)?;
    }
    Ok(())
}

pub fn sys_set_mempolicy(mode: u64, mask: u64, maxnode: u64) -> KResult<u64> {
    let (m, flags) = split_mode(mode)?;
    let nodes = get_nodes(mask, maxnode)?;
    current().inner.lock().mempolicy = new_policy(m, flags, nodes)?;
    Ok(0)
}

pub fn sys_get_mempolicy(
    policy: u64,
    mask: u64,
    maxnode: u64,
    addr: u64,
    flags: u64,
) -> KResult<u64> {
    if mask != 0 && maxnode < 1 {
        return Err(EINVAL);
    }
    if flags & !(MPOL_F_NODE | MPOL_F_ADDR | MPOL_F_MEMS_ALLOWED) != 0 {
        return Err(EINVAL);
    }
    let (mode, nodes) = if flags & MPOL_F_MEMS_ALLOWED != 0 {
        if flags & (MPOL_F_NODE | MPOL_F_ADDR) != 0 {
            return Err(EINVAL);
        }
        (0, 1)
    } else if flags & MPOL_F_ADDR != 0 {
        let mm = current().mm();
        let mut m = mm.inner.lock();
        let p = m.find(addr).ok_or(EFAULT)?.policy;
        if flags & MPOL_F_NODE != 0 {
            // The page's node: fault it in, as Linux does.
            m.fault(addr & !(PAGE - 1), false)?;
            (0, p.nodes)
        } else {
            (p.mode as u32 | p.flags as u32, p.nodes)
        }
    } else if addr != 0 {
        return Err(EINVAL);
    } else {
        let p = current().inner.lock().mempolicy;
        if flags & MPOL_F_NODE != 0 {
            // The next interleave node.
            if p.mode != MPOL_INTERLEAVE && p.mode != MPOL_WEIGHTED_INTERLEAVE {
                return Err(EINVAL);
            }
            (0, p.nodes)
        } else {
            (p.mode as u32 | p.flags as u32, p.nodes)
        }
    };
    if policy != 0 {
        uaccess::write::<u32>(policy, mode)?;
    }
    if mask != 0 {
        put_nodes(mask, maxnode, nodes)?;
    }
    Ok(0)
}

pub fn sys_mbind(
    start: u64,
    len: u64,
    mode: u64,
    mask: u64,
    maxnode: u64,
    flags: u64,
) -> KResult<u64> {
    let (m, mflags) = split_mode(mode)?;
    let nodes = get_nodes(mask, maxnode)?;
    if flags & !(MPOL_MF_STRICT | MPOL_MF_MOVE | MPOL_MF_MOVE_ALL) != 0 {
        return Err(EINVAL);
    }
    if flags & MPOL_MF_MOVE_ALL != 0 && !crate::task::cred::capable(CAP_SYS_NICE) {
        return Err(EPERM);
    }
    if start & (PAGE - 1) != 0 {
        return Err(EINVAL);
    }
    let end = start
        .checked_add(len.wrapping_add(PAGE - 1) & !(PAGE - 1))
        .ok_or(EINVAL)?;
    if end == start {
        return Ok(0);
    }
    let p = new_policy(m, mflags, nodes)?;
    let mm = current().mm();
    let mut vm = mm.inner.lock();
    // The default may go over holes, but not over nothing.
    let there = match m {
        MPOL_DEFAULT => !vm.range_free(start, end),
        _ => vm.covered(start, end),
    };
    if !there {
        return Err(EFAULT);
    }
    vm.set_policy(start, end, p)?;
    Ok(0)
}

pub fn sys_set_mempolicy_home_node(start: u64, len: u64, node: u64, flags: u64) -> KResult<u64> {
    if start & (PAGE - 1) != 0 || node != 0 || flags != 0 {
        return Err(EINVAL);
    }
    let end = start
        .checked_add(len.wrapping_add(PAGE - 1) & !(PAGE - 1))
        .ok_or(EINVAL)?;
    if end == start {
        return Ok(0);
    }
    let mm = current().mm();
    let vm = mm.inner.lock();
    let mut res = Err(ENOENT);
    for p in vm.policies(start, end) {
        match p.mode {
            MPOL_DEFAULT => {}
            MPOL_BIND | MPOL_PREFERRED_MANY => res = Ok(0),
            _ => return Err(EOPNOTSUPP),
        }
    }
    res
}

/// The address space of the task `pid` names for migrate_pages and
/// move_pages (0: the caller), which the caller may inspect.
fn target(pid: u32) -> KResult<Arc<Mm>> {
    if pid == 0 {
        return Ok(current().mm());
    }
    let t = match crate::pidns::find_task(pid) {
        Some(t) => t,
        None => crate::pidns::find_process(pid)
            .and_then(|p| p.main_thread())
            .ok_or(ESRCH)?,
    };
    use crate::task::cred;
    cred::access_to(&t.process, cred::may_access, || t.mm())?.ok_or(EPERM)
}

pub fn sys_migrate_pages(pid: u32, maxnode: u64, old: u64, new: u64) -> KResult<u64> {
    get_nodes(old, maxnode)?;
    let new = get_nodes(new, maxnode)?;
    target(pid)?;
    if (new.first & !1 != 0 || new.rest) && !crate::task::cred::capable(CAP_SYS_NICE) {
        return Err(EPERM);
    }
    if new.online() == 0 {
        return Err(EINVAL);
    }
    Ok(0)
}

pub fn sys_move_pages(
    pid: u32,
    count: u64,
    pages: u64,
    nodes: u64,
    status: u64,
    flags: u64,
) -> KResult<u64> {
    if flags & !(MPOL_MF_MOVE | MPOL_MF_MOVE_ALL) != 0 {
        return Err(EINVAL);
    }
    if flags & MPOL_MF_MOVE_ALL != 0 && !crate::task::cred::capable(CAP_SYS_NICE) {
        return Err(EPERM);
    }
    let mm = target(pid)?;
    for i in 0..count {
        let addr: u64 = uaccess::read(pages + i * 8)?;
        if nodes != 0 {
            let node: i32 = uaccess::read(nodes + i * 4)?;
            if node != 0 {
                return Err(ENODEV);
            }
        }
        // Node 0 if the page is present, -ENOENT if not yet faulted in,
        // -EFAULT outside any mapping.
        let st: i32 = {
            let vm = mm.inner.lock();
            match vm.find(addr) {
                None => -EFAULT.0,
                Some(_) if crate::mm::paging::get_pte(mm.root(), addr & !(PAGE - 1)).is_some() => 0,
                Some(_) => -ENOENT.0,
            }
        };
        uaccess::write::<i32>(status + i * 4, st)?;
    }
    Ok(0)
}
