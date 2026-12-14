//! The eBPF interpreter (kernel/bpf/core.c ___bpf_prog_run) and the
//! helpers socket filters call. Programs are verified first, so memory
//! accesses here are in bounds.
use super::insn::*;
use super::map::{self, Map};
use super::prog::Prog;
use crate::net::filter::Packet;
use crate::sync::SpinLock;
use alloc::vec;

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
/// Frames: the main program and up to 7 nested calls, 512 bytes each.
const STACK: usize = 512 * 8;

/// A socket filter's view of a packet: the __sk_buff it reads (first,
/// so the context pointer is this struct) and the packet itself.
#[repr(C)]
pub struct SkbRun<'a> {
    pub skb: [u8; 192],
    pub pkt: Packet<'a>,
    pub cookie: u64,
    pub uid: u32,
}

impl<'a> SkbRun<'a> {
    pub fn new(pkt: Packet<'a>, pkt_type: u32, ifindex: u32, cookie: u64, uid: u32) -> SkbRun<'a> {
        let mut skb = [0u8; 192];
        let mut put = |o: usize, v: u32| skb[o..o + 4].copy_from_slice(&v.to_le_bytes());
        put(0, pkt.data.len() as u32);
        put(4, pkt_type);
        put(16, pkt.protocol.to_be() as u32);
        put(40, ifindex);
        put(164, 1); // gso_segs
        SkbRun {
            skb,
            pkt,
            cookie,
            uid,
        }
    }
}

/// `op` on 64- or 32-bit operands, as the interpreter does it.
pub fn alu(op: u8, x: u64, y: u64, is64: bool, signed: bool, _imm: i32) -> u64 {
    if is64 {
        match op {
            OP_ADD => x.wrapping_add(y),
            OP_SUB => x.wrapping_sub(y),
            OP_MUL => x.wrapping_mul(y),
            OP_DIV if signed => {
                if y == 0 {
                    0
                } else {
                    (x as i64).wrapping_div(y as i64) as u64
                }
            }
            OP_DIV => x.checked_div(y).unwrap_or(0),
            OP_MOD if signed => {
                if y == 0 {
                    x
                } else {
                    (x as i64).wrapping_rem(y as i64) as u64
                }
            }
            OP_MOD => x.checked_rem(y).unwrap_or(x),
            OP_OR => x | y,
            OP_AND => x & y,
            OP_XOR => x ^ y,
            OP_LSH => x << (y & 63),
            OP_RSH => x >> (y & 63),
            OP_ARSH => ((x as i64) >> (y & 63)) as u64,
            OP_MOV => y,
            OP_NEG => (x as i64).wrapping_neg() as u64,
            _ => 0,
        }
    } else {
        let (a, b) = (x as u32, y as u32);
        (match op {
            OP_ADD => a.wrapping_add(b),
            OP_SUB => a.wrapping_sub(b),
            OP_MUL => a.wrapping_mul(b),
            OP_DIV if signed => {
                if b == 0 {
                    0
                } else {
                    (a as i32).wrapping_div(b as i32) as u32
                }
            }
            OP_DIV => a.checked_div(b).unwrap_or(0),
            OP_MOD if signed => {
                if b == 0 {
                    a
                } else {
                    (a as i32).wrapping_rem(b as i32) as u32
                }
            }
            OP_MOD => a.checked_rem(b).unwrap_or(a),
            OP_OR => a | b,
            OP_AND => a & b,
            OP_XOR => a ^ b,
            OP_LSH => a << (b & 31),
            OP_RSH => a >> (b & 31),
            OP_ARSH => ((a as i32) >> (b & 31)) as u32,
            OP_MOV => b,
            OP_NEG => (a as i32).wrapping_neg() as u32,
            _ => 0,
        }) as u64
    }
}

/// BPF_END: byte swaps (ALU: to big- or little-endian; ALU64: always).
pub fn end(code: u8, x: u64, bits: i32) -> u64 {
    let swap = code & 7 == CLASS_ALU64 || code & SRC_X != 0;
    match (bits, swap) {
        (16, true) => (x as u16).swap_bytes() as u64,
        (32, true) => (x as u32).swap_bytes() as u64,
        (64, true) => x.swap_bytes(),
        (16, false) => x as u16 as u64,
        (32, false) => x as u32 as u64,
        _ => x,
    }
}

pub fn cond(op: u8, x: u64, y: u64, is32: bool) -> bool {
    let (x, y, sx, sy) = if is32 {
        (
            x as u32 as u64,
            y as u32 as u64,
            x as u32 as i32 as i64,
            y as u32 as i32 as i64,
        )
    } else {
        (x, y, x as i64, y as i64)
    };
    match op {
        OP_JEQ => x == y,
        OP_JNE => x != y,
        OP_JGT => x > y,
        OP_JGE => x >= y,
        OP_JLT => x < y,
        OP_JLE => x <= y,
        OP_JSET => x & y != 0,
        OP_JSGT => sx > sy,
        OP_JSGE => sx >= sy,
        OP_JSLT => sx < sy,
        OP_JSLE => sx <= sy,
        _ => false,
    }
}

unsafe fn load(p: u64, size: usize) -> u64 {
    let p = p as *const u8;
    unsafe {
        match size {
            1 => *p as u64,
            2 => (p as *const u16).read_unaligned() as u64,
            4 => (p as *const u32).read_unaligned() as u64,
            _ => (p as *const u64).read_unaligned(),
        }
    }
}

unsafe fn store(p: u64, size: usize, v: u64) {
    let p = p as *mut u8;
    unsafe {
        match size {
            1 => *p = v as u8,
            2 => (p as *mut u16).write_unaligned(v as u16),
            4 => (p as *mut u32).write_unaligned(v as u32),
            _ => (p as *mut u64).write_unaligned(v),
        }
    }
}

/// Serializes BPF_ATOMIC operations (values may be unaligned).
static ATOMIC: SpinLock<()> = SpinLock::new(());

fn size_of(code: u8) -> usize {
    match code & 0x18 {
        SIZE_B => 1,
        SIZE_H => 2,
        SIZE_W => 4,
        _ => 8,
    }
}

/// Run a verified program on a packet; its return value.
pub fn run(prog: &Prog, ctx: &mut SkbRun) -> u64 {
    map::RUNNING.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    let r = exec(prog, ctx);
    map::run_done();
    r
}

fn exec(prog: &Prog, ctx: &mut SkbRun) -> u64 {
    let insns = &prog.insns;
    let mut stack = vec![0u8; STACK];
    let base = stack.as_mut_ptr() as u64;
    let mut regs = [0u64; 11];
    regs[1] = ctx as *mut SkbRun as u64;
    regs[10] = base + 512;
    let mut calls: alloc::vec::Vec<(usize, [u64; 4])> = alloc::vec::Vec::new();
    let mut pc = 0usize;
    loop {
        let i = insns[pc];
        let (d, s) = (i.dst as usize, i.src as usize);
        let cls = i.code & 7;
        pc += 1;
        match cls {
            CLASS_ALU | CLASS_ALU64 => {
                let is64 = cls == CLASS_ALU64;
                let op = i.code & 0xf0;
                if op == OP_END {
                    regs[d] = end(i.code, regs[d], i.imm);
                    continue;
                }
                let mut y = if i.code & SRC_X != 0 {
                    regs[s]
                } else if is64 {
                    i.imm as i64 as u64
                } else {
                    i.imm as u32 as u64
                };
                if op == OP_MOV && i.off != 0 {
                    y = super::verifier::sext(y, (i.off / 8) as usize);
                    if !is64 {
                        y = y as u32 as u64;
                    }
                    regs[d] = y;
                    continue;
                }
                regs[d] = alu(op, regs[d], y, is64, i.off == 1, i.imm);
            }
            CLASS_LDX => {
                let size = size_of(i.code);
                let v = unsafe { load(regs[s].wrapping_add(i.off as i64 as u64), size) };
                regs[d] = if i.code & 0xe0 == MODE_MEMSX {
                    super::verifier::sext(v, size)
                } else {
                    v
                };
            }
            CLASS_ST => unsafe {
                store(
                    regs[d].wrapping_add(i.off as i64 as u64),
                    size_of(i.code),
                    i.imm as i64 as u64,
                )
            },
            CLASS_STX => {
                let size = size_of(i.code);
                let p = regs[d].wrapping_add(i.off as i64 as u64);
                if i.code & 0xe0 == MODE_ATOMIC {
                    let _g = ATOMIC.lock();
                    let old = unsafe { load(p, size) };
                    let v = regs[s];
                    let new = match i.imm & !ATOMIC_FETCH {
                        0x00 => old.wrapping_add(v),
                        0x40 => old | v,
                        0x50 => old & v,
                        0xa0 => old ^ v,
                        0xe0 => v,
                        _ => {
                            // CMPXCHG: r0 holds the expected value.
                            let want = if size == 4 {
                                regs[0] as u32 as u64
                            } else {
                                regs[0]
                            };
                            if old == want { v } else { old }
                        }
                    };
                    unsafe { store(p, size, new) };
                    if i.imm == ATOMIC_CMPXCHG {
                        regs[0] = old;
                    } else if i.imm & ATOMIC_FETCH != 0 {
                        regs[s] = old;
                    }
                } else {
                    unsafe { store(p, size, regs[s]) };
                }
            }
            CLASS_LD => {
                if i.code == LD_IMM64 {
                    regs[d] = prog.imm64[pc - 1];
                    pc += 1;
                    continue;
                }
                let mut off = i.imm;
                if i.code & 0xe0 == MODE_IND {
                    off = off.wrapping_add(regs[s] as u32 as i32);
                }
                let size = size_of(i.code);
                match ctx.pkt.load(off, size) {
                    Some(v) => regs[0] = v as u64,
                    // Out of the packet: the program ends, returning 0.
                    None => return 0,
                }
                for r in &mut regs[1..=5] {
                    *r = 0;
                }
            }
            _ => {
                let op = i.code & 0xf0;
                match op {
                    OP_JA => {
                        pc = if cls == CLASS_JMP32 {
                            (pc as i64 + i.imm as i64) as usize
                        } else {
                            (pc as i64 + i.off as i64) as usize
                        };
                    }
                    OP_EXIT => match calls.pop() {
                        None => return regs[0],
                        Some((ret, saved)) => {
                            regs[6..10].copy_from_slice(&saved);
                            regs[10] -= 512;
                            pc = ret;
                        }
                    },
                    OP_CALL => {
                        if i.src == PSEUDO_CALL {
                            let mut saved = [0u64; 4];
                            saved.copy_from_slice(&regs[6..10]);
                            calls.push((pc, saved));
                            regs[10] += 512;
                            pc = (pc as i64 + i.imm as i64) as usize;
                        } else {
                            regs[0] = helper(prog, ctx, i.imm, &regs);
                        }
                    }
                    _ => {
                        let y = if i.code & SRC_X != 0 {
                            regs[s]
                        } else {
                            i.imm as i64 as u64
                        };
                        if cond(op, regs[d], y, cls == CLASS_JMP32) {
                            pc = (pc as i64 + i.off as i64) as usize;
                        }
                    }
                }
            }
        }
    }
}

fn map_ref(p: u64) -> &'static Map {
    // The program holds a reference to every map it uses.
    unsafe { &*(p as *const Map) }
}

fn slice<'b>(p: u64, n: usize) -> &'b mut [u8] {
    unsafe { core::slice::from_raw_parts_mut(p as *mut u8, n) }
}

fn helper(_prog: &Prog, ctx: &mut SkbRun, id: i32, r: &[u64; 11]) -> u64 {
    match id {
        H_MAP_LOOKUP => {
            let m = map_ref(r[1]);
            m.prog_lookup(slice(r[2], m.key_size as usize))
        }
        H_MAP_UPDATE => {
            let m = map_ref(r[1]);
            let k = slice(r[2], m.key_size as usize).to_vec();
            let v = slice(r[3], m.value_size as usize).to_vec();
            match m.update(&k, &v, r[4]) {
                Ok(()) => 0,
                Err(e) => (-(e.0 as i64)) as u64,
            }
        }
        H_MAP_DELETE => {
            let m = map_ref(r[1]);
            m.prog_delete(slice(r[2], m.key_size as usize)) as u64
        }
        H_MAP_PUSH => {
            let m = map_ref(r[1]);
            let v = slice(r[2], m.value_size as usize).to_vec();
            match m.update(&[], &v, r[3]) {
                Ok(()) => 0,
                Err(e) => (-(e.0 as i64)) as u64,
            }
        }
        H_MAP_POP | H_MAP_PEEK => {
            let m = map_ref(r[1]);
            m.prog_take(slice(r[2], m.value_size as usize), id == H_MAP_POP) as u64
        }
        H_KTIME | H_KTIME_BOOT | H_KTIME_COARSE => crate::arch::time::monotonic_ns(),
        H_KTIME_TAI => crate::arch::time::realtime_ns(),
        H_JIFFIES64 => crate::arch::time::monotonic_ns() / 1_000_000,
        H_TRACE_PRINTK => {
            let f = slice(r[1], r[2] as usize);
            let n = f.iter().position(|&c| c == 0).unwrap_or(f.len());
            n as u64
        }
        H_PRANDOM => crate::dev::random_u64() as u32 as u64,
        H_SMP_ID => crate::smp::cpu_id() as u64,
        H_NUMA_ID => 0,
        H_SKB_LOAD_BYTES | H_SKB_LOAD_BYTES_REL => {
            let to = slice(r[3], r[4] as usize);
            let src = if id == H_SKB_LOAD_BYTES {
                Some(ctx.pkt.data)
            } else {
                match r[5] {
                    1 => Some(ctx.pkt.net),
                    0 => None,
                    _ => {
                        to.fill(0);
                        return EINVAL as u64;
                    }
                }
            };
            let off = r[2] as u32 as usize;
            match src.and_then(|b| b.get(off..off.checked_add(to.len())?)) {
                Some(b) if r[2] as u32 <= 0xffff => {
                    to.copy_from_slice(b);
                    0
                }
                _ => {
                    to.fill(0);
                    EFAULT as u64
                }
            }
        }
        H_SOCKET_COOKIE => ctx.cookie,
        H_SOCKET_UID => ctx.uid as u64,
        _ => 0,
    }
}
