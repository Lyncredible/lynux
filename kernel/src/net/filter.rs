//! Classic BPF socket filters (SO_ATTACH_FILTER, socket(7), filter.txt):
//! validated as Linux bpf_check_classic, run on each packet queued to the
//! socket. 0 drops it; otherwise it is trimmed to the returned length (not
//! below the protocol's cap).
use crate::errno::*;
use crate::sync::SpinLock;
use crate::uaccess;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

const BPF_MAXINSNS: usize = 4096;
const MEMWORDS: u32 = 16;

pub const SO_ATTACH_FILTER: i32 = 26;
pub const SO_DETACH_FILTER: i32 = 27;
pub const SO_LOCK_FILTER: i32 = 44;
pub const SO_ATTACH_BPF: i32 = 50;
pub const SO_ATTACH_REUSEPORT_CBPF: i32 = 51;
pub const SO_ATTACH_REUSEPORT_EBPF: i32 = 52;
pub const SKF_AD_OFF: i32 = -0x1000;
const SKF_NET_OFF: i32 = -0x100000;
const SKF_LL_OFF: i32 = -0x200000;

// Ancillary loads (SKF_AD_OFF + n).
const AD_PROTOCOL: u32 = 0;
const AD_PKTTYPE: u32 = 4;
const AD_IFINDEX: u32 = 8;
const AD_NLATTR: u32 = 12;
const AD_NLATTR_NEST: u32 = 16;
const AD_MARK: u32 = 20;
const AD_QUEUE: u32 = 24;
const AD_HATYPE: u32 = 28;
const AD_RXHASH: u32 = 32;
const AD_CPU: u32 = 36;
const AD_ALU_XOR_X: u32 = 40;
const AD_VLAN_TAG: u32 = 44;
const AD_VLAN_TAG_PRESENT: u32 = 48;
const AD_PAY_OFFSET: u32 = 52;
const AD_RANDOM: u32 = 56;
const AD_VLAN_TPID: u32 = 60;

#[derive(Clone, Copy)]
pub struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

// Classes, sizes, modes, sources.
const LD: u16 = 0x00;
const LDX: u16 = 0x01;
const ST: u16 = 0x02;
const STX: u16 = 0x03;
const ALU: u16 = 0x04;
const JMP: u16 = 0x05;
const RET: u16 = 0x06;
const MISC: u16 = 0x07;
const W: u16 = 0x00;
const H: u16 = 0x08;
const B: u16 = 0x10;
const IMM: u16 = 0x00;
const ABS: u16 = 0x20;
const IND: u16 = 0x40;
const MEM: u16 = 0x60;
const LEN: u16 = 0x80;
const MSH: u16 = 0xa0;
const X: u16 = 0x08;
const A: u16 = 0x10;

fn ancillary(k: u32) -> bool {
    let off = k.wrapping_sub(SKF_AD_OFF as u32);
    off <= AD_VLAN_TPID && off.is_multiple_of(4)
}

/// Linux bpf_check_classic.
fn check(prog: &[Insn]) -> KResult<()> {
    let n = prog.len();
    for (pc, i) in prog.iter().enumerate() {
        let c = i.code;
        let alu_ops = [0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x90, 0xa0];
        let ok = match c {
            _ if c == LD | W | ABS || c == LD | H | ABS || c == LD | B | ABS => {
                if i.k >= SKF_AD_OFF as u32 && !ancillary(i.k) {
                    return Err(EINVAL);
                }
                true
            }
            _ if c == LD | W | IND || c == LD | H | IND || c == LD | B | IND => true,
            _ if c == LD | W | LEN || c == LDX | W | LEN || c == LDX | B | MSH => true,
            _ if c == LD | IMM || c == LDX | IMM => true,
            _ if c == LD | MEM || c == LDX | MEM || c == ST || c == STX => {
                if i.k >= MEMWORDS {
                    return Err(EINVAL);
                }
                true
            }
            _ if c & 0x07 == ALU && alu_ops.contains(&(c & 0xf0)) && c & !0xf8 == ALU => {
                let op = c & 0xf0;
                if c & X == 0 {
                    if (op == 0x30 || op == 0x90) && i.k == 0 {
                        return Err(EINVAL);
                    }
                    if (op == 0x60 || op == 0x70) && i.k >= 32 {
                        return Err(EINVAL);
                    }
                }
                true
            }
            _ if c == ALU | 0x80 => true, // NEG
            _ if c == MISC || c == MISC | 0x80 => true,
            _ if c == RET || c == RET | A => true,
            _ if c == JMP => {
                if i.k >= (n - pc - 1) as u32 {
                    return Err(EINVAL);
                }
                true
            }
            _ if c & 0x07 == JMP
                && [0x10, 0x20, 0x30, 0x40].contains(&(c & 0xf0))
                && c & !0xf8 == JMP =>
            {
                if pc + i.jt as usize + 1 >= n || pc + i.jf as usize + 1 >= n {
                    return Err(EINVAL);
                }
                true
            }
            _ => false,
        };
        if !ok {
            return Err(EINVAL);
        }
    }
    if !matches!(prog[n - 1].code, c if c == RET || c == RET | A) {
        return Err(EINVAL);
    }
    check_mem(prog)
}

/// Scratch cells are stored before they are loaded on every path (Linux
/// check_load_and_stores).
fn check_mem(prog: &[Insn]) -> KResult<()> {
    let n = prog.len();
    let mut masks = alloc::vec![0xffffu16; n];
    let mut valid = 0u16;
    for pc in 0..n {
        let i = prog[pc];
        valid &= masks[pc];
        match i.code {
            c if c == ST || c == STX => valid |= 1 << i.k,
            c if c == LD | MEM || c == LDX | MEM => {
                if valid & (1 << i.k) == 0 {
                    return Err(EINVAL);
                }
            }
            c if c == JMP => {
                masks[pc + 1 + i.k as usize] &= valid;
                valid = 0xffff;
            }
            c if c & 0x07 == JMP => {
                masks[pc + 1 + i.jt as usize] &= valid;
                masks[pc + 1 + i.jf as usize] &= valid;
                valid = 0xffff;
            }
            _ => {}
        }
    }
    Ok(())
}

/// What a filter sees of a packet.
pub struct Packet<'a> {
    /// From the start of the data the protocol hands the filter (the UDP
    /// header, the netlink message, the unix datagram).
    pub data: &'a [u8],
    /// The network header (SKF_NET_OFF), when there is one.
    pub net: &'a [u8],
    /// skb->protocol (ETH_P_*), host order.
    pub protocol: u16,
    /// Receiving device (ifindex, ARPHRD type), when there is one.
    pub dev: Option<(u32, u16)>,
}

impl<'a> Packet<'a> {
    pub fn plain(data: &'a [u8]) -> Self {
        Packet {
            data,
            net: &[],
            protocol: 0,
            dev: None,
        }
    }

    pub(crate) fn load(&self, off: i32, size: usize) -> Option<u32> {
        let (buf, o) = if off >= 0 {
            (self.data, off as usize)
        } else if off >= SKF_NET_OFF {
            (self.net, (off - SKF_NET_OFF) as usize)
        } else if off >= SKF_LL_OFF {
            (&[][..], 0)
        } else {
            return None;
        };
        let b = buf.get(o..o.checked_add(size)?)?;
        Some(b.iter().fold(0u32, |a, &x| a << 8 | x as u32))
    }

    /// The offset of the attribute of type `ty` among the netlink
    /// attributes from `off` (Linux __nla_find), or 0.
    fn nlattr(&self, off: u32, ty: u32, nest: bool) -> u32 {
        let d = self.data;
        let mut o = off as usize;
        let end = if nest {
            // A is the offset of a nested attribute: search its payload.
            let Some(h) = d.get(o..o + 4) else {
                return 0;
            };
            let len = u16::from_le_bytes([h[0], h[1]]) as usize;
            if len < 4 || o + len > d.len() {
                return 0;
            }
            let e = o + len;
            o += 4;
            e
        } else {
            d.len()
        };
        while o + 4 <= end {
            let len = u16::from_le_bytes([d[o], d[o + 1]]) as usize;
            let t = u16::from_le_bytes([d[o + 2], d[o + 3]]) as u32 & 0x3fff;
            if len < 4 || o + len > end {
                return 0;
            }
            if t == ty {
                return o as u32;
            }
            o += len.next_multiple_of(4);
        }
        0
    }
}

fn run(prog: &[Insn], p: &Packet) -> u32 {
    let (mut a, mut x) = (0u32, 0u32);
    let mut m = [0u32; MEMWORDS as usize];
    let mut pc = 0;
    let len = p.data.len() as u32;
    loop {
        let i = prog[pc];
        pc += 1;
        let c = i.code;
        match c & 0x07 {
            LD | LDX => {
                let v = match c & 0xe0 {
                    IMM => i.k,
                    MEM => m[i.k as usize],
                    LEN => len,
                    ABS | IND if c & 0x07 == LD => {
                        let size = match c & 0x18 {
                            W => 4,
                            H => 2,
                            _ => 1,
                        };
                        let k = i.k as i32;
                        if c & 0xe0 == ABS && ancillary(i.k) {
                            match (i.k as i32 - SKF_AD_OFF) as u32 {
                                AD_PROTOCOL => p.protocol as u32,
                                AD_PKTTYPE | AD_MARK | AD_QUEUE | AD_VLAN_TAG
                                | AD_VLAN_TAG_PRESENT | AD_VLAN_TPID | AD_RXHASH => 0,
                                AD_IFINDEX => match p.dev {
                                    Some((ix, _)) => ix,
                                    None => return 0,
                                },
                                AD_HATYPE => match p.dev {
                                    Some((_, t)) => t as u32,
                                    None => return 0,
                                },
                                AD_NLATTR => p.nlattr(a, x, false),
                                AD_NLATTR_NEST => p.nlattr(a, x, true),
                                AD_CPU => crate::smp::cpu_id(),
                                AD_ALU_XOR_X => a ^ x,
                                AD_PAY_OFFSET => 0,
                                AD_RANDOM => crate::dev::random_u64() as u32,
                                _ => return 0,
                            }
                        } else {
                            let off = if c & 0xe0 == IND {
                                (x as i32).wrapping_add(k)
                            } else {
                                k
                            };
                            match p.load(off, size) {
                                Some(v) => v,
                                None => return 0,
                            }
                        }
                    }
                    MSH => match p.load(i.k as i32, 1) {
                        Some(v) => 4 * (v & 0xf),
                        None => return 0,
                    },
                    _ => return 0,
                };
                if c & 0x07 == LD {
                    a = v;
                } else {
                    x = v;
                }
            }
            ST => m[i.k as usize] = a,
            STX => m[i.k as usize] = x,
            ALU => {
                let s = if c & X != 0 { x } else { i.k };
                a = match c & 0xf0 {
                    0x00 => a.wrapping_add(s),
                    0x10 => a.wrapping_sub(s),
                    0x20 => a.wrapping_mul(s),
                    0x30 => match a.checked_div(s) {
                        Some(v) => v,
                        None => return 0,
                    },
                    0x90 => match a.checked_rem(s) {
                        Some(v) => v,
                        None => return 0,
                    },
                    0x40 => a | s,
                    0x50 => a & s,
                    0x60 => a.wrapping_shl(s),
                    0x70 => a.wrapping_shr(s),
                    0xa0 => a ^ s,
                    _ => a.wrapping_neg(),
                };
            }
            JMP => {
                if c == JMP {
                    pc += i.k as usize;
                    continue;
                }
                let s = if c & X != 0 { x } else { i.k };
                let t = match c & 0xf0 {
                    0x10 => a == s,
                    0x20 => a > s,
                    0x30 => a >= s,
                    _ => a & s != 0,
                };
                pc += if t { i.jt } else { i.jf } as usize;
            }
            RET => return if c & 0x18 == A { a } else { i.k },
            _ => {
                if c & 0x80 != 0 {
                    a = x;
                } else {
                    x = a;
                }
            }
        }
    }
}

/// A checked classic program of `n` instructions at user address `ptr`.
fn load(n: usize, ptr: u64) -> KResult<Vec<Insn>> {
    let raw = uaccess::read_vec(ptr, n * 8)?;
    let prog: Vec<Insn> = raw
        .chunks(8)
        .map(|b| Insn {
            code: u16::from_le_bytes([b[0], b[1]]),
            jt: b[2],
            jf: b[3],
            k: u32::from_le_bytes(b[4..8].try_into().unwrap()),
        })
        .collect();
    check(&prog)?;
    Ok(prog)
}

/// A classic program from a user struct sock_fprog (PACKET_FANOUT_DATA).
pub fn load_fprog(val: &[u8]) -> KResult<Arc<Vec<Insn>>> {
    if val.len() != 16 {
        return Err(EINVAL);
    }
    let n = u16::from_le_bytes([val[0], val[1]]) as usize;
    let ptr = u64::from_le_bytes(val[8..16].try_into().unwrap());
    if ptr == 0 || n == 0 || n > BPF_MAXINSNS {
        return Err(EINVAL);
    }
    load(n, ptr).map(Arc::new)
}

/// Run a classic program on `p`.
pub fn run_prog(prog: &[Insn], p: &Packet) -> u32 {
    run(prog, p)
}

/// A socket's filter state.
#[derive(Default)]
pub struct SockFilter {
    prog: SpinLock<Option<Arc<Vec<Insn>>>>,
    /// An eBPF socket filter (SO_ATTACH_BPF), instead of `prog`.
    ebpf: SpinLock<Option<Arc<crate::bpf::prog::Prog>>>,
    locked: AtomicBool,
}

impl SockFilter {
    /// The length to keep of `p` (at least `cap`), or None to drop it.
    pub fn accept(&self, p: &Packet, cap: usize) -> Option<usize> {
        if let Some(e) = self.ebpf.lock().clone() {
            let pkt = Packet {
                data: p.data,
                net: p.net,
                protocol: p.protocol,
                dev: p.dev,
            };
            let ifindex = p.dev.map_or(0, |d| d.0);
            // No socket in the packet's context: the overflow uid.
            let mut ctx = crate::bpf::interp::SkbRun::new(pkt, 0, ifindex, 0, 65534);
            let k = e.run(&mut ctx) as u32 as usize;
            if k == 0 {
                return None;
            }
            return Some(k.max(cap).min(p.data.len()));
        }
        let Some(prog) = self.prog.lock().clone() else {
            return Some(p.data.len());
        };
        let k = run(&prog, p) as usize;
        if k == 0 {
            return None;
        }
        Some(k.max(cap).min(p.data.len()))
    }

    /// An accepted connection's: the listener's as it is now.
    pub fn copy(&self) -> SockFilter {
        SockFilter {
            prog: SpinLock::new(self.prog.lock().clone()),
            ebpf: SpinLock::new(self.ebpf.lock().clone()),
            locked: self.locked().into(),
        }
    }

    /// For a TCP connection: the filter gets the header and payload, and
    /// can't trim the header.
    pub fn for_tcp(self: &Arc<Self>) -> smoltcp::socket::tcp::Filter {
        let me = self.clone();
        smoltcp::socket::tcp::Filter(Arc::new(move |ip, seg| {
            if !me.active() {
                return Some(usize::MAX);
            }
            let header = (seg[12] >> 4) as usize * 4;
            let (net, protocol) =
                super::socket::ip_header(ip.src_addr(), ip.dst_addr(), 6, seg.len());
            let p = Packet {
                data: seg,
                net: &net,
                protocol,
                dev: Some(dev_for(ip.src_addr(), ip.dst_addr())),
            };
            me.accept(&p, header).map(|k| k - header)
        }))
    }

    /// SO_LOCK_FILTER is set.
    pub fn locked(&self) -> bool {
        self.locked.load(Ordering::SeqCst)
    }

    /// Whether a filter is attached.
    pub fn active(&self) -> bool {
        self.prog.lock().is_some() || self.ebpf.lock().is_some()
    }

    /// The SOL_SOCKET filter options, or None for other options.
    pub fn setsockopt(&self, name: i32, val: &[u8]) -> Option<KResult<()>> {
        if !matches!(
            name,
            SO_ATTACH_FILTER
                | SO_DETACH_FILTER
                | SO_LOCK_FILTER
                | SO_ATTACH_BPF
                | SO_ATTACH_REUSEPORT_CBPF
                | SO_ATTACH_REUSEPORT_EBPF
        ) {
            return None;
        }
        Some(self.set(name, val))
    }

    fn set(&self, name: i32, val: &[u8]) -> KResult<()> {
        if val.len() < 4 {
            return Err(EINVAL);
        }
        let iv = i32::from_le_bytes(val[..4].try_into().unwrap());
        match name {
            SO_ATTACH_FILTER | SO_ATTACH_REUSEPORT_CBPF => {
                // struct sock_fprog { u16 len; struct sock_filter *filter; }
                if val.len() != 16 {
                    return Err(EINVAL);
                }
                let n = u16::from_le_bytes([val[0], val[1]]) as usize;
                let ptr = u64::from_le_bytes(val[8..16].try_into().unwrap());
                if self.locked.load(Ordering::SeqCst) {
                    return Err(EPERM);
                }
                if ptr == 0 || n == 0 || n > BPF_MAXINSNS {
                    return Err(EINVAL);
                }
                let prog = load(n, ptr)?;
                if name == SO_ATTACH_FILTER {
                    *self.prog.lock() = Some(Arc::new(prog));
                    *self.ebpf.lock() = None;
                }
                // Reuseport groups (one socket per port here): accepted.
                Ok(())
            }
            // An eBPF program fd: bpf(2) isn't available, so no fd is one.
            SO_ATTACH_BPF | SO_ATTACH_REUSEPORT_EBPF => {
                if val.len() != 4 {
                    return Err(EINVAL);
                }
                if self.locked.load(Ordering::SeqCst) {
                    return Err(EPERM);
                }
                let p = crate::bpf::prog::prog_of(iv)?;
                if p.ty != crate::bpf::prog::SOCKET_FILTER {
                    return Err(EINVAL);
                }
                if name == SO_ATTACH_BPF {
                    *self.ebpf.lock() = Some(p);
                    *self.prog.lock() = None;
                }
                Ok(())
            }
            SO_DETACH_FILTER => {
                if self.locked.load(Ordering::SeqCst) {
                    return Err(EPERM);
                }
                let classic = self.prog.lock().take().is_some();
                let ebpf = self.ebpf.lock().take().is_some();
                if classic || ebpf { Ok(()) } else { Err(ENOENT) }
            }
            _ => {
                // SO_LOCK_FILTER
                if self.locked.load(Ordering::SeqCst) && iv == 0 {
                    return Err(EPERM);
                }
                self.locked.store(iv != 0, Ordering::SeqCst);
                Ok(())
            }
        }
    }

    /// getsockopt(SO_GET_FILTER / SO_LOCK_FILTER) given the caller's
    /// optlen: the bytes and the optlen to report back.
    pub fn getsockopt(&self, name: i32, len: u32) -> Option<KResult<(Vec<u8>, u32)>> {
        match name {
            SO_ATTACH_FILTER => {
                // An eBPF program has no classic form to dump.
                if self.ebpf.lock().is_some() {
                    return Some(Err(EACCES));
                }
                let p = self.prog.lock().clone();
                let Some(p) = p else {
                    return Some(Ok((Vec::new(), 0)));
                };
                // Counted in instructions: 0 asks for the count.
                let n = p.len() as u32;
                if len == 0 {
                    return Some(Ok((Vec::new(), n)));
                }
                if len < n {
                    return Some(Err(EINVAL));
                }
                let mut v = Vec::with_capacity(p.len() * 8);
                for i in p.iter() {
                    v.extend_from_slice(&i.code.to_le_bytes());
                    v.push(i.jt);
                    v.push(i.jf);
                    v.extend_from_slice(&i.k.to_le_bytes());
                }
                Some(Ok((v, n)))
            }
            SO_LOCK_FILTER => {
                let v = self.locked.load(Ordering::SeqCst) as i32;
                Some(Ok((v.to_le_bytes().to_vec(), 4.min(len))))
            }
            _ => None,
        }
    }
}

pub fn is_loopback(a: smoltcp::wire::IpAddress) -> bool {
    match a {
        smoltcp::wire::IpAddress::Ipv4(a) => a.is_loopback(),
        smoltcp::wire::IpAddress::Ipv6(a) => a.is_loopback(),
    }
}

/// The receiving device Linux would report for a packet from `src` to
/// `dst`: loopback (ifindex 1, ARPHRD_LOOPBACK), also for what a host sends
/// itself, or the NIC (2, ARPHRD_ETHER).
pub fn dev_for(src: smoltcp::wire::IpAddress, dst: smoltcp::wire::IpAddress) -> (u32, u16) {
    if is_loopback(src) || is_loopback(dst) || src == dst {
        (1, 772)
    } else {
        (2, 1)
    }
}
