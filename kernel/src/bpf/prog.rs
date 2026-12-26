//! BPF programs: BPF_PROG_LOAD (socket filters), object info, IDs,
//! fdinfo, BPF_PROG_TEST_RUN.
use super::Attr;
use super::insn::*;
use super::interp::{self, SkbRun};
use super::map::{Map, MapNode};
use super::verifier::{self, Env};
use crate::errno::*;
use crate::fd::File;
use crate::fs::{Node, Stat};
use crate::net::filter::Packet;
use crate::sync::SpinLock;
use crate::syscall::fs as sfs;
use crate::uaccess;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const SOCKET_FILTER: u32 = 1;
const COMPLEXITY_LIMIT_INSNS: u32 = 1_000_000;
const PAGE: usize = 4096;
/// sizeof(struct bpf_prog_info).
const INFO_SIZE: usize = 232;

pub struct Prog {
    pub ty: u32,
    pub insns: Vec<Insn>,
    /// LD_IMM64 values by instruction index (map addresses resolved).
    pub imm64: Vec<u64>,
    pub maps: Vec<Arc<Map>>,
    pub name: [u8; 16],
    pub id: u32,
    pub tag: [u8; 8],
    pub gpl: bool,
    load_time: u64,
    uid: u32,
    verified: u32,
    run_cnt: AtomicU64,
    run_ns: AtomicU64,
}

static NEXT_ID: AtomicU32 = AtomicU32::new(1);
static PROGS: SpinLock<BTreeMap<u32, Weak<Prog>>> = SpinLock::new(BTreeMap::new());
static COOKIE: AtomicU64 = AtomicU64::new(1);

impl Drop for Prog {
    fn drop(&mut self) {
        PROGS.lock().remove(&self.id);
    }
}

impl Prog {
    /// Run on a packet, counting runs.
    pub fn run(&self, ctx: &mut SkbRun) -> u64 {
        let t = crate::arch::time::monotonic_ns();
        let r = interp::run(self, ctx);
        self.run_cnt.fetch_add(1, Ordering::Relaxed);
        self.run_ns
            .fetch_add(crate::arch::time::monotonic_ns() - t, Ordering::Relaxed);
        r
    }

    /// The instructions as bpf_prog_get_info_by_fd dumps them: map
    /// references as map IDs.
    fn xlated(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.insns.len() * 8);
        let mut pc = 0;
        while pc < self.insns.len() {
            let mut i = self.insns[pc];
            if i.code == LD_IMM64 && (i.src == PSEUDO_MAP_FD || i.src == PSEUDO_MAP_VALUE) {
                let m = self.maps.iter().find(|m| {
                    let p = Arc::as_ptr(m) as u64;
                    if i.src == PSEUDO_MAP_FD {
                        self.imm64[pc] == p
                    } else {
                        m.array_base().is_some_and(|b| {
                            let b = b as u64;
                            self.imm64[pc] >= b && self.imm64[pc] < b + m.value_size as u64
                        })
                    }
                });
                i.imm = m.map_or(0, |m| m.id as i32);
            }
            out.extend_from_slice(&i.bytes());
            pc += 1;
        }
        out
    }

    fn info(&self, len: usize, ptr: u64) -> KResult<[u8; INFO_SIZE]> {
        let mut b = [0u8; INFO_SIZE];
        // The caller's arrays: map IDs and the instructions.
        let user: Vec<u8> = uaccess::read_vec(ptr, len.min(INFO_SIZE))?;
        let u32_at = |o: usize| {
            user.get(o..o + 4)
                .map_or(0, |s| u32::from_le_bytes(s.try_into().unwrap()))
        };
        let u64_at = |o: usize| {
            user.get(o..o + 8)
                .map_or(0, |s| u64::from_le_bytes(s.try_into().unwrap()))
        };
        let put32 = |b: &mut [u8; INFO_SIZE], o: usize, v: u32| {
            b[o..o + 4].copy_from_slice(&v.to_le_bytes())
        };
        let put64 = |b: &mut [u8; INFO_SIZE], o: usize, v: u64| {
            b[o..o + 8].copy_from_slice(&v.to_le_bytes())
        };
        put32(&mut b, 0, self.ty);
        put32(&mut b, 4, self.id);
        b[8..16].copy_from_slice(&self.tag);
        let x = self.xlated();
        let want = u32_at(20) as usize;
        let dst = u64_at(32);
        if want > 0 && dst != 0 {
            uaccess::write_bytes(dst, &x[..want.min(x.len())])?;
            put64(&mut b, 32, dst);
        }
        put32(&mut b, 20, x.len() as u32);
        put64(&mut b, 40, self.load_time);
        put32(&mut b, 48, self.uid);
        let ids: Vec<u8> = self.maps.iter().flat_map(|m| m.id.to_le_bytes()).collect();
        let nwant = u32_at(52) as usize;
        let idp = u64_at(56);
        if nwant > 0 && idp != 0 {
            uaccess::write_bytes(idp, &ids[..(nwant * 4).min(ids.len())])?;
            put64(&mut b, 56, idp);
        }
        put32(&mut b, 52, self.maps.len() as u32);
        b[64..80].copy_from_slice(&self.name);
        put32(&mut b, 84, self.gpl as u32);
        put64(&mut b, 192, self.run_ns.load(Ordering::Relaxed));
        put64(&mut b, 200, self.run_cnt.load(Ordering::Relaxed));
        put32(&mut b, 216, self.verified);
        Ok(b)
    }
}

pub struct ProgNode {
    pub prog: Arc<Prog>,
    ino: u64,
}

impl Node for ProgNode {
    fn stat(&self) -> Stat {
        Stat {
            dev: 10,
            ino: self.ino,
            mode: 0o600,
            nlink: 1,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn can_poll(&self) -> bool {
        false
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, _buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn fdinfo(&self) -> String {
        let p = &self.prog;
        let tag: String = p.tag.iter().map(|b| alloc::format!("{:02x}", b)).collect();
        alloc::format!(
            "prog_type:\t{}\nprog_jited:\t0\nprog_tag:\t{}\nmemlock:\t{}\nprog_id:\t{}\nrun_time_ns:\t{}\nrun_cnt:\t{}\nrecursion_misses:\t0\nverified_insns:\t{}\n",
            p.ty,
            tag,
            (p.insns.len() * 8).next_multiple_of(PAGE),
            p.id,
            p.run_ns.load(Ordering::Relaxed),
            p.run_cnt.load(Ordering::Relaxed),
            p.verified,
        )
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// The program behind `fd`: EBADF, or EINVAL when it isn't one.
pub fn prog_of(fd: i32) -> KResult<Arc<Prog>> {
    let f = sfs::file(fd)?;
    f.node
        .as_any()
        .downcast_ref::<ProgNode>()
        .map(|n| n.prog.clone())
        .ok_or(EINVAL)
}

fn install(p: Arc<Prog>) -> KResult<u64> {
    let node = Arc::new(ProgNode {
        prog: p,
        ino: crate::fs::procfs_ino(),
    });
    sfs::install_fd(
        File::new(node, crate::fd::O_RDWR, "anon_inode:bpf-prog".into()),
        true,
    )
}

/// license_is_gpl_compatible.
fn gpl_compatible(l: &[u8]) -> bool {
    matches!(
        l,
        b"GPL"
            | b"GPL v2"
            | b"GPL and additional rights"
            | b"Dual BSD/GPL"
            | b"Dual MIT/GPL"
            | b"Dual MPL/GPL"
    )
}

/// The verifier log: what fits of it (the tail, unless BPF_LOG_FIXED),
/// and whether it was cut.
fn write_log(a: &Attr, uattr: u64, log: &str) -> KResult<bool> {
    let (level, size, buf) = (a.u32(24), a.u32(28) as usize, a.u64(32));
    if level == 0 || buf == 0 || size == 0 {
        return Ok(false);
    }
    let b = log.as_bytes();
    let room = size - 1;
    let part = if b.len() <= room {
        b
    } else if level & 8 != 0 {
        &b[..room]
    } else {
        &b[b.len() - room..]
    };
    uaccess::write_bytes(buf, part)?;
    uaccess::write::<u8>(buf + part.len() as u64, 0)?;
    uaccess::write::<u32>(uattr + 140, (b.len() + 1) as u32)?;
    Ok(b.len() > room)
}

pub fn load(a: &Attr, uattr: u64) -> KResult<u64> {
    a.check(152)?;
    let (ty, cnt) = (a.u32(0), a.u32(4));
    // prog_flags: none supported for socket filters.
    if a.u32(44) != 0 {
        return Err(EINVAL);
    }
    if cnt == 0 || cnt > COMPLEXITY_LIMIT_INSNS {
        return Err(E2BIG);
    }
    let raw = uaccess::read_vec(a.u64(8), cnt as usize * 8)?;
    let insns: Vec<Insn> = raw.chunks(8).map(Insn::parse).collect();
    // An unreadable license is EFAULT; an overlong one (truncated on
    // Linux) can't be GPL-compatible.
    let license = match uaccess::read_cstr(a.u64(16), 128) {
        Err(EFAULT) => return Err(EFAULT),
        r => r.unwrap_or_default(),
    };
    let gpl = gpl_compatible(license.as_bytes());
    let mut name = [0u8; 16];
    name.copy_from_slice(&a.0[48..64]);
    if !super::map::name_ok(&name) {
        return Err(EINVAL);
    }
    if ty != SOCKET_FILTER {
        return Err(EINVAL);
    }
    let (level, size, buf) = (a.u32(24), a.u32(28), a.u64(32));
    if level > 15
        || (level != 0 && (buf == 0 || size == 0))
        || (level == 0 && (buf != 0 || size != 0))
        || size > u32::MAX >> 2
    {
        return Err(EINVAL);
    }
    // Maps named by LD_IMM64 (by fd).
    let mut maps: Vec<Arc<Map>> = Vec::new();
    let mut ld_maps = BTreeMap::new();
    let mut pc = 0;
    while pc < insns.len() {
        let i = insns[pc];
        if i.code == LD_IMM64 && pc + 1 < insns.len() {
            match i.src {
                0 => {}
                PSEUDO_MAP_FD | PSEUDO_MAP_VALUE => {
                    let f = sfs::file(i.imm)?;
                    let m = f
                        .node
                        .as_any()
                        .downcast_ref::<MapNode>()
                        .ok_or(EINVAL)?
                        .map
                        .clone();
                    if i.src == PSEUDO_MAP_VALUE
                        && (m.ty != super::map::ARRAY || insns[pc + 1].imm as u32 >= m.value_size)
                    {
                        return Err(EINVAL);
                    }
                    let idx = match maps.iter().position(|x| Arc::ptr_eq(x, &m)) {
                        Some(k) => k,
                        None => {
                            maps.push(m);
                            maps.len() - 1
                        }
                    };
                    ld_maps.insert(pc, idx);
                }
                _ => return Err(EINVAL),
            }
            pc += 2;
            continue;
        }
        pc += 1;
    }
    let env = Env {
        insns: &insns,
        ld_maps: &ld_maps,
        maps: &maps,
        gpl,
    };
    let verdict = match verifier::verify(&env) {
        Ok(v) => v,
        Err((e, log)) => {
            write_log(a, uattr, &log)?;
            return Err(e);
        }
    };
    let cut = write_log(a, uattr, &verdict.log)?;
    if cut {
        return Err(ENOSPC);
    }
    let mut imm64 = alloc::vec![0u64; insns.len()];
    for (pc, i) in insns.iter().enumerate() {
        if i.code != LD_IMM64 || pc + 1 >= insns.len() {
            continue;
        }
        imm64[pc] = match i.src {
            0 => ((insns[pc + 1].imm as u32 as u64) << 32) | i.imm as u32 as u64,
            PSEUDO_MAP_FD => Arc::as_ptr(&maps[ld_maps[&pc]]) as u64,
            _ => {
                let m = &maps[ld_maps[&pc]];
                m.array_base().unwrap() as u64 + insns[pc + 1].imm as u32 as u64
            }
        };
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let p = Arc::new(Prog {
        ty,
        tag: tag(&insns),
        insns,
        imm64,
        maps,
        name,
        id,
        gpl,
        load_time: crate::arch::time::monotonic_ns(),
        uid: crate::task::current().process.cred.lock().uid,
        verified: verdict.processed as u32,
        run_cnt: AtomicU64::new(0),
        run_ns: AtomicU64::new(0),
    });
    PROGS.lock().insert(id, Arc::downgrade(&p));
    install(p)
}

/// bpf_prog_calc_tag: SHA-256 of the instructions, map fds zeroed.
fn tag(insns: &[Insn]) -> [u8; 8] {
    let mut raw = Vec::with_capacity(insns.len() * 8);
    let mut was_ld_map = false;
    for i in insns {
        let mut i = *i;
        if !was_ld_map
            && i.code == LD_IMM64
            && (i.src == PSEUDO_MAP_FD || i.src == PSEUDO_MAP_VALUE)
        {
            was_ld_map = true;
            i.imm = 0;
        } else if was_ld_map && i.code == 0 && i.dst == 0 && i.src == 0 && i.off == 0 {
            was_ld_map = false;
            i.imm = 0;
        } else {
            was_ld_map = false;
        }
        raw.extend_from_slice(&i.bytes());
    }
    let d = super::sha256::digest(&raw);
    d[..8].try_into().unwrap()
}

pub fn obj_info(p: &Prog, len: usize, ptr: u64) -> KResult<Vec<u8>> {
    Ok(p.info(len, ptr)?.to_vec())
}

/// BPF_PROG_GET_NEXT_ID.
pub fn next_id(a: &Attr, uattr: u64) -> KResult<u64> {
    a.check(8)?;
    if !crate::task::cred::capable(crate::task::cred::CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    let start = a.u32(0);
    if start == u32::MAX {
        return Err(ENOENT);
    }
    let next = PROGS
        .lock()
        .range(start + 1..)
        .find(|(_, w)| w.strong_count() > 0)
        .map(|(id, _)| *id)
        .ok_or(ENOENT)?;
    uaccess::write::<u32>(uattr + 4, next)?;
    Ok(0)
}

/// BPF_PROG_GET_FD_BY_ID.
pub fn fd_by_id(a: &Attr) -> KResult<u64> {
    a.check(16)?;
    if !crate::task::cred::capable(crate::task::cred::CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    if a.u32(8) != 0 {
        return Err(EINVAL);
    }
    let p = PROGS
        .lock()
        .get(&a.u32(0))
        .and_then(|w| w.upgrade())
        .ok_or(ENOENT)?;
    install(p)
}

/// eth_type_trans on lo (zero device and broadcast addresses).
fn pkt_type(frame: &[u8]) -> u32 {
    if frame[0] & 1 != 0 {
        2 // PACKET_MULTICAST (lo's broadcast address is all zeros)
    } else if frame[..6] != [0; 6] {
        3 // PACKET_OTHERHOST
    } else {
        0
    }
}

/// BPF_PROG_TEST_RUN for socket filters: data_in is an Ethernet frame,
/// run on lo's skb (data from the network header).
pub fn test_run(a: &Attr, uattr: u64) -> KResult<u64> {
    a.check(76)?;
    let p = prog_of(a.u32(0) as i32)?;
    if a.u32(64) != 0 || a.u32(68) != 0 || a.u32(72) != 0 {
        return Err(EINVAL);
    }
    let size = a.u32(8) as usize;
    if size < 14 {
        return Err(EINVAL);
    }
    if size > PAGE - 64 - 320 {
        return Err(E2BIG);
    }
    let frame = uaccess::read_vec(a.u64(16), size)?;
    let ety = u16::from_be_bytes([frame[12], frame[13]]);
    let proto = if ety >= 0x600 { ety } else { 0x0004 };
    let pkt = Packet {
        data: &frame[14..],
        net: &frame[14..],
        protocol: proto,
        dev: Some((1, 772)),
    };
    let uid = crate::task::current().process.cred.lock().euid;
    let cookie = COOKIE.fetch_add(1, Ordering::Relaxed);
    let mut ctx = SkbRun::new(pkt, pkt_type(&frame), 1, cookie, uid);
    // ctx_in: cb, mark and priority may be set; other fields must be 0.
    let (cin, csize) = (a.u64(48), a.u32(40) as usize);
    if csize > 0 || cin != 0 {
        if cin == 0 || csize == 0 {
            return Err(EINVAL);
        }
        if csize > 192 {
            super::tail_zero_pub(cin, 192, csize)?;
        }
        let mut c = [0u8; 192];
        let n = csize.min(192);
        uaccess::read_bytes(cin, &mut c[..n])?;
        let ok = |o: usize| matches!(o, 8..12 | 32..36 | 48..68);
        if c.iter().enumerate().any(|(o, &b)| b != 0 && !ok(o)) {
            return Err(EINVAL);
        }
        ctx.skb[8..12].copy_from_slice(&c[8..12]);
        ctx.skb[32..36].copy_from_slice(&c[32..36]);
        ctx.skb[48..68].copy_from_slice(&c[48..68]);
    }
    let repeat = a.u32(32).max(1);
    let t = crate::arch::time::monotonic_ns();
    let mut ret = 0;
    for _ in 0..repeat {
        let mut c2 = SkbRun::new(
            Packet {
                data: ctx.pkt.data,
                net: ctx.pkt.net,
                protocol: ctx.pkt.protocol,
                dev: ctx.pkt.dev,
            },
            pkt_type(&frame),
            1,
            cookie,
            uid,
        );
        c2.skb = ctx.skb;
        ret = p.run(&mut c2);
        if repeat == 1 {
            ctx.skb = c2.skb;
        }
        // bpf_test_timer_continue: a signal ends a long run.
        if crate::task::current().signal_pending() {
            return Err(EINTR);
        }
    }
    let dur = (crate::arch::time::monotonic_ns() - t) / repeat as u64;
    uaccess::write::<u32>(uattr + 4, ret as u32)?;
    uaccess::write::<u32>(uattr + 36, dur.min(u32::MAX as u64) as u32)?;
    // data_out: the frame; ENOSPC when it doesn't fit.
    let (dout, dsize) = (a.u64(24), a.u32(12) as usize);
    let mut nospc = false;
    if dout != 0 {
        let n = if dsize == 0 { size } else { dsize.min(size) };
        nospc = dsize != 0 && dsize < size;
        uaccess::write_bytes(dout, &frame[..n])?;
    }
    uaccess::write::<u32>(uattr + 12, size as u32)?;
    let (cout, cosize) = (a.u64(56), a.u32(44) as usize);
    if cout != 0 && cosize > 0 {
        uaccess::write_bytes(cout, &ctx.skb[..cosize.min(192)])?;
        uaccess::write::<u32>(uattr + 44, cosize.min(192) as u32)?;
    }
    if nospc {
        return Err(ENOSPC);
    }
    Ok(0)
}
