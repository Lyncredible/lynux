//! The SOL_SOCKET options every socket has: checked and kept here as
//! Linux's sk_setsockopt and sk_getsockopt do. Those with an effect are
//! passed on to the socket's family.
use super::netlink::AF_NETLINK;
use super::socket::{AF_INET, AF_INET6, AF_UNIX, SocketOps, int_opt};
use super::timeout::Tstamp;
use crate::errno::*;
use crate::sync::SpinLock;
use crate::task::cred::{capable, ns_capable};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use smoltcp::iface::Device;

const DEBUG: i32 = 1;
pub const DONTROUTE: i32 = 5;
pub const BROADCAST: i32 = 6;
const REUSEADDR: i32 = 2;
const TYPE: i32 = 3;
const SNDBUF: i32 = 7;
pub(super) const RCVBUF: i32 = 8;
const KEEPALIVE: i32 = 9;
pub const PRIORITY: i32 = 12;
const LINGER: i32 = 13;
const BSDCOMPAT: i32 = 14;
const REUSEPORT: i32 = 15;
pub const PASSCRED: i32 = 16;
const PEERCRED: i32 = 17;
const RCVLOWAT: i32 = 18;
const SNDLOWAT: i32 = 19;
const BINDTODEVICE: i32 = 25;
const ATTACH_FILTER: i32 = 26;
const PEERNAME: i32 = 28;
const ACCEPTCONN: i32 = 30;
const SNDBUFFORCE: i32 = 32;
const RCVBUFFORCE: i32 = 33;
const PASSSEC: i32 = 34;
pub const MARK: i32 = 36;
const TIMESTAMPING_OLD: i32 = 37;
const PROTOCOL: i32 = 38;
const DOMAIN: i32 = 39;
const PEEK_OFF: i32 = 42;
const BUSY_POLL: i32 = 46;
const MAX_PACING_RATE: i32 = 47;
const BPF_EXTENSIONS: i32 = 48;
const INCOMING_CPU: i32 = 49;
const MEMINFO: i32 = 55;
const COOKIE: i32 = 57;
pub const PEERGROUPS: i32 = 59;
const ZEROCOPY: i32 = 60;
const TXTIME: i32 = 61;
pub const BINDTOIFINDEX: i32 = 62;
const TIMESTAMPING_NEW: i32 = 65;
const DETACH_REUSEPORT_BPF: i32 = 68;
use super::filter::{
    SO_ATTACH_REUSEPORT_CBPF as ATTACH_REUSEPORT_CBPF,
    SO_ATTACH_REUSEPORT_EBPF as ATTACH_REUSEPORT_EBPF,
};
const PREFER_BUSY_POLL: i32 = 69;
const BUSY_POLL_BUDGET: i32 = 70;
const NETNS_COOKIE: i32 = 71;
pub(super) const BUF_LOCK: i32 = 72;
const RESERVE_MEM: i32 = 73;
const TXREHASH: i32 = 74;
pub const RCVMARK: i32 = 75;
pub const PASSPIDFD: i32 = 76;
pub const PEERPIDFD: i32 = 77;
const DEVMEM_DONTNEED: i32 = 80;
pub const RCVPRIORITY: i32 = 82;
const PASSRIGHTS: i32 = 83;
pub const INQ: i32 = 84;

const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;

/// SOCK_MIN_SNDBUF and SOCK_MIN_RCVBUF.
const MIN_SNDBUF: i64 = 4608;
const MIN_RCVBUF: i64 = 2304;
/// net.core.{wmem,rmem}_{default,max}.
pub static WMEM_DEFAULT: AtomicI64 = AtomicI64::new(212992);
pub static RMEM_DEFAULT: AtomicI64 = AtomicI64::new(212992);
pub static WMEM_MAX: AtomicI64 = AtomicI64::new(4194304);
pub static RMEM_MAX: AtomicI64 = AtomicI64::new(4194304);
/// Linux's (int)(MAX_SCHEDULE_TIMEOUT / HZ), how an endless linger reads.
const LINGER_MAX: i32 = (i64::MAX / 1000) as i32;

/// The values set so far. SO_TIMESTAMPING's and SO_TXTIME's two ints are
/// kept as one number, as are SO_LINGER's.
#[derive(Clone, Default)]
pub struct Vals(BTreeMap<i32, i64>);

impl Vals {
    /// For a connection accepted: all but the priority.
    pub fn inherited(mut self) -> Vals {
        self.0.remove(&PRIORITY);
        self
    }
}

/// Linux rt_tos2priority: besteffort, bulk, interactive, or both bulk and
/// interactive.
pub fn tos_to_prio(tos: u8) -> u32 {
    [0, 2, 6, 4][(tos >> 3 & 3) as usize]
}

/// What raw and ping sockets put in the IP headers they make.
#[derive(Clone, Copy)]
pub struct Header {
    pub ttl: u8,
    pub tos: u8,
}

impl Default for Header {
    fn default() -> Header {
        Header { ttl: 64, tos: 0 }
    }
}

impl Header {
    /// IP_TTL and IP_TOS, or for IPv6 IPV6_UNICAST_HOPS and IPV6_TCLASS;
    /// None: another option.
    pub fn set(&mut self, v6: bool, level: i32, name: i32, v: &[u8]) -> Option<KResult<()>> {
        let x = match (v.first_chunk(), v.first()) {
            (Some(b), _) => Some(i32::from_le_bytes(*b)),
            (None, b) => (!v6).then(|| b.map_or(0, |b| *b as i32)),
        };
        let field = match (v6, level, name) {
            (false, 0, 2) | (true, 41, 16) => &mut self.ttl,
            (false, 0, 1) | (true, 41, 67) => &mut self.tos,
            _ => return None,
        };
        *field = match (x, v6, name) {
            (None, ..) => return Some(Err(EINVAL)),
            (Some(x), false, 1) => x as u8,
            (Some(-1), true, 67) => 0,
            (Some(-1), ..) => 64,
            (Some(0), false, _) => return Some(Err(EINVAL)),
            (Some(x @ 0..=255), ..) => x as u8,
            _ => return Some(Err(EINVAL)),
        };
        Some(Ok(()))
    }

    pub fn get(&self, v6: bool, level: i32, name: i32) -> Option<Vec<u8>> {
        match (v6, level, name) {
            (false, 0, 2) | (true, 41, 16) => Some(int_opt(self.ttl as i32)),
            (false, 0, 1) | (true, 41, 67) => Some(int_opt(self.tos as i32)),
            _ => None,
        }
    }
}

pub struct Opts {
    pub(super) vals: SpinLock<Vals>,
    /// IP, IPv6 and UDP options kept without effect: level, name (ipopts).
    kept: SpinLock<alloc::collections::BTreeMap<(i32, i32), Vec<u8>>>,
    cookie: AtomicU64,
    /// SO_SNDBUF and SO_RCVBUF it was made with, but TCP's.
    bufs: (i64, i64),
    /// The user and group (kernel ids): who made it, or was given it.
    owner: [AtomicU32; 2],
    /// BINDTOIFINDEX's value, for those that sort out what arrives.
    pub bound: Device,
}

impl Default for Opts {
    fn default() -> Opts {
        Opts {
            vals: Default::default(),
            kept: Default::default(),
            cookie: AtomicU64::new(0),
            bufs: (
                WMEM_DEFAULT.load(Ordering::Relaxed),
                RMEM_DEFAULT.load(Ordering::Relaxed),
            ),
            owner: match crate::task::has_current() {
                true => {
                    let c = crate::task::cred::current_cred().0;
                    [c.fsuid.into(), c.fsgid.into()]
                }
                false => Default::default(),
            },
            bound: Default::default(),
        }
    }
}

/// A socket cookie not yet given (sock_gen_cookie).
pub(super) fn new_cookie() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl Opts {
    /// SO_RCVBUF: as set, or the one it was made with (not for TCP).
    pub(super) fn rcvbuf(&self) -> usize {
        self.get(RCVBUF).unwrap_or(self.bufs.1).max(0) as usize
    }

    pub fn keep(&self, level: i32, name: i32, v: Vec<u8>) {
        self.kept.lock().insert((level, name), v);
    }
    pub fn kept(&self, level: i32, name: i32) -> Option<Vec<u8>> {
        self.kept.lock().get(&(level, name)).cloned()
    }
    pub fn forget(&self, level: i32, name: i32) {
        self.kept.lock().remove(&(level, name));
    }
    /// SO_PASSCRED, SO_PASSPIDFD, SO_INQ: off unless set.
    pub fn on(&self, name: i32) -> bool {
        self.get(name).unwrap_or(0) != 0
    }
    /// A connection starts with its unix listener's SO_PASS* options.
    pub fn take_scm(&self, listener: &Opts) {
        let from = listener.vals.lock();
        let all = [PASSCRED, PASSSEC, PASSPIDFD, PASSRIGHTS];
        let mut to = self.vals.lock();
        for (k, v) in all.iter().filter_map(|k| Some((k, from.0.get(k)?))) {
            to.0.insert(*k, *v);
        }
    }
    pub fn passes_rights(&self) -> bool {
        self.get(PASSRIGHTS) != Some(0)
    }
    /// SO_PEEK_OFF: where a peek starts, if set.
    pub fn peek_off(&self) -> Option<usize> {
        self.get(PEEK_OFF).filter(|&v| v >= 0).map(|v| v as usize)
    }
    /// `n` bytes were peeked at, or read (sk_peek_offset_fwd, _bwd).
    pub fn peeked(&self, n: usize) {
        self.move_peek(|v| v.saturating_add(n as i64).min(i32::MAX as i64));
    }
    pub fn consumed(&self, n: usize) {
        self.move_peek(|v| v.saturating_sub(n as i64).max(0));
    }
    fn move_peek(&self, f: impl FnOnce(i64) -> i64) {
        if let Some(v) = self.vals.lock().0.get_mut(&PEEK_OFF).filter(|v| **v >= 0) {
            *v = f(*v);
        }
    }
    pub fn owner(&self) -> (u32, u32) {
        let [u, g] = &self.owner;
        (u.load(Ordering::Relaxed), g.load(Ordering::Relaxed))
    }
    /// fchown.
    pub fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) {
        for (o, id) in self.owner.iter().zip([uid, gid]) {
            if let Some(id) = id {
                o.store(id, Ordering::Relaxed);
            }
        }
    }
    /// What routes of its packets depend on; the rest is up to the caller.
    pub fn flow(&self) -> super::rules::Flow {
        super::rules::Flow {
            iif: 1,
            mark: self.sent().mark,
            uid: self.owner().0,
            ..Default::default()
        }
    }
    /// SO_MARK and SO_PRIORITY.
    pub fn sent(&self) -> super::rxmeta::Sent {
        let v = |n| self.get(n).unwrap_or(0) as u32;
        super::rxmeta::Sent {
            mark: v(MARK),
            prio: v(PRIORITY),
            train: (0, 0),
            csum: super::rxmeta::Csum::Proto,
        }
    }
    /// IP_TOS became `tos`.
    pub fn tos_priority(&self, tos: u8) {
        self.put(PRIORITY, tos_to_prio(tos) as i64);
    }
    /// SO_TIMESTAMPING's control message for data that arrived at `ns`, if
    /// it asks for software receive times and to report them. The times:
    /// software, none, hardware (none).
    pub fn timestamping(&self, ns: u64, new: bool) -> Option<(i32, i32, Vec<u8>)> {
        const RX_SOFTWARE: i64 = 1 << 3;
        const SOFTWARE: i64 = 1 << 4;
        let f = self.get(TIMESTAMPING_OLD).unwrap_or(0);
        if f & RX_SOFTWARE == 0 || f & SOFTWARE == 0 {
            return None;
        }
        let mut v = (ns / 1_000_000_000).to_le_bytes().to_vec();
        v.extend_from_slice(&(ns % 1_000_000_000).to_le_bytes());
        v.resize(48, 0);
        let ty = if new {
            TIMESTAMPING_NEW
        } else {
            TIMESTAMPING_OLD
        };
        Some((1, ty, v))
    }
    pub fn get(&self, name: i32) -> Option<i64> {
        self.vals.lock().0.get(&name).copied()
    }
    /// What it may have on its way (sk_sndbuf), but TCP.
    pub fn sndbuf(&self) -> usize {
        self.get(SNDBUF).unwrap_or(self.bufs.0) as usize
    }
    pub fn put(&self, name: i32, v: i64) {
        let mut vals = self.vals.lock();
        vals.0.insert(name, v);
        if name == BINDTOIFINDEX {
            self.bound.0.store(v as u32, Ordering::Relaxed);
        }
    }
    /// Take over all of `new`.
    pub(super) fn set_all(&self, new: Vals) {
        let mut vals = self.vals.lock();
        let dev = new.0.get(&BINDTOIFINDEX).map_or(0, |v| *v as u32);
        self.bound.0.store(dev, Ordering::Relaxed);
        *vals = new;
    }
    /// SO_COOKIE: unique, given on first use.
    pub(super) fn cookie(&self) -> u64 {
        let c = self.cookie.load(Ordering::Relaxed);
        if c != 0 {
            return c;
        }
        let n = new_cookie();
        match self
            .cookie
            .compare_exchange(0, n, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => n,
            Err(c) => c,
        }
    }
}

/// What kind of socket it is.
#[derive(Clone, Copy)]
struct Kind {
    dom: u16,
    ty: i32,
    proto: i32,
}

impl Kind {
    fn of(s: &dyn SocketOps) -> Kind {
        let own = |n| {
            s.getsockopt(1, n)
                .ok()
                .and_then(|v| Some(i32::from_le_bytes(v.get(..4)?.try_into().ok()?)))
                .unwrap_or(0)
        };
        Kind {
            dom: own(DOMAIN) as u16,
            ty: own(TYPE),
            proto: own(PROTOCOL),
        }
    }
    fn inet(self) -> bool {
        self.dom == AF_INET || self.dom == AF_INET6
    }
    fn tcp(self) -> bool {
        self.inet() && self.ty == 1
    }
    fn udp(self) -> bool {
        self.inet() && self.ty == 2 && self.proto == 17
    }
    fn unix(self) -> bool {
        self.dom == AF_UNIX
    }
    /// SO_PASSCRED and SO_PASSSEC.
    fn may_scm(self) -> bool {
        self.unix() || self.dom == AF_NETLINK
    }
    fn default(self, name: i32, bufs: (i64, i64)) -> i64 {
        match name {
            REUSEADDR => (self.inet() && self.ty == 3) as i64,
            SNDBUF if self.tcp() => 16384,
            RCVBUF if self.tcp() => 131072,
            SNDBUF => bufs.0,
            RCVBUF => bufs.1,
            RCVLOWAT | SNDLOWAT | TXREHASH | PASSRIGHTS => 1,
            PEEK_OFF | INCOMING_CPU | MAX_PACING_RATE => -1,
            _ => 0,
        }
    }
    /// EOPNOTSUPP for an option that sockets of this kind don't have.
    fn has(self, name: i32) -> KResult<()> {
        let ok = match name {
            PASSCRED | PASSSEC => self.may_scm(),
            PASSPIDFD | PASSRIGHTS => self.unix(),
            PEEK_OFF => self.tcp() || self.udp() || self.unix(),
            TXREHASH => self.tcp(),
            _ => true,
        };
        if ok { Ok(()) } else { Err(EOPNOTSUPP) }
    }
}

/// SO_BINDTODEVICE's and SO_BINDTOIFINDEX's common end.
fn bind_to(s: &dyn SocketOps, o: &Opts, index: i32) -> KResult<()> {
    let bound = o.get(BINDTOIFINDEX).unwrap_or(0) != 0;
    if bound && !ns_capable(&s.netns().owner, CAP_NET_RAW) {
        return Err(EPERM);
    }
    if index < 0 {
        return Err(EINVAL);
    }
    o.put(BINDTOIFINDEX, index as i64);
    Ok(())
}

/// SO_TIMESTAMPING's flags that can't be combined, or not here.
fn check_timestamping(k: Kind, s: &dyn SocketOps, f: i32, old: i32) -> KResult<()> {
    const OPT_ID: i32 = 1 << 7;
    const OPT_TSONLY: i32 = 1 << 11;
    const OPT_STATS: i32 = 1 << 12;
    const BIND_PHC: i32 = 1 << 15;
    const OPT_ID_TCP: i32 = 1 << 16;
    const MASK: i32 = (1 << 19) - 1;
    if f & !MASK != 0 || f & OPT_ID_TCP != 0 && f & OPT_ID == 0 {
        return Err(EINVAL);
    }
    // TCP's counter needs a connection.
    if f & OPT_ID != 0 && old & OPT_ID == 0 && k.tcp() && s.peername().is_err() {
        return Err(EINVAL);
    }
    if f & OPT_STATS != 0 && f & OPT_TSONLY == 0 {
        return Err(EINVAL);
    }
    // No device has a hardware clock.
    if f & BIND_PHC != 0 {
        return Err(EOPNOTSUPP);
    }
    Ok(())
}

/// setsockopt at SOL_SOCKET; None: not one of those here. `v`: the value,
/// at least 4 bytes long except for SO_BINDTODEVICE.
pub fn set(s: &dyn SocketOps, name: i32, v: &[u8]) -> Option<KResult<()>> {
    let int = |i: usize| {
        v.get(i..i + 4)
            .map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap()))
    };
    let (x, k) = (int(0), Kind::of(s));
    let on = (x != 0) as i64;
    let ns = s.netns();
    // sockopt_ns_capable and, for what concerns the whole machine,
    // sockopt_capable.
    let admin = || ns_capable(&ns.owner, CAP_NET_ADMIN);
    let init_admin = || capable(CAP_NET_ADMIN);
    let o = &s.timeouts().opts;
    let keep = |v: i64| {
        o.put(name, v);
        Ok(())
    };
    // The family has the effect.
    let pass = |v: i64| {
        o.put(name, v);
        s.setsockopt(1, name, &int_opt(v as i32))
    };
    if let Err(e) = k.has(name) {
        return Some(Err(e));
    }
    Some(match name {
        BINDTODEVICE => {
            let n = &v[..v.len().min(15)];
            let n = &n[..n.iter().position(|&b| b == 0).unwrap_or(n.len())];
            let index = if n.is_empty() {
                Some(0)
            } else {
                let l = ns.links.lock();
                l.iter()
                    .find(|l| l.name.as_bytes() == n)
                    .map(|l| l.index as i32)
            };
            index.ok_or(ENODEV).and_then(|i| bind_to(s, o, i))
        }
        BINDTOIFINDEX => bind_to(s, o, x),
        DEBUG if x != 0 && !init_admin() => Err(EACCES),
        // SO_OOBINLINE, SO_NO_CHECK,
        // SO_PASSSEC, SO_RXQ_OVFL, SO_WIFI_STATUS, SO_NOFCS,
        // SO_SELECT_ERR_QUEUE, SO_RCVMARK, SO_RCVPRIORITY.
        DEBUG | DONTROUTE | BROADCAST | 10 | 11 | PASSSEC | 40 | 41 | 43 | 45 | RCVMARK
        | PASSPIDFD | RCVPRIORITY | PASSRIGHTS => keep(on),
        REUSEPORT if x != 0 && !k.inet() => Err(EOPNOTSUPP),
        REUSEADDR | KEEPALIVE | REUSEPORT | PASSCRED => pass(on),
        SNDBUF | RCVBUF | SNDBUFFORCE | RCVBUFFORCE => {
            let force = matches!(name, SNDBUFFORCE | RCVBUFFORCE);
            if force && !init_admin() {
                return Some(Err(EPERM));
            }
            let (name, min, lock, max) = if matches!(name, SNDBUF | SNDBUFFORCE) {
                (SNDBUF, MIN_SNDBUF, 1, &WMEM_MAX)
            } else {
                (RCVBUF, MIN_RCVBUF, 2, &RMEM_MAX)
            };
            // Negative ones are huge, or with FORCE nothing.
            let n = if force {
                x.max(0) as i64
            } else {
                (x as u32 as i64).min(max.load(Ordering::Relaxed))
            };
            o.put(name, (n.min(i32::MAX as i64 / 2) * 2).max(min));
            o.put(BUF_LOCK, o.get(BUF_LOCK).unwrap_or(0) | lock);
            // Doubled there too.
            s.setsockopt(1, name, &int_opt(n as i32))
        }
        PRIORITY if !(0..=6).contains(&x) && !admin() && !ns_capable(&ns.owner, CAP_NET_RAW) => {
            Err(EPERM)
        }
        MARK if !admin() && !ns_capable(&ns.owner, CAP_NET_RAW) => Err(EPERM),
        PRIORITY | MARK | PEEK_OFF | INCOMING_CPU => keep(x as i64),
        LINGER => {
            if v.len() < 8 {
                return Some(Err(EINVAL));
            }
            // Turned off it keeps the old time.
            let secs = match int(4) {
                _ if x == 0 => o.get(LINGER).unwrap_or(0) as i32,
                n if n < 0 => LINGER_MAX,
                n => n,
            };
            o.put(LINGER, on << 32 | secs as u32 as i64);
            let mut b = int_opt(on as i32);
            b.extend(if secs == LINGER_MAX { i32::MAX } else { secs }.to_le_bytes());
            s.setsockopt(1, LINGER, &b)
        }
        BSDCOMPAT => Ok(()),
        RCVLOWAT => {
            let r = s.setsockopt(1, name, &int_opt(x));
            // TCP's has a limit of its own.
            let n = match s.getsockopt(1, name) {
                Ok(b) if k.tcp() => i32::from_le_bytes(b[..4].try_into().unwrap()),
                _ if x < 0 => i32::MAX,
                _ => x,
            };
            o.put(name, n.max(1) as i64);
            r
        }
        // SO_TIMESTAMPING also with a clock's number, for BIND_PHC.
        TIMESTAMPING_OLD | TIMESTAMPING_NEW => {
            let old = o.get(TIMESTAMPING_OLD).unwrap_or(0) as i32;
            if let Err(e) = check_timestamping(k, s, x, old) {
                return Some(Err(e));
            }
            s.timeouts().tstamp.set_new(name == TIMESTAMPING_NEW);
            o.put(TIMESTAMPING_OLD, x as i64);
            Ok(())
        }
        // Unprivileged users may not filter TCP's segments.
        ATTACH_FILTER if k.tcp() && !admin() => Err(EPERM),
        BUSY_POLL if x < 0 => Err(EINVAL),
        BUSY_POLL => keep(x as i64),
        MAX_PACING_RATE => keep(if v.len() == 8 {
            i64::from_le_bytes(v.try_into().unwrap())
        } else if x == -1 {
            -1
        } else {
            x as u32 as i64
        }),
        ZEROCOPY if !k.tcp() && !k.udp() => Err(EOPNOTSUPP),
        ZEROCOPY if !(0..=1).contains(&x) => Err(EINVAL),
        ZEROCOPY => keep(on),
        TXTIME => {
            // struct sock_txtime {clockid, flags}: CLOCK_REALTIME,
            // CLOCK_MONOTONIC or CLOCK_TAI; deadline mode, report errors.
            let f = int(4);
            if v.len() != 8 || f & !3 != 0 {
                Err(EINVAL)
            } else if x != 1 && !admin() {
                Err(EPERM)
            } else if !matches!(x, 0 | 1 | 11) {
                Err(EINVAL)
            } else {
                keep((f as i64) << 32 | x as i64)
            }
        }
        ATTACH_REUSEPORT_CBPF | ATTACH_REUSEPORT_EBPF | DETACH_REUSEPORT_BPF => (s.filter())
            .map_or(Ok(None), |f| f.steer(name, v))
            .and_then(|p| s.steer(p)),
        PREFER_BUSY_POLL if x != 0 && !init_admin() => Err(EPERM),
        PREFER_BUSY_POLL => keep(on),
        BUSY_POLL_BUDGET => {
            if x as i64 > o.get(name).unwrap_or(0) && !init_admin() {
                Err(EPERM)
            } else if !(0..=65535).contains(&x) {
                Err(EINVAL)
            } else {
                keep(x as i64)
            }
        }
        BUF_LOCK if x & !3 != 0 => Err(EINVAL),
        BUF_LOCK => keep(x as i64),
        // Needs memory accounting, which there isn't.
        RESERVE_MEM => Err(if x < 0 || x == i32::MAX {
            EINVAL
        } else {
            EOPNOTSUPP
        }),
        TXREHASH if !(-1..=1).contains(&x) => Err(EINVAL),
        TXREHASH => keep((x != 0) as i64),
        DEVMEM_DONTNEED => Err(if k.tcp() { EINVAL } else { EBADF }),
        INQ if !k.unix() || k.ty != 1 => Err(ENOPROTOOPT),
        INQ if !(0..=1).contains(&x) => Err(EINVAL),
        INQ => keep(on),
        _ => return None,
    })
}

/// getsockopt at SOL_SOCKET with room for `len` bytes; None: not one of
/// those here.
pub fn get(s: &dyn SocketOps, name: i32, len: usize) -> Option<KResult<Vec<u8>>> {
    let k = Kind::of(s);
    let o = &s.timeouts().opts;
    let val = |n| o.get(n).unwrap_or(k.default(n, o.bufs));
    if let Err(e) = k.has(name) {
        return Some(Err(e));
    }
    Some(Ok(match name {
        // The family's own.
        TYPE | 4 | PROTOCOL | DOMAIN => return None,
        PASSCRED | ACCEPTCONN if k.inet() && k.ty != 3 || k.unix() => return None,
        PEERCRED if k.unix() => return None,
        INCOMING_CPU if k.tcp() && o.get(name).is_none() => return None,
        PEERCRED => {
            let mut v = int_opt(0);
            v.extend([0xff; 8]);
            v
        }
        ACCEPTCONN => int_opt(0),
        LINGER => {
            let l = val(LINGER);
            let mut v = int_opt((l >> 32) as i32);
            v.extend((l as i32).to_le_bytes());
            v
        }
        BINDTODEVICE => {
            let i = val(BINDTOIFINDEX);
            if i == 0 {
                return Some(Ok(Vec::new()));
            }
            if len < 16 {
                return Some(Err(EINVAL));
            }
            let ns = s.netns();
            let l = ns.links.lock();
            let Some(l) = l.iter().find(|l| l.index as i64 == i) else {
                return Some(Err(ENODEV));
            };
            let mut v = l.name.as_bytes().to_vec();
            v.push(0);
            v
        }
        PEERNAME => {
            let Ok(a) = s.peername() else {
                return Some(Err(ENOTCONN));
            };
            let a = a.to_bytes();
            if a.len() < len {
                return Some(Err(EINVAL));
            }
            a
        }
        // TIMESTAMPING_NEW only shows what it set itself.
        TIMESTAMPING_OLD | TIMESTAMPING_NEW => {
            let there = name == TIMESTAMPING_OLD || s.timeouts().tstamp.is_new();
            let mut v = int_opt(if there {
                val(TIMESTAMPING_OLD) as i32
            } else {
                0
            });
            v.extend([0; 4]);
            v
        }
        MAX_PACING_RATE => {
            let r = val(name) as u64;
            if len >= 8 {
                r.to_le_bytes().to_vec()
            } else {
                (r.min(u32::MAX as u64) as u32).to_le_bytes().to_vec()
            }
        }
        BPF_EXTENSIONS => int_opt(64),
        MEMINFO => {
            let mut v = Vec::new();
            let (rmem, drops) = s.meminfo().unwrap_or((0, 0));
            for n in [
                rmem as i64,
                val(RCVBUF),
                0,
                val(SNDBUF),
                0,
                0,
                0,
                0,
                drops as i64,
            ] {
                v.extend((n as u32).to_le_bytes());
            }
            v
        }
        COOKIE if len < 8 => return Some(Err(EINVAL)),
        COOKIE => o.cookie().to_le_bytes().to_vec(),
        NETNS_COOKIE if len != 8 => return Some(Err(EINVAL)),
        NETNS_COOKIE => (s.netns().id + 1).to_le_bytes().to_vec(),
        TXTIME => val(name).to_le_bytes().to_vec(),
        _ if Tstamp::is_option(1, name) || matches!(name, 20 | 21 | 66 | 67) => return None,
        _ => int_opt(val(name) as i32),
    }))
}
