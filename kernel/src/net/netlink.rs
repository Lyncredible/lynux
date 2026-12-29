//! Netlink sockets: NETLINK_ROUTE in the socket's network namespace. Link,
//! address and route dumps and lookups; links up/down and MTU, addresses
//! added and removed, the default route set (rtnetlink(7)).
use super::DATA_READY;
use super::addr::{self, Addr};
use super::fib::Found;
use super::nlcheck::{self, Fail, Filter, says};
use super::rtnotify::Cause;
use super::rules::Flow;
use super::socket::{Ancillary, MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, SockAddr, SocketOps};
use super::socket::{int_opt, wait};
use super::{IFF_LOOPBACK, Link, NetNs, inroute};
use super::{fib, fib6};
use crate::epoll::PollHead;
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use alloc::collections::{BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};
use smoltcp::wire::{IpAddress, IpCidr, Ipv4Cidr};

pub const AF_NETLINK: u16 = 16;
const NETLINK_ROUTE: u32 = 0;
const NETLINK_SOCK_DIAG: u32 = 4;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;
const NLM_F_ECHO: u16 = 8;
/// In answers: a dump of only what was asked for; an ack without the
/// request's body, and one with attributes.
const NLM_F_DUMP_FILTERED: u16 = 0x20;
const NLM_F_CAPPED: u16 = 0x100;
const NLM_F_ACK_TLVS: u16 = 0x200;
/// Of a RTM_DEL*: all that match.
const NLM_F_BULK: u16 = 0x200;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_EXCL: u16 = 0x200;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
pub(super) const RTM_NEWADDR: u16 = 20;
pub(super) const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_GETNEIGH: u16 = 30;
const RTM_NEWRULE: u16 = 32;
const RTM_GETNEIGHTBL: u16 = 66;
const RTM_SETNEIGHTBL: u16 = 67;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;

const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_QDISC: u16 = 6;
const IFLA_STATS: u16 = 7;
const IFLA_TXQLEN: u16 = 13;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKMODE: u16 = 17;
const IFLA_STATS64: u16 = 23;
const IFLA_GROUP: u16 = 27;
const IFLA_PROMISCUITY: u16 = 30;
const IFLA_ALLMULTI: u16 = 61;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;
const IFA_CACHEINFO: u16 = 6;
const IFA_FLAGS: u16 = 8;
const IFA_RT_PRIORITY: u16 = 9;
const IFA_PROTO: u16 = 11;
/// Secondary, deprecated, permanent: not for the caller to say.
const IFA_F_WORKED_OUT: u32 = 0xa1;
/// Those IPv6 takes: no DAD, optimistic, home address, managing temporary
/// ones, no prefix route, joining multicast groups.
const IFA_F_SETTABLE6: u32 = 0x712;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;

const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_UID: u16 = 25;
const RTA_IIF: u16 = 3;
const RTA_MARK: u16 = 16;
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;
const RTA_FLOWLABEL: u16 = 31;
pub(super) const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PREFSRC: u16 = 7;
pub(super) const RTA_TABLE: u16 = 15;
const RT_TABLE_MAIN: u32 = 254;
const RT_TABLE_LOCAL: u32 = 255;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_CACHEINFO: u16 = 12;
pub(super) const RTA_METRICS: u16 = 8;
const RTA_PREF: u16 = 20;
const RTA_EXPIRES: u16 = 23;
const RTNH_F_ONLINK: u32 = 4;
const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
const RTM_F_FIB_MATCH: u32 = 0x2000;
const RTPROT_KERNEL: u8 = 2;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_BROADCAST: u8 = 3;
pub(super) const RTM_F_CLONED: u32 = 0x200;

const IFF_LOWER_UP: u32 = 0x10000;
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;
/// Replies are packed into datagrams of at most this size (Linux uses a page).
const DGRAM_MAX: usize = 4096;
/// Queued reply bytes beyond which requests fail with ENOBUFS.
const RCVBUF: usize = 212992;

/// Port ids in use: (namespace, protocol, port id).
static PORTS: SpinLock<BTreeSet<(u64, u32, u32)>> = SpinLock::new(BTreeSet::new());

/// How many netlink sockets namespace `net_id` has, bound or not.
pub fn count(net_id: u64) -> usize {
    // Dropped once the list is free: the last reference may be among them.
    let all: Vec<Arc<NetlinkSocket>> = SOCKS.lock().iter().filter_map(|w| w.upgrade()).collect();
    let n = all.iter().filter(|s| s.ns.id == net_id).count();
    drop(all);
    n
}

const SOL_NETLINK: i32 = 270;
const NETLINK_ADD_MEMBERSHIP: i32 = 1;
const NETLINK_DROP_MEMBERSHIP: i32 = 2;
const NETLINK_PKTINFO: i32 = 3;
const NETLINK_BROADCAST_ERROR: i32 = 4;
const NETLINK_NO_ENOBUFS: i32 = 5;
const NETLINK_LISTEN_ALL_NSID: i32 = 8;
const NETLINK_LIST_MEMBERSHIPS: i32 = 9;
const NETLINK_CAP_ACK: i32 = 10;
const NETLINK_EXT_ACK: i32 = 11;
const NETLINK_GET_STRICT_CHK: i32 = 12;
/// The options that are on or off: PKTINFO, BROADCAST_ERROR, NO_ENOBUFS,
/// LISTEN_ALL_NSID, CAP_ACK, EXT_ACK and GET_STRICT_CHK.
const NETLINK_FLAGS: [i32; 7] = [3, 4, 5, 8, 10, 11, 12];
/// The last rtnetlink multicast group (RTNLGRP_IPV6_ACADDR).
const RTNLGRP_MAX: u32 = 39;
/// The groups that need CAP_NET_ADMIN: RTNLGRP_IPV4_MROUTE_R and IPV6's.
const RTNLGRP_ADMIN: u64 = 1 << 29 | 1 << 30;
/// sock_diag's groups: SKNLGRP_INET_TCP_DESTROY to SKNLGRP_INET6_UDP_DESTROY,
/// as netlink_kernel_create counts them, never fewer than 32.
const SKNLGRP_MAX: u32 = 32;

/// Give `d` to each bound socket of namespace `net_id` in `group`
/// (netlink_broadcast). One without room for it is told so instead. As on
/// Linux, one without a port id gets nothing. The rtnetlink socket with port
/// id `echo` gets it whatever its groups (nlmsg_notify).
pub(super) fn publish(net_id: u64, group: u32, d: &[u8], echo: Option<u32>) {
    deliver(net_id, NETLINK_ROUTE, group, d, echo);
}

/// To NETLINK_SOCK_DIAG's `group` (SKNLGRP_*).
pub(super) fn publish_diag(net_id: u64, group: u32, d: &[u8]) {
    deliver(net_id, NETLINK_SOCK_DIAG, group, d, None);
}

fn deliver(net_id: u64, proto: u32, group: u32, d: &[u8], echo: Option<u32>) {
    let socks: Vec<_> = (SOCKS.lock().iter())
        .filter_map(|w| w.upgrade())
        .filter(|s| s.ns.id == net_id && s.proto == proto)
        .collect();
    for s in socks {
        let (heard, group) = {
            let i = s.inner.lock();
            if echo == Some(i.pid) {
                (true, 0)
            } else {
                (i.pid != 0 && i.groups & 1 << (group - 1) != 0, group)
            }
        };
        if !heard {
            continue;
        }
        let Some(k) = (s.filter).accept(&super::filter::Packet::plain(d), 1) else {
            continue;
        };
        let d = d[..k.min(d.len())].to_vec();
        let mut i = s.inner.lock();
        if i.congested || i.queued + i.reserved + d.len() > RCVBUF {
            // netlink_overrun
            if i.opts & 1 << NETLINK_NO_ENOBUFS == 0 && !i.congested {
                i.congested = true;
                i.overrun = true;
                s.head.tell(crate::fs::POLLERR);
            }
        } else {
            i.queued += d.len();
            i.rx.push_back((d, group));
            s.head.tell(DATA_READY);
        }
    }
}

/// Whether a socket of the namespace is in sock_diag's `group`.
pub(super) fn diag_heard(net_id: u64, group: u32) -> bool {
    // Dropped once the list is free: the last reference may be among them.
    let socks: Vec<_> = SOCKS.lock().iter().filter_map(|w| w.upgrade()).collect();
    socks.iter().any(|s| {
        s.ns.id == net_id && s.proto == NETLINK_SOCK_DIAG && {
            let i = s.inner.lock();
            i.pid != 0 && i.groups & 1 << (group - 1) != 0
        }
    })
}

/// Whether a socket of the namespace is in rtnetlink's `group`.
pub(super) fn is_heard(net_id: u64, group: u32) -> bool {
    // Dropped once the list is free: the last reference may be among them.
    let socks: Vec<_> = SOCKS.lock().iter().filter_map(|w| w.upgrade()).collect();
    socks.iter().any(|s| {
        s.ns.id == net_id
            && s.proto == NETLINK_ROUTE
            && s.inner.lock().groups & 1 << (group - 1) != 0
    })
}

/// Every netlink socket, for /proc/net/netlink.
static SOCKS: SpinLock<Vec<alloc::sync::Weak<NetlinkSocket>>> = SpinLock::new(Vec::new());

/// What netlink_diag reports of a socket.
pub struct Diag {
    pub ty: u8,
    pub proto: u8,
    pub state: u8,
    pub pid: u32,
    pub dst_group: u32,
    pub ino: u64,
    pub groups: u64,
    /// The group set exists: a GROUPS attribute.
    pub group_set: bool,
    /// NDIAG_FLAG_*.
    pub flags: u32,
}

/// The netlink sockets of namespace `net_id`, with what netlink_diag says
/// of each.
pub fn diag_socks(net_id: u64) -> Vec<(Arc<NetlinkSocket>, Diag)> {
    // Dropped once the list is free: the last reference may be among them.
    let all: Vec<Arc<NetlinkSocket>> = SOCKS.lock().iter().filter_map(|w| w.upgrade()).collect();
    let mut v = Vec::new();
    for s in all {
        if s.ns.id != net_id {
            continue;
        }
        let d = {
            let i = s.inner.lock();
            let on = |o: i32| (i.opts & 1 << o != 0) as u32;
            Diag {
                ty: s.ty as u8,
                proto: s.proto as u8,
                state: i.state,
                pid: i.pid,
                dst_group: i.dst_group,
                ino: s.ino,
                groups: i.groups,
                group_set: i.group_set,
                flags: (i.dumping != 0 || !i.later.is_empty()) as u32
                    | on(NETLINK_PKTINFO) << 1
                    | on(NETLINK_BROADCAST_ERROR) << 2
                    | on(NETLINK_NO_ENOBUFS) << 3
                    | on(NETLINK_LISTEN_ALL_NSID) << 4
                    | on(NETLINK_CAP_ACK) << 5,
            }
        };
        v.push((s, d));
    }
    v
}

/// The kernel's own socket of each protocol in a namespace, as netlink_diag
/// lists it: (protocol, inode, cookie), given on first use.
pub fn kernel_socks(net_id: u64) -> [(u8, u64, u64); 2] {
    static KERNEL: SpinLock<alloc::collections::BTreeMap<(u64, u32), (u64, u64)>> =
        SpinLock::new(alloc::collections::BTreeMap::new());
    let mut k = KERNEL.lock();
    [NETLINK_ROUTE, NETLINK_SOCK_DIAG].map(|p| {
        let (ino, cookie) = *k
            .entry((net_id, p))
            .or_insert_with(|| (crate::fs::procfs_ino(), super::sockopt::new_cookie()));
        (p as u8, ino, cookie)
    })
}

/// /proc/net/netlink as Linux's netlink_seq_show: the kernel's rtnetlink
/// socket, then the namespace's bound sockets by protocol and port id.
/// Socket addresses print as 0 (Linux hashes them).
pub fn proc_net(net_id: u64) -> alloc::string::String {
    use core::fmt::Write;
    let mut out = alloc::string::String::from(
        "sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n",
    );
    let mut rows = alloc::vec![(NETLINK_ROUTE, 0u32, 0u32, 0usize, 0u64)];
    for s in SOCKS.lock().iter().filter_map(|w| w.upgrade()) {
        let i = s.inner.lock();
        if s.ns.id == net_id && i.pid != 0 {
            rows.push((s.proto, i.pid, i.groups as u32, i.queued, s.ino));
        }
    }
    rows.sort_by_key(|r| (r.0, r.4 != 0, r.1));
    for (proto, pid, groups, rmem, ino) in rows {
        let _ = writeln!(
            out,
            "{:016x} {proto:<3} {pid:<10} {groups:08x} {rmem:<8} {:<8} {:<5} {:<8} {:<8} {ino:<8}",
            0, 0, 0, 2, 0
        );
    }
    out
}

/// A datagram of `len` bytes charged to a netlink socket's receive buffer
/// before it is sent (netlink_attachskb), as mq_notify's SIGEV_THREAD
/// cookie is from registration on. Sending moves the charge to the queued
/// datagram; dropping it unsent releases the charge.
pub struct Charged {
    sock: Arc<dyn Node>,
    len: usize,
    sent: bool,
}

impl Charged {
    /// netlink_attachskb: charge `len` bytes to `sock` (a netlink socket),
    /// waiting while its receive buffer is over the limit.
    pub fn new(sock: Arc<dyn Node>, len: usize) -> KResult<Charged> {
        let nl = sock
            .as_any()
            .downcast_ref::<NetlinkSocket>()
            .ok_or(EINVAL)?;
        wait(None, || {
            let mut i = nl.inner.lock();
            if i.queued + i.reserved > RCVBUF {
                return None;
            }
            i.reserved += len;
            Some(Ok(()))
        })?;
        Ok(Charged {
            sock,
            len,
            sent: false,
        })
    }

    fn nl(&self) -> &NetlinkSocket {
        self.sock.as_any().downcast_ref::<NetlinkSocket>().unwrap()
    }

    /// netlink_sendskb: queue `d` (`len` bytes) as one datagram, past the
    /// socket filter, on the charge already made.
    pub fn send(mut self, d: Vec<u8>) {
        {
            let mut i = self.nl().inner.lock();
            i.reserved -= self.len;
            i.queued += d.len();
            i.rx.push_back((d, 0));
        }
        self.nl().head.tell(DATA_READY);
        self.sent = true;
        super::wake();
    }
}

impl Drop for Charged {
    fn drop(&mut self) {
        if !self.sent {
            self.nl().inner.lock().reserved -= self.len;
            super::wake();
        }
    }
}

struct Inner {
    pid: u32,
    /// Multicast groups: bit n - 1 for group n.
    groups: u64,
    /// The group set exists (netlink_realloc_groups ran): what
    /// NETLINK_LIST_MEMBERSHIPS lists.
    group_set: bool,
    /// Datagrams, with the group each was for (0: none).
    rx: VecDeque<(Vec<u8>, u32)>,
    /// The rest of a dump, a datagram queued at its start and one more on
    /// each receive that leaves room (netlink_dump): a dump never fails for
    /// want of it, and until it is all queued another is EBUSY.
    later: VecDeque<Vec<u8>>,
    /// Notifications were lost: the next receive says ENOBUFS.
    overrun: bool,
    /// Since then the queue hasn't been empty; no more are taken.
    congested: bool,
    /// NETLINK_PKTINFO and other options that are on, by number.
    opts: u32,
    queued: usize,
    /// Bytes charged to datagrams not yet queued (mq_notify cookies).
    reserved: usize,
    /// sk_state: TCP_CLOSE (7) until a connect, then NETLINK_CONNECTED (1),
    /// or NETLINK_UNCONNECTED (0) once disconnected with AF_UNSPEC.
    state: u8,
    /// The group sends go to (ffs of the connected address's groups).
    dst_group: u32,
    /// sock_diag requests of this socket being answered: with `later`,
    /// netlink_diag's CB_RUNNING.
    dumping: u32,
}

impl Inner {
    /// Queue the next datagram of a dump: at its start, or on a receive
    /// that leaves the buffer at most half full (netlink_recvmsg). Whether
    /// one was.
    fn refill(&mut self) -> bool {
        if !self.rx.is_empty() && self.queued + self.reserved > RCVBUF / 2 {
            return false;
        }
        let Some(d) = self.later.pop_front() else {
            return false;
        };
        self.queued += d.len();
        self.rx.push_back((d, 0));
        true
    }
}

pub struct NetlinkSocket {
    /// Counted in /proc/slabinfo's sock_inode_cache.
    _live: super::SockLive,
    timeouts: super::timeout::Timeouts,
    ty: u32,
    proto: u32,
    ns: Arc<NetNs>,
    ino: u64,
    inner: SpinLock<Inner>,
    head: PollHead,
    filter: super::filter::SockFilter,
}

impl NetlinkSocket {
    pub fn new(ty: u32, proto: u32) -> KResult<Arc<NetlinkSocket>> {
        if ty != 2 && ty != 3 {
            return Err(ESOCKTNOSUPPORT);
        }
        if proto != NETLINK_ROUTE && proto != NETLINK_SOCK_DIAG {
            return Err(EPROTONOSUPPORT);
        }
        let s = Arc::new(NetlinkSocket {
            _live: super::SockLive::new(),
            timeouts: Default::default(),
            ty,
            proto,
            ns: super::current(),
            ino: crate::fs::procfs_ino(),
            inner: SpinLock::new(Inner {
                pid: 0,
                groups: 0,
                group_set: false,
                rx: VecDeque::new(),
                later: VecDeque::new(),
                state: 7,
                dst_group: 0,
                dumping: 0,
                overrun: false,
                congested: false,
                opts: 0,
                queued: 0,
                reserved: 0,
            }),
            head: PollHead::new(),
            filter: Default::default(),
        });
        let mut all = SOCKS.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&s));
        Ok(s)
    }

    /// Anyone may join its groups (NL_CFG_F_NONROOT_RECV): rtnetlink's and
    /// sock_diag's.
    fn nonroot_recv(&self) -> bool {
        matches!(self.proto, NETLINK_ROUTE | NETLINK_SOCK_DIAG)
    }

    /// The family's multicast groups (netlink_kernel_cfg.groups).
    fn ngroups(&self) -> u32 {
        match self.proto {
            NETLINK_ROUTE => RTNLGRP_MAX,
            _ => SKNLGRP_MAX,
        }
    }

    /// Claim port id `want`, or (0) the process id if free, else a negative one.
    fn bind_pid(&self, i: &mut Inner, want: u32) -> KResult<()> {
        if i.pid != 0 {
            return if want == 0 || want == i.pid {
                Ok(())
            } else {
                Err(EINVAL)
            };
        }
        let mut ports = PORTS.lock();
        let key = |p| (self.ns.id, self.proto, p);
        let pid = if want != 0 {
            if ports.contains(&key(want)) {
                return Err(EADDRINUSE);
            }
            want
        } else {
            let tgid = crate::pidns::vnr(crate::task::current().process.pid);
            let mut p = tgid;
            let mut neg = -4096i32;
            while ports.contains(&key(p)) {
                p = neg as u32;
                neg -= 1;
            }
            p
        };
        ports.insert(key(pid));
        i.pid = pid;
        Ok(())
    }

    /// Queue replies: `(message, dump)`. Dump messages are packed into
    /// datagrams; other replies (and acks) are datagrams of their own.
    /// Each passes the socket filter.
    fn queue(&self, msgs: Vec<(Vec<u8>, bool)>) -> KResult<()> {
        if msgs.is_empty() {
            return Ok(());
        }
        let dump = msgs.iter().any(|(_, d)| *d);
        let mut dgrams: Vec<Vec<u8>> = Vec::new();
        let mut cur: Vec<u8> = Vec::new();
        for (m, dump) in msgs {
            if !cur.is_empty() && (!dump || cur.len() + m.len() > DGRAM_MAX) {
                dgrams.push(core::mem::take(&mut cur));
            }
            if dump {
                cur.extend_from_slice(&m);
            } else {
                dgrams.push(m);
            }
        }
        if !cur.is_empty() {
            dgrams.push(cur);
        }
        let dgrams: Vec<Vec<u8>> = dgrams
            .into_iter()
            .filter_map(|mut d| {
                let k = self.filter.accept(&super::filter::Packet::plain(&d), 1)?;
                d.truncate(k);
                Some(d)
            })
            .collect();
        {
            let mut i = self.inner.lock();
            if dump {
                // Its first datagram at once, whatever the queue holds
                // (netlink_dump_start).
                let mut d = dgrams.into_iter();
                if let Some(first) = d.next() {
                    i.queued += first.len();
                    i.rx.push_back((first, 0));
                }
                i.later.extend(d);
            } else {
                // Acks and errors go at once, ahead of the rest of a dump
                // (netlink_unicast).
                let n: usize = dgrams.iter().map(|m| m.len()).sum();
                // Charges for datagrams still to come count too.
                if i.queued + i.reserved + n > RCVBUF {
                    return Err(ENOBUFS);
                }
                i.queued += n;
                i.rx.extend(dgrams.into_iter().map(|d| (d, 0)));
            }
        }
        self.head.tell(DATA_READY);
        super::wake();
        Ok(())
    }

    /// Receive: the length, sender, flags and group.
    fn take(&self, buf: &mut [u8], flags: u32, nb: bool) -> KResult<(usize, SockAddr, u32, u32)> {
        let nb = nb || flags & MSG_DONTWAIT != 0;
        let take = || {
            let mut i = self.inner.lock();
            // netlink_rcv_wake, on every receive.
            i.congested &= !i.rx.is_empty();
            if core::mem::take(&mut i.overrun) {
                return Some(Err(ENOBUFS));
            }
            let m = if flags & MSG_PEEK != 0 {
                i.rx.front().cloned()
            } else {
                let m = i.rx.pop_front();
                if let Some((m, _)) = &m {
                    // Charged::new waits only while the buffer is over its
                    // limit: wake it when this read is what frees room.
                    let full = i.queued + i.reserved > RCVBUF;
                    i.queued = i.queued.saturating_sub(m.len());
                    let more = i.refill();
                    i.congested &= !i.rx.is_empty();
                    // Not under the lock: those told may look at the queue.
                    drop(i);
                    if more {
                        self.head.tell(DATA_READY);
                    }
                    if full {
                        super::wake();
                    }
                }
                m
            };
            match m {
                Some(m) => Some(Ok(m)),
                None if nb => Some(Err(EAGAIN)),
                None => None,
            }
        };
        let (m, group) = match take() {
            Some(r) => r?,
            None => wait(self.timeouts.recv.deadline(), take)?,
        };
        let n = m.len().min(buf.len());
        buf[..n].copy_from_slice(&m[..n]);
        let mf = if m.len() > buf.len() { MSG_TRUNC } else { 0 };
        let r = if flags & MSG_TRUNC != 0 { m.len() } else { n };
        let mask = match group {
            1..=32 => 1 << (group - 1),
            _ => 0,
        };
        Ok((r, SockAddr::Netlink(0, mask), mf, group))
    }

    /// Handle every message of a request datagram, queueing the replies.
    fn request(&self, buf: &[u8]) -> KResult<()> {
        let (pid, opts) = {
            let i = self.inner.lock();
            (i.pid, i.opts)
        };
        let mut off = 0;
        while off + 16 <= buf.len() {
            // Each request's replies are queued before the next runs.
            let mut out = Vec::new();
            let len = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            if len < 16 || off + len > buf.len() {
                break;
            }
            let m = &buf[off..off + len];
            let h = Hdr {
                ty: u16::from_le_bytes([m[4], m[5]]),
                flags: u16::from_le_bytes([m[6], m[7]]),
                seq: u32::from_le_bytes(m[8..12].try_into().unwrap()),
                pid,
            };
            if h.flags & NLM_F_REQUEST == 0 || h.ty < 16 {
                // Not a request, or a control message: only acked.
                if h.flags & NLM_F_ACK != 0 {
                    out.push((error(&h, m, None, opts), false));
                }
            } else {
                let mut r = Vec::new();
                let strict = opts & 1 << NETLINK_GET_STRICT_CHK != 0;
                let res = match self.proto {
                    NETLINK_SOCK_DIAG => {
                        self.inner.lock().dumping += 1;
                        let res = super::sockdiag::request(&self.ns, &h, &m[16..], &mut r);
                        self.inner.lock().dumping -= 1;
                        res
                    }
                    _ => route(&self.ns, &h, &m[16..], strict, &mut r),
                };
                let dump = matches!(res, Ok(Done::Dump(..)));
                // netlink_dump_start: one dump at a time.
                let res = match dump && !self.inner.lock().later.is_empty() {
                    true => {
                        r.clear();
                        Err(Fail::from(EBUSY))
                    }
                    false => res,
                };
                if let Ok(Done::Dump(flags, f)) = &res {
                    r.push(done(&h, *flags, f.as_ref(), opts));
                }
                out.extend(r.into_iter().map(|m| (m, dump)));
                match res {
                    Err(f) => out.push((error(&h, m, Some(&f), opts), false)),
                    Ok(Done::Ack) if h.flags & NLM_F_ACK != 0 => {
                        out.push((error(&h, m, None, opts), false));
                    }
                    _ => {}
                }
            }
            off += len.next_multiple_of(4);
            self.queue(out)?;
        }
        Ok(())
    }
}

impl Drop for NetlinkSocket {
    fn drop(&mut self) {
        let pid = self.inner.lock().pid;
        if pid != 0 {
            PORTS.lock().remove(&(self.ns.id, self.proto, pid));
        }
    }
}

pub(super) struct Hdr {
    pub(super) ty: u16,
    pub(super) flags: u16,
    pub(super) seq: u32,
    pub(super) pid: u32,
}

pub(super) fn msg(ty: u16, flags: u16, h: &Hdr, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + body.len());
    v.extend_from_slice(&((16 + body.len()) as u32).to_le_bytes());
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&h.seq.to_le_bytes());
    v.extend_from_slice(&h.pid.to_le_bytes());
    v.extend_from_slice(body);
    v.resize(v.len().next_multiple_of(4), 0);
    v
}

/// NLMSG_ERROR for request `req`, which failed for `f` or (None) is acked:
/// the error and the request, or only its header if that is enough
/// (netlink_ack).
fn error(h: &Hdr, req: &[u8], f: Option<&Fail>, opts: u32) -> Vec<u8> {
    let mut b = f.map_or(0, |f| -f.err.0).to_le_bytes().to_vec();
    let mut flags = 0;
    if f.is_none() || opts & 1 << NETLINK_CAP_ACK != 0 {
        flags |= NLM_F_CAPPED;
        b.extend_from_slice(&req[..16]);
    } else {
        b.extend_from_slice(req);
        b.resize(b.len().next_multiple_of(4), 0);
    }
    flags |= tell(&mut b, f, opts);
    msg(NLMSG_ERROR, flags, h, &b)
}

/// NLMSG_DONE, for a dump that `f` ended if any did.
fn done(h: &Hdr, flags: u16, f: Option<&Fail>, opts: u32) -> Vec<u8> {
    let mut b = f.map_or(0, |f| -f.err.0).to_le_bytes().to_vec();
    let flags = NLM_F_MULTI | flags | tell(&mut b, f, opts);
    msg(NLMSG_DONE, flags, h, &b)
}

/// Add what `f` has to tell, if NETLINK_EXT_ACK asked for it. Gives the flags
/// for that.
fn tell(b: &mut Vec<u8>, f: Option<&Fail>, opts: u32) -> u16 {
    let a = match f {
        Some(f) if opts & 1 << NETLINK_EXT_ACK != 0 => f.attrs(),
        _ => return 0,
    };
    b.extend_from_slice(&a);
    if a.is_empty() { 0 } else { NLM_F_ACK_TLVS }
}

pub(super) fn attr(v: &mut Vec<u8>, ty: u16, data: &[u8]) {
    v.extend_from_slice(&((4 + data.len()) as u16).to_le_bytes());
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(data);
    v.resize(v.len().next_multiple_of(4), 0);
}

/// The attributes after a fixed header of `hdr` bytes: (type, payload).
pub(super) fn attrs(body: &[u8], hdr: usize) -> Vec<(u16, &[u8])> {
    let mut r = Vec::new();
    let mut off = hdr.next_multiple_of(4);
    while off + 4 <= body.len() {
        let len = u16::from_le_bytes([body[off], body[off + 1]]) as usize;
        let ty = u16::from_le_bytes([body[off + 2], body[off + 3]]) & 0x3fff;
        if len < 4 || off + len > body.len() {
            break;
        }
        r.push((ty, &body[off + 4..off + len]));
        off += len.next_multiple_of(4);
    }
    r
}

pub(super) fn find<'a>(a: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    // The last one counts.
    a.iter().rfind(|x| x.0 == ty).map(|x| x.1)
}

pub(super) fn u32_at(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4)
        .map_or(0, |s| u32::from_le_bytes(s.try_into().unwrap()))
}

/// The first `n` bytes of an attribute, which may be longer.
fn cut(v: &[u8], n: usize) -> KResult<&[u8]> {
    v.get(..n).ok_or(EINVAL)
}

fn ip_of(family: u8, b: &[u8]) -> KResult<IpAddress> {
    match (family, b.len()) {
        (2, 4) => Ok(IpAddress::Ipv4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
        (10, 16) => Ok(IpAddress::Ipv6(Ipv6Addr::from(
            <[u8; 16]>::try_from(b).unwrap(),
        ))),
        _ => Err(EINVAL),
    }
}

fn ip_bytes(a: &IpAddress) -> Vec<u8> {
    match a {
        IpAddress::Ipv4(a) => a.octets().to_vec(),
        IpAddress::Ipv6(a) => a.octets().to_vec(),
    }
}

fn family(a: &IpAddress) -> u8 {
    match a {
        IpAddress::Ipv4(_) => 2,
        IpAddress::Ipv6(_) => 10,
    }
}

fn admin(ns: &NetNs) -> KResult<()> {
    if crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN) {
        Ok(())
    } else {
        Err(EPERM)
    }
}

/// How a request ended that didn't fail.
pub(super) enum Done {
    Ack,
    /// A dump: flags for its end, and what cut it short.
    Dump(u16, Option<Fail>),
}

const RTM_MAX: u16 = 123;

/// Process one request; replies go to `out` (rtnetlink_rcv_msg). `strict`:
/// check dumps and lookups fully.
fn route(
    ns: &NetNs,
    h: &Hdr,
    b: &[u8],
    strict: bool,
    out: &mut Vec<Vec<u8>>,
) -> Result<Done, Fail> {
    let get = h.ty & 3 == 2;
    let by = Cause {
        seq: h.seq,
        pid: h.pid,
        echo: h.flags & NLM_F_ECHO != 0,
    };
    if h.ty > RTM_MAX {
        return Err(EOPNOTSUPP.into());
    }
    let Some(&fam) = b.first() else {
        return Ok(Done::Ack);
    };
    // Everything but the GET kinds changes state.
    if !get {
        admin(ns)?;
    }
    let links = ns.links.lock().clone();
    if get && h.flags & NLM_F_DUMP != 0 {
        return Ok(match dump(ns, h, b, strict, &links, out) {
            Ok(flags) => Done::Dump(flags, None),
            // One that isn't of what was asked for hasn't begun.
            Err((EOPNOTSUPP, _, f)) => return Err(f),
            Err((_, flags, f)) => Done::Dump(flags, Some(f)),
        });
    }
    if matches!(h.ty, RTM_NEWRULE | RTM_DELRULE) {
        if h.ty == RTM_DELRULE && h.flags & NLM_F_BULK != 0 {
            return Err(says(EOPNOTSUPP, "Bulk delete is not supported"));
        }
        let excl = h.flags & NLM_F_EXCL != 0;
        ns.change_rule(h.ty == RTM_NEWRULE, excl, b, &links, by)?;
        return Ok(Done::Ack);
    }
    // AF_BRIDGE's are of a bridge's ports.
    if matches!(h.ty, RTM_NEWNEIGH..=RTM_GETNEIGH) && fam != 7 {
        if h.ty == RTM_DELNEIGH && h.flags & NLM_F_BULK != 0 {
            return Err(says(EOPNOTSUPP, "Bulk delete is not supported"));
        }
        ns.neigh_request(h, b, &links, by, out)?;
        return Ok(Done::Ack);
    }
    if h.ty == RTM_SETNEIGHTBL {
        ns.neigh_table_set(b, &links)?;
        return Ok(Done::Ack);
    }
    let link = matches!(h.ty, RTM_NEWLINK | RTM_DELLINK | RTM_GETLINK | RTM_SETLINK);
    if !link && !matches!(fam, 2 | 10) || h.ty > RTM_GETROUTE {
        return Err(EOPNOTSUPP.into());
    }
    if h.ty & 3 == 1 && h.flags & NLM_F_BULK != 0 {
        return Err(says(EOPNOTSUPP, "Bulk delete is not supported"));
    }
    let v6 = fam == 10;
    let (hdr, short) = match h.ty {
        RTM_GETLINK => (16, "Invalid header for get link"),
        _ if link => (16, "Invalid header length"),
        RTM_NEWADDR | RTM_DELADDR | RTM_GETADDR => (8, "Invalid header length"),
        RTM_GETROUTE if v6 => (12, "ipv6: Invalid header for get route request"),
        RTM_GETROUTE => (12, "ipv4: Invalid header for route get request"),
        _ if v6 => (12, "Invalid header length"),
        _ => (12, ""),
    };
    if b.len() < hdr {
        return Err(says(EINVAL, short));
    }
    match h.ty {
        RTM_GETLINK if strict => nlcheck::link_get(b)?,
        RTM_GETROUTE if strict => nlcheck::route_get(v6, b)?,
        _ => nlcheck::attributes(h.ty, v6, b, hdr)?,
    }
    match h.ty {
        RTM_GETLINK => {
            let l = lookup(&links, b)?;
            out.push(msg(RTM_NEWLINK, 0, h, &link_body(ns, l, 0)));
        }
        RTM_NEWLINK | RTM_SETLINK => {
            let l = match lookup(&links, b) {
                Err(_) if h.ty == RTM_NEWLINK && h.flags & NLM_F_CREATE != 0 => {
                    return Err(says(EOPNOTSUPP, "Unknown device type")); // No new ones.
                }
                Err(_) if h.ty == RTM_NEWLINK => return Err(ENODEV.into()),
                r => r?,
            };
            let a = attrs(b, 16);
            if find(&a, IFLA_IFNAME).is_some_and(|n| name(n) != l.name.as_bytes()) {
                return Err(EOPNOTSUPP.into()); // renaming
            }
            if let Some(m) = find(&a, IFLA_MTU) {
                let m = u32_at(m, 0) as i32 as i64;
                ns.set_mtu(l.index, m).map_err(|e| match e {
                    EINVAL if m < 68 => says(e, "mtu less than device minimum"),
                    EINVAL => says(e, "mtu greater than device maximum"),
                    e => e.into(),
                })?;
            }
            let (flags, change) = (u32_at(b, 8), u32_at(b, 12));
            if flags != 0 || change != 0 {
                let mask = if change == 0 { u32::MAX } else { change };
                ns.set_flags(l.index, flags as u16, mask as u16);
            }
        }
        RTM_DELLINK => {
            lookup(&links, b)?;
            return Err(EOPNOTSUPP.into());
        }
        RTM_GETADDR if v6 => {
            // inet6_rtm_getaddr
            let a = attrs(b, 8);
            let ip = find(&a, IFA_LOCAL)
                .or(find(&a, IFA_ADDRESS))
                .ok_or(EINVAL)?;
            let (ip, on) = (ip_of(10, cut(ip, 16)?)?, u32_at(b, 4));
            // Any interface if there is none such.
            let any = !links.iter().any(|l| l.index == on);
            let (l, c) = (links.iter().filter(|l| any || l.index == on))
                .flat_map(|l| l.addrs.iter().map(move |c| (l, c)))
                .find(|(_, c)| c.address() == ip)
                .ok_or(EADDRNOTAVAIL)?;
            out.push(msg(RTM_NEWADDR, 0, h, &addr_body(l, c)));
        }
        RTM_GETADDR => return Err(EOPNOTSUPP.into()),
        RTM_NEWADDR | RTM_DELADDR => {
            let (plen, index) = (b[1], u32_at(b, 4));
            let a = attrs(b, 8);
            let label = find(&a, IFA_LABEL).filter(|_| !v6);
            let label = label.map(|n| String::from_utf8_lossy(name(n)));
            let width = if v6 { 16 } else { 4 };
            let ip = |ty| find(&a, ty).map(|v| ip_of(fam, cut(v, width)?)).transpose();
            let no_link = || match v6 {
                false => says(ENODEV, "ipv4: Device not found"),
                true => says(ENODEV, "ipv6: Unable to find the interface"),
            };
            let too_long = || match v6 {
                false => says(EINVAL, "ipv4: Invalid prefix length"),
                true => says(EINVAL, "ipv6: Invalid prefix length"),
            };
            let int = |ty| find(&a, ty).filter(|v| v.len() >= 4).map(|v| u32_at(v, 0));
            let (local, address) = (ip(IFA_LOCAL)?, ip(IFA_ADDRESS)?);
            let known = links.iter().any(|l| l.index == index);
            if h.ty == RTM_DELADDR {
                if v6 && local.or(address).is_none() {
                    return Err(EINVAL.into());
                }
                if v6 && plen > 128 {
                    return Err(too_long());
                }
                if !known {
                    return Err(no_link());
                }
                // IPv4: whatever of these is given (inet_rtm_deladdr).
                let gone = |c: &Addr| {
                    let (IpAddress::Ipv4(_), Some((v4, p))) = (c.address(), c.v4()) else {
                        return fam != 2
                            && Some(c.address()) == local.or(address)
                            && c.prefix_len() == plen;
                    };
                    fam == 2
                        && local.is_none_or(|l| l == v4.into())
                        && label.as_ref().is_none_or(|n| c.label == **n)
                        && address.is_none_or(|x| {
                            let IpAddress::Ipv4(x) = x else { return false };
                            p == plen && (x.to_bits() ^ c.peer.to_bits()) & addr::mask(p) == 0
                        })
                };
                let mut ls = ns.links.lock();
                let l = (ls.iter_mut().find(|l| l.index == index)).ok_or_else(no_link)?;
                let i = l.addrs.iter().position(gone).ok_or_else(|| match v6 {
                    false => says(EADDRNOTAVAIL, "ipv4: Address not found"),
                    true => says(EADDRNOTAVAIL, "ipv6: address not found"),
                })?;
                ns.take_addr(l, i, by);
                drop(ls);
                ns.sync_addrs();
                return Ok(Done::Ack);
            }
            // IPv4 needs IFA_LOCAL.
            let own = match fam {
                2 => local,
                _ => local.or(address),
            };
            if plen > if fam == 2 { 32 } else { 128 } && (own.is_some() || !v6) {
                return Err(too_long());
            }
            let own = own.ok_or_else(|| match v6 {
                false => says(EINVAL, "ipv4: Local address is not supplied"),
                true => EINVAL.into(),
            })?;
            let life = match find(&a, IFA_CACHEINFO).filter(|v| v.len() >= 16) {
                Some(v) => addr::Life::new(u32_at(v, 4), u32_at(v, 0)),
                None => addr::Life::new(addr::FOREVER, addr::FOREVER),
            };
            if life.valid == 0 || life.preferred > life.valid {
                return Err(match v6 {
                    false => says(EINVAL, "ipv4: address lifetime invalid"),
                    true => says(EINVAL, "ipv6: address lifetime invalid"),
                });
            }
            if !known {
                return Err(no_link());
            }
            // IPv6 refuses multicast and ::, as Linux. IPv4 takes any
            // address; only unicast ones go on the stack.
            let invalid = || says(EADDRNOTAVAIL, "ipv6: Invalid address");
            if let IpAddress::Ipv6(x) = own {
                if x.is_multicast() {
                    let m =
                        "ipv6: Cannot assign multicast address without \"IFA_F_MCAUTOJOIN\" flag";
                    return Err(says(EADDRNOTAVAIL, m));
                }
                if x.is_unspecified() {
                    return Err(invalid());
                }
            }
            {
                let mut ls = ns.links.lock();
                let total: usize = ls.iter().map(|l| l.addrs.len()).sum();
                let l = (ls.iter_mut().find(|l| l.index == index)).ok_or_else(no_link)?;
                if own == IpAddress::Ipv6(core::net::Ipv6Addr::LOCALHOST)
                    && l.flags & super::IFF_LOOPBACK == 0
                {
                    return Err(invalid());
                }
                let mut new = Addr::new(IpCidr::new(own, plen), label.as_deref().unwrap_or(l.name));
                new.life = life;
                new.metric = int(IFA_RT_PRIORITY).unwrap_or(0);
                new.proto = find(&a, IFA_PROTO)
                    .and_then(|v| v.first().copied())
                    .unwrap_or(0);
                let given = int(IFA_FLAGS).unwrap_or(b[2] as u32);
                if fam == 2 {
                    new.given = given & !IFA_F_WORKED_OUT;
                    new.scope = b[3];
                    if let Some(IpAddress::Ipv4(v)) = ip(IFA_BROADCAST)? {
                        new.broadcast = v;
                    }
                    if let Some(IpAddress::Ipv4(v)) = address {
                        new.peer = v;
                    }
                } else {
                    new.given = given & IFA_F_SETTABLE6;
                    new.peer6 = match address {
                        Some(IpAddress::Ipv6(p)) if address != Some(own) => Some(p),
                        _ => None,
                    };
                }
                // IPv4: the same subnet too, as find_matching_ifa.
                let old = (l.addrs.iter_mut())
                    .find(|c| c.address() == own && (fam != 2 || c.same_subnet(&new)));
                match old {
                    Some(_) if h.flags & (NLM_F_EXCL | NLM_F_REPLACE) != NLM_F_REPLACE => {
                        return Err(match v6 {
                            false => says(EEXIST, "ipv4: Address already assigned"),
                            true => says(EEXIST, "ipv6: address already assigned"),
                        });
                    }
                    Some(old) => {
                        old.update(&new);
                        let a = old.clone();
                        ns.note_changed(l, &a, by);
                    }
                    None if total >= addr::MAX_ADDRS => return Err(ENOBUFS.into()),
                    None if fam == 2 => ns.put_addr(l, new, by)?,
                    None => ns.put_addr6(l, new, by)?,
                }
            }
            ns.sync_addrs();
        }
        RTM_GETROUTE => {
            out.push(msg(RTM_NEWROUTE, 0, h, &found(ns, b, &links)?));
        }
        RTM_NEWROUTE | RTM_DELROUTE => {
            if v6 {
                return route6(ns, h, b, by).map(|_| Done::Ack);
            }
            if b[3] & 3 != 0 {
                let m = "Invalid dsfield (tos): ECN bits must be 0";
                return Err(says(EINVAL, m));
            }
            let a = attrs(b, 12);
            nlcheck::least_scope(b[7])?;
            if b[1] > 32 {
                return Err(says(EINVAL, "Invalid prefix length"));
            }
            let ip = |ty| match find(&a, ty).map(|v| ip_of(2, cut(v, 4)?)) {
                Some(Ok(IpAddress::Ipv4(a))) => Ok(Some(a)),
                Some(Err(e)) => Err(e),
                _ => Ok(None),
            };
            let int = |ty| find(&a, ty).filter(|v| v.len() >= 4).map(|v| u32_at(v, 0));
            let dst = ip(RTA_DST)?.unwrap_or(Ipv4Addr::UNSPECIFIED);
            let mut e = fib::Entry::new(Ipv4Cidr::new(dst, b[1]));
            e.table = match int(RTA_TABLE).unwrap_or(b[4] as u32) {
                0 => fib::MAIN,
                t => t,
            };
            (e.tos, e.proto, e.scope, e.ty) = (b[3], b[5], b[6], b[7]);
            e.metric = int(RTA_PRIORITY).unwrap_or(0);
            e.oif = int(RTA_OIF).unwrap_or(0);
            e.gw = ip(RTA_GATEWAY)?.filter(|g| !g.is_unspecified());
            e.src = ip(RTA_PREFSRC)?.filter(|s| !s.is_unspecified());
            e.onlink = u32_at(b, 8) & RTNH_F_ONLINK != 0;
            e.metrics = metrics(&a, b)?;
            let (hops, whole) = nlcheck::next_hops(find(&a, RTA_MULTIPATH).unwrap_or(&[]));
            if !whole {
                let m = "Invalid nexthop configuration - extra data after nexthops";
                return Err(says(EINVAL, m));
            }
            for h in &hops {
                let gw = match find(&h.attrs, RTA_GATEWAY) {
                    Some(v) => match ip_of(2, cut(v, 4)?)? {
                        IpAddress::Ipv4(g) => Some(g).filter(|g| !g.is_unspecified()),
                        _ => None,
                    },
                    None => None,
                };
                let onlink = h.flags as u32 & RTNH_F_ONLINK != 0;
                e.ways.push(fib::Way::new(h.oif, gw, onlink, h.weight));
            }
            if h.ty == RTM_DELROUTE {
                ns.del_route(
                    &fib::Match {
                        table: e.table,
                        dst: e.dst,
                        tos: e.tos,
                        metric: e.metric,
                        ty: e.ty,
                        scope: Some(e.scope).filter(|&s| s != 255),
                        proto: e.proto,
                        gw: e.gw,
                        oif: e.oif,
                        src: e.src,
                        ways: e.ways.iter().map(|w| (w.oif, w.gw)).collect(),
                        metrics: e.metrics,
                    },
                    by,
                )?;
                return Ok(Done::Ack);
            }
            // RTNH_F_DEAD and LINKDOWN
            let host = e.dst.network() != e.dst;
            if !host && nlcheck::least_scope(e.ty)? <= e.scope && u32_at(b, 8) & 0x11 != 0 {
                let m = "Invalid rtm_flags - can not contain DEAD or LINKDOWN";
                return Err(says(EINVAL, m));
            }
            if hops.iter().any(|h| h.flags & 0x11 != 0) {
                let m = "Invalid flags for nexthop - can not contain DEAD or LINKDOWN";
                return Err(says(EINVAL, m));
            }
            if let Some(w) = e.ways.first() {
                if e.oif != 0 && e.oif != w.oif {
                    let m = "Nexthop device index does not match RTA_OIF";
                    return Err(says(EINVAL, m));
                }
                if e.gw.is_some() && e.gw != w.gw {
                    let m = "Nexthop gateway does not match RTA_GATEWAY or RTA_VIA";
                    return Err(says(EINVAL, m));
                }
                (e.oif, e.gw, e.onlink) = (w.oif, w.gw, w.onlink);
            }
            // A single one isn't told of as such.
            if e.ways.len() == 1 {
                e.ways.clear();
            }
            let how = fib::How {
                create: h.flags & NLM_F_CREATE != 0,
                excl: h.flags & NLM_F_EXCL != 0,
                replace: h.flags & NLM_F_REPLACE != 0,
                append: h.flags & NLM_F_APPEND != 0,
            };
            ns.add_route(e, how, by)?;
        }
        _ => return Err(EOPNOTSUPP.into()),
    }
    Ok(Done::Ack)
}

/// Dump what request `h` asks for into `out`. Gives the flags for its end; on
/// failure also the error as such.
fn dump(
    ns: &NetNs,
    h: &Hdr,
    b: &[u8],
    strict: bool,
    links: &[Link],
    out: &mut Vec<Vec<u8>>,
) -> Result<u16, (Errno, u16, Fail)> {
    let fail = |flags| move |f: Fail| (f.err, flags, f);
    let fam = b[0];
    // One family after the other (rtnl_dump_all).
    let all = !matches!(fam, 2 | 10);
    match h.ty {
        RTM_GETLINK => {
            if strict {
                nlcheck::link_dump(b).map_err(fail(0))?;
            }
            for l in links {
                out.push(msg(RTM_NEWLINK, NLM_F_MULTI, h, &link_body(ns, l, 0)));
            }
            Ok(0)
        }
        RTM_GETADDR => {
            let mut flags = 0;
            for f in [2, 10].into_iter().filter(|&f| all || fam == f) {
                let on = match strict {
                    true => nlcheck::addr_dump(f == 10, b).map_err(fail(0))?,
                    false => 0,
                };
                if on != 0 {
                    flags = NLM_F_DUMP_FILTERED;
                    if !links.iter().any(|l| l.index == on) {
                        return Err(fail(flags)(ENODEV.into()));
                    }
                }
                for l in links.iter().filter(|l| on == 0 || l.index == on) {
                    for c in l.addrs.iter().filter(|c| family(&c.address()) == f) {
                        out.push(msg(RTM_NEWADDR, NLM_F_MULTI | flags, h, &addr_body(l, c)));
                    }
                }
            }
            Ok(flags)
        }
        RTM_GETROUTE => {
            let (f, mark) = match strict {
                true => (
                    Filter::strict(b, links).map_err(fail(0))?,
                    NLM_F_DUMP_FILTERED,
                ),
                false => (Filter::loose(b), 0),
            };
            let end = if strict && f.is_set() { mark } else { 0 };
            // Every table unless told, as Linux: iproute2 picks main.
            let mut v = Vec::new();
            if fam != 10 {
                let fib = ns.fib.lock();
                if fam == 2 && f.table != 0 && !fib.has_table(f.table) {
                    let f = says(ENOENT, "ipv4: FIB table does not exist");
                    return Err(fail(end)(f));
                }
                v.extend(fib.iter().map(fib_route));
                drop(fib);
                v.extend(local_routes(links));
            }
            if fam != 2 {
                let fib = ns.fib6.lock();
                if fam == 10 && f.table != 0 && !fib.tables().contains(&f.table) {
                    let f = says(ENOENT, "ipv6: FIB table does not exist");
                    return Err(fail(end)(f));
                }
                v.extend(fib.dump(f.prefix));
            }
            for r in v.iter().filter(|r| f.takes(r)) {
                out.push(msg(RTM_NEWROUTE, NLM_F_MULTI | mark, h, &route_body(r)));
            }
            Ok(end)
        }
        RTM_GETNEIGH if fam != 7 => {
            ns.neigh_dump(h, b, strict, links, out).map_err(fail(0))?;
            Ok(0)
        }
        RTM_GETNEIGHTBL => {
            ns.neigh_tables(h, b, strict, links, out).map_err(fail(0))?;
            Ok(0)
        }
        RTM_GETRULE => {
            if !matches!(fam, 0 | 2 | 10 | 128 | 129) {
                return Err(fail(0)(EAFNOSUPPORT.into()));
            }
            for r in ns.list_rules(fam, links) {
                out.push(msg(RTM_NEWRULE, NLM_F_MULTI, h, &r));
            }
            Ok(0)
        }
        _ => Err(fail(0)(EOPNOTSUPP.into())),
    }
}

/// The answer to lookup `b` (inet_rtm_getroute, inet6_rtm_getroute).
fn found(ns: &NetNs, b: &[u8], links: &[Link]) -> Result<Vec<u8>, Fail> {
    let a = attrs(b, 12);
    // Ports are of TCP, UDP or ICMP (rtm_getroute_parse_ip_proto).
    let icmp = if b[0] == 10 { 58 } else { 1 };
    if let Some(&[p, ..]) = find(&a, RTA_IP_PROTO)
        && ![6, 17, icmp].contains(&p)
    {
        return Err(says(EOPNOTSUPP, "Unsupported ip proto"));
    }
    let int = |ty| find(&a, ty).map(|v| u32_at(v, 0));
    let flags = u32_at(b, 8);
    // For a packet that came in, where it is to go is looked for.
    let iif = int(RTA_IIF).unwrap_or(0);
    let dev = links.iter().find(|l| l.index == iif);
    if iif != 0 && dev.is_none() {
        return Err(ENODEV.into());
    }
    let oif = int(RTA_OIF).filter(|_| iif == 0).unwrap_or(0);
    let table = flags & RTM_F_FIB_MATCH != 0;
    let port = |ty| find(&a, ty).map_or(0, |v| u16::from_be_bytes([v[0], v[1]]));
    // One that isn't mapped is nobody's.
    let uid = match int(RTA_UID) {
        Some(u) => crate::userns::down(u, false).unwrap_or(u32::MAX),
        // Nobody sent what came in.
        None if iif != 0 => u32::MAX,
        None => crate::task::current().process.cred.lock().uid,
    };
    let flow = Flow {
        iif: match iif {
            0 => fib::lo(links).unwrap_or(0),
            i => i,
        },
        oif,
        mark: int(RTA_MARK).unwrap_or(0),
        tos: b[3],
        // UDP unless told, but for IPv6.
        proto: match find(&a, RTA_IP_PROTO) {
            Some(v) => v[0],
            None if b[0] == 2 => 17,
            None => 0,
        },
        sport: port(RTA_SPORT),
        dport: port(RTA_DPORT),
        uid,
        ..Default::default()
    };
    if b[0] == 10 {
        let ip = |ty| match find(&a, ty) {
            Some(v) => ip_of(10, cut(v, 16)?),
            None => Ok(Ipv6Addr::UNSPECIFIED.into()),
        };
        let (IpAddress::Ipv6(d), IpAddress::Ipv6(s)) = (ip(RTA_DST)?, ip(RTA_SRC)?) else {
            return Err(EINVAL.into());
        };
        // These only by the interface they came in on (rt6_need_strict).
        let strict = d.is_multicast() || d.is_loopback() || d.is_unicast_link_local();
        let flow = Flow {
            src: s.to_bits(),
            dst: d.to_bits(),
            oif: if strict && iif != 0 { iif } else { oif },
            label: find(&a, RTA_FLOWLABEL).map_or(0, |v| u32_at(v, 0).swap_bytes()),
            ..flow
        };
        if dev.is_some_and(|l| !l.up) {
            return Err(ENETUNREACH.into());
        }
        if iif != 0 && d.is_multicast() {
            ns.find6(&flow)?;
            // Linux finds no room for it in its answer.
            return Err(EMSGSIZE.into());
        }
        if table {
            let r = ns.find6(&flow)?.route(Vec::new());
            return Ok(route_body(&Route { iif, ..r }));
        }
        return Ok(route_body(&Route {
            from: Some(s.into()),
            iif,
            dst: Some(IpCidr::new(d.into(), 128)),
            flags: 0,
            ..ns.route6_by(&flow)?.route(Vec::new())
        }));
    }
    let ip = |ty| match find(&a, ty) {
        Some(v) => match ip_of(2, cut(v, 4)?)? {
            IpAddress::Ipv4(a) => Ok(a),
            _ => Err(EINVAL),
        },
        None => Ok(Ipv4Addr::UNSPECIFIED),
    };
    let (dst, src) = (ip(RTA_DST)?, ip(RTA_SRC)?);
    if oif != 0 && !links.iter().any(|l| l.index == oif) {
        return Err(ENODEV.into());
    }
    let flow = Flow {
        src: src.to_bits().into(),
        dst: dst.to_bits().into(),
        ..flow
    };
    let input = match dev {
        Some(dev) => Some(
            inroute::Packet {
                ns,
                links,
                dev,
                src,
                dst,
                flow,
            }
            .route()?,
        ),
        None => None,
    };
    let from = (!src.is_unspecified()).then_some(IpAddress::Ipv4(src));
    let own = |ip| {
        links
            .iter()
            .any(|l| l.addrs.iter().any(|c| c.address() == ip))
    };
    if iif == 0 && from.is_some_and(|s| !own(s)) {
        return Err(ENETUNREACH.into());
    }
    // Where no table is asked: to nowhere is to this host, and an interface
    // named is enough for these.
    let none = dst.is_unspecified()
        || iif != 0 && (dst.is_multicast() || dst.is_broadcast())
        || oif != 0 && (dst.is_multicast() || dst.is_broadcast());
    // Local is one with main until the rules change (fib_trie_unmerge).
    let local_table = match ns.custom4() {
        true => RT_TABLE_LOCAL,
        false => RT_TABLE_MAIN,
    };
    if table {
        if none {
            return Err(EHOSTUNREACH.into());
        }
        // An interface named passes for a route.
        let missing = if oif != 0 { EHOSTUNREACH } else { ENETUNREACH };
        let near = |r: &Route| {
            r.dst.is_some_and(|d| d.contains_addr(&dst.into())) && (oif == 0 || r.oif == oif)
        };
        let found = match input {
            Some(i) => i.found,
            None => match ns.find4(links, &flow) {
                Err(_) if oif != 0 => None,
                r => r?,
            },
        };
        let r = match found.ok_or(missing)? {
            Found::Own(_) => (local_routes(links).into_iter().filter(near))
                .max_by_key(|r| r.dst.map(|d| d.prefix_len()))
                .ok_or(missing)?,
            Found::Route(e) => fib_route(&e),
        };
        return Ok(route_body(&Route {
            table: match r.table {
                _ if flags & RTM_F_LOOKUP_TABLE == 0 => RT_TABLE_MAIN,
                RT_TABLE_LOCAL => local_table,
                t => t,
            },
            ..r
        }));
    }
    let (mut r, found) = match input {
        // To nowhere is to here.
        None if dst.is_unspecified() => {
            let to = Ipv4Addr::LOCALHOST;
            (route4(ns, to, ns.route(to, oif)?), None)
        }
        None => {
            let (h, found) = ns.route_by(&flow)?;
            (route4(ns, dst, h), found)
        }
        Some(i) => {
            let r = Route {
                ty: i.ty,
                flags: RTM_F_CLONED | i.flags,
                oif: i.on.map_or(1, |o| o.0),
                gw: i.on.and_then(|o| o.1).map(IpAddress::Ipv4),
                ..found4(dst)
            };
            (r, i.found)
        }
    };
    r.dst = Some(IpCidr::new(dst.into(), 32));
    if flags & RTM_F_LOOKUP_TABLE != 0 {
        r.table = match &found {
            _ if none => 0,
            Some(Found::Route(e)) => e.table,
            Some(Found::Own(_)) => local_table,
            None => 0,
        };
    }
    if from.is_some() {
        (r.from, r.src) = (from, None);
    }
    let mut metrics = Default::default();
    if !none
        && !matches!(r.ty, RTN_LOCAL | RTN_BROADCAST)
        && let Some(Found::Route(e)) = found
    {
        (r.tos, metrics) = (e.tos, e.metrics);
    }
    let mut v = route_body(&r);
    metrics.put(&mut v);
    if let Some(m) = int(RTA_MARK).filter(|&m| m != 0) {
        attr(&mut v, RTA_MARK, &m.to_le_bytes());
    }
    let own_uid = || (iif == 0).then(|| crate::userns::munge(uid, false));
    let uid = int(RTA_UID).or_else(own_uid);
    if let Some(u) = uid {
        attr(&mut v, RTA_UID, &u.to_le_bytes());
    }
    if iif != 0 {
        attr(&mut v, RTA_IIF, &iif.to_le_bytes());
    }
    attr(&mut v, RTA_CACHEINFO, &[0; 32]);
    Ok(v)
}

/// An interface name attribute without its NUL.
pub(super) fn name(n: &[u8]) -> &[u8] {
    &n[..n.iter().position(|&c| c == 0).unwrap_or(n.len())]
}

/// The link an ifinfomsg names: by index, else by IFLA_IFNAME.
fn lookup<'a>(links: &'a [Link], b: &[u8]) -> KResult<&'a Link> {
    let index = u32_at(b, 4);
    if index != 0 {
        return links.iter().find(|l| l.index == index).ok_or(ENODEV);
    }
    let a = attrs(b, 16);
    let n = find(&a, IFLA_IFNAME).ok_or(EINVAL)?;
    links
        .iter()
        .find(|l| l.name.as_bytes() == name(n))
        .ok_or(ENODEV)
}

pub(super) fn link_body(ns: &NetNs, l: &Link, change: u32) -> Vec<u8> {
    let lo = l.flags & IFF_LOOPBACK != 0;
    let mut b = Vec::new();
    b.extend_from_slice(&[0, 0]); // family, pad
    b.extend_from_slice(&(if lo { ARPHRD_LOOPBACK } else { ARPHRD_ETHER }).to_le_bytes());
    b.extend_from_slice(&l.index.to_le_bytes());
    let flags = l.flags as u32 | if l.up { IFF_LOWER_UP } else { 0 };
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&change.to_le_bytes());
    let mut n = l.name.as_bytes().to_vec();
    n.push(0);
    attr(&mut b, IFLA_IFNAME, &n);
    attr(&mut b, IFLA_TXQLEN, &1000u32.to_le_bytes());
    // IF_OPER_UNKNOWN for an up loopback, as Linux; else UP or DOWN.
    let oper: u8 = match (l.up, lo) {
        (false, _) => 2,
        (true, true) => 0,
        (true, false) => 6,
    };
    attr(&mut b, IFLA_OPERSTATE, &[oper]);
    attr(&mut b, IFLA_LINKMODE, &[0]);
    attr(&mut b, IFLA_MTU, &l.mtu.to_le_bytes());
    attr(&mut b, IFLA_GROUP, &0u32.to_le_bytes());
    attr(&mut b, IFLA_PROMISCUITY, &l.promisc.to_le_bytes());
    attr(&mut b, IFLA_ALLMULTI, &l.allmulti.to_le_bytes());
    let q: &[u8] = match (l.up, lo) {
        (false, _) => b"noop\0",
        (true, true) => b"noqueue\0",
        (true, false) => b"pfifo_fast\0",
    };
    attr(&mut b, IFLA_QDISC, q);
    attr(&mut b, IFLA_ADDRESS, &l.mac);
    let bc = if lo { [0; 6] } else { [0xff; 6] };
    attr(&mut b, IFLA_BROADCAST, &bc);
    // rtnl_link_stats (u32) and rtnl_link_stats64: rx/tx packets, rx/tx
    // bytes, rx/tx errors, rx/tx dropped, then error details (all zero).
    let s = ns.link_stats(l);
    let g = |c: &core::sync::atomic::AtomicU64| c.load(core::sync::atomic::Ordering::Relaxed);
    let mut v = [0u64; 25];
    v[0] = g(&s.rx_packets);
    v[1] = g(&s.tx_packets);
    v[2] = g(&s.rx_bytes);
    v[3] = g(&s.tx_bytes);
    v[7] = g(&s.tx_dropped);
    let s32: Vec<u8> = v[..24]
        .iter()
        .flat_map(|&x| (x as u32).to_le_bytes())
        .collect();
    attr(&mut b, IFLA_STATS, &s32);
    let s64: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
    attr(&mut b, IFLA_STATS64, &s64);
    b
}

pub(super) fn addr_body(l: &Link, c: &Addr) -> Vec<u8> {
    let a = c.address();
    let flags = c.flags();
    let mut b = alloc::vec![family(&a), c.prefix_len(), flags as u8, c.scope];
    b.extend_from_slice(&l.index.to_le_bytes());
    let ab = ip_bytes(&a);
    let (preferred, valid) = match c.life.valid {
        addr::FOREVER if c.v4().is_some() => (addr::FOREVER, addr::FOREVER),
        _ => c.life.left(),
    };
    let mut ci = Vec::new();
    // Stamps in hundredths of a second since boot.
    for v in [
        preferred,
        valid,
        (c.made / 10) as u32,
        (c.life.since / 10) as u32,
    ] {
        ci.extend_from_slice(&v.to_le_bytes());
    }
    let metric = |b: &mut Vec<u8>| {
        if c.metric != 0 {
            attr(b, IFA_RT_PRIORITY, &c.metric.to_le_bytes());
        }
    };
    let proto = |b: &mut Vec<u8>| {
        if c.proto != 0 {
            attr(b, IFA_PROTO, &[c.proto]);
        }
    };
    if c.v4().is_none() {
        if let Some(p) = c.peer6 {
            attr(&mut b, IFA_LOCAL, &ab);
            attr(&mut b, IFA_ADDRESS, &p.octets());
        } else {
            attr(&mut b, IFA_ADDRESS, &ab);
        }
        metric(&mut b);
        attr(&mut b, IFA_CACHEINFO, &ci);
        attr(&mut b, IFA_FLAGS, &flags.to_le_bytes());
        proto(&mut b);
        return b;
    }
    attr(&mut b, IFA_ADDRESS, &c.peer.octets());
    attr(&mut b, IFA_LOCAL, &ab);
    if !c.broadcast.is_unspecified() {
        attr(&mut b, IFA_BROADCAST, &c.broadcast.octets());
    }
    let mut n = c.label.as_bytes().to_vec();
    n.push(0);
    attr(&mut b, IFA_LABEL, &n);
    proto(&mut b);
    attr(&mut b, IFA_FLAGS, &flags.to_le_bytes());
    metric(&mut b);
    attr(&mut b, IFA_CACHEINFO, &ci);
    b
}

/// One way of a multipath route.
#[derive(Clone, PartialEq)]
pub(crate) struct Hop {
    pub(crate) oif: u32,
    /// RTNH_F_*
    pub(crate) flags: u8,
    /// One less than its share of the traffic.
    pub(crate) weight: u8,
    pub(crate) gw: Option<IpAddress>,
}

impl Hop {
    /// Add a struct rtnexthop.
    fn put(&self, v: &mut Vec<u8>) {
        let mut a = Vec::new();
        if let Some(g) = self.gw {
            attr(&mut a, RTA_GATEWAY, &ip_bytes(&g));
        }
        v.extend_from_slice(&(8 + a.len() as u16).to_le_bytes());
        v.extend_from_slice(&[self.flags, self.weight]);
        v.extend_from_slice(&self.oif.to_le_bytes());
        v.extend_from_slice(&a);
    }
}

#[derive(PartialEq)]
pub(crate) struct Route {
    pub(crate) family: u8,
    pub(crate) table: u32,
    pub(crate) proto: u8,
    pub(crate) scope: u8,
    pub(crate) ty: u8,
    pub(crate) flags: u32,
    pub(crate) dst: Option<IpCidr>,
    pub(crate) gw: Option<IpAddress>,
    pub(crate) src: Option<IpAddress>,
    pub(crate) oif: u32,
    pub(crate) metric: u32,
    /// The ways of a multipath route.
    pub(crate) hops: Vec<Hop>,
    /// IPv6: when it goes, in ms since boot; RTA_PREF.
    pub(crate) expires: Option<u64>,
    pub(crate) pref: u8,
    pub(crate) metrics: nlcheck::Metrics,
    /// The source asked for, in the answer to a lookup.
    pub(crate) from: Option<IpAddress>,
    /// The interface it is for packets from (IPv6), or 0.
    pub(crate) iif: u32,
    pub(crate) tos: u8,
}

/// An entry of the IPv4 table as a `Route`.
pub(super) fn fib_route(e: &fib::Entry) -> Route {
    Route {
        family: 2,
        table: e.table,
        proto: e.proto,
        scope: e.scope,
        ty: e.ty,
        flags: if e.onlink && e.ways.is_empty() {
            RTNH_F_ONLINK
        } else {
            0
        },
        dst: (e.dst.prefix_len() != 0).then_some(IpCidr::Ipv4(e.dst)),
        gw: e.gw.map(IpAddress::Ipv4),
        src: e.src.map(IpAddress::Ipv4),
        oif: e.oif,
        metric: e.metric,
        hops: e.hops(),
        expires: None,
        pref: 0,
        metrics: e.metrics.clone(),
        from: None,
        iif: 0,
        tos: e.tos,
    }
}

/// The IPv4 local table: for each IPv4 address its host route, and once per
/// prefix the broadcast route, if the interface is up (and on lo the prefix as
/// local). In key order, longer prefixes first (Linux fib_add_ifaddr,
/// fib_table_dump).
pub(crate) fn local_routes(links: &[Link]) -> Vec<Route> {
    let route = |family, ty, scope, dst: IpCidr, src, oif| Route {
        family,
        table: RT_TABLE_LOCAL,
        proto: RTPROT_KERNEL,
        scope,
        ty,
        flags: 0,
        dst: Some(dst),
        gw: None,
        src,
        oif,
        metric: 0,
        hops: Vec::new(),
        expires: None,
        pref: 0,
        metrics: Default::default(),
        from: None,
        iif: 0,
        tos: 0,
    };
    let mut v4 = Vec::new();
    for l in links {
        let mut prefixes = Vec::new();
        for c in &l.addrs {
            let (addr, src) = (c, super::addr::primary(l, c).map(IpAddress::Ipv4));
            match c.cidr {
                IpCidr::Ipv4(c) => {
                    let a = c.address();
                    let host = IpCidr::new(IpAddress::Ipv4(a), 32);
                    v4.push(route(2, RTN_LOCAL, RT_SCOPE_HOST, host, src, l.index));
                    let net = c.network();
                    if !addr.spreads() || prefixes.contains(&net) {
                        continue;
                    }
                    prefixes.push(net);
                    let plen = c.prefix_len();
                    if l.flags & IFF_LOOPBACK != 0 && plen < 32 && addr.routed {
                        let n = IpCidr::Ipv4(net);
                        v4.push(route(
                            2,
                            RTN_LOCAL,
                            RT_SCOPE_HOST,
                            n,
                            Some(a.into()),
                            l.index,
                        ));
                    }
                    if plen < 31 && l.up {
                        let m = u32::MAX >> plen;
                        let b = Ipv4Addr::from(u32::from_be_bytes(a.octets()) | m);
                        let bc = IpCidr::new(IpAddress::Ipv4(b), 32);
                        v4.push(route(
                            2,
                            RTN_BROADCAST,
                            RT_SCOPE_LINK,
                            bc,
                            Some(a.into()),
                            l.index,
                        ));
                    }
                }
                IpCidr::Ipv6(_) => {}
            }
        }
    }
    let key = |r: &Route| match r.dst {
        Some(d) => (ip_bytes(&d.address()), core::cmp::Reverse(d.prefix_len())),
        None => (Vec::new(), core::cmp::Reverse(0)),
    };
    v4.sort_by_key(key);
    v4
}

/// The frame of an answer about IPv4 `dst`.
fn found4(dst: Ipv4Addr) -> Route {
    Route {
        family: 2,
        table: RT_TABLE_MAIN,
        proto: 0,
        scope: RT_SCOPE_UNIVERSE,
        ty: RTN_UNICAST,
        flags: RTM_F_CLONED,
        dst: Some(IpCidr::new(dst.into(), 32)),
        gw: None,
        src: None,
        oif: 0,
        metric: 0,
        hops: Vec::new(),
        expires: None,
        pref: 0,
        metrics: Default::default(),
        from: None,
        iif: 0,
        tos: 0,
    }
}

/// The answer that `a` is reached by `h`.
fn route4(ns: &NetNs, a: Ipv4Addr, h: fib::Hit) -> Route {
    let mut r = found4(a);
    r.ty = h.ty;
    r.oif = h.oif;
    r.gw = h.gw.map(IpAddress::Ipv4);
    r.src = h.src.map(IpAddress::Ipv4);
    // RTCF_LOCAL, RTCF_BROADCAST, RTCF_MULTICAST
    r.flags |= match h.ty {
        fib::BROADCAST => 0x9000_0000,
        fib::MULTICAST => 0x2000_0000,
        _ if ns.is_loopback_link(h.oif) => 0x8000_0000,
        _ => 0,
    };
    r
}

/// The rest of an IPv6 route (rt6_fill_node).
fn route6_attrs(b: &mut Vec<u8>, r: &Route) {
    if r.iif != 0 {
        attr(b, RTA_IIF, &r.iif.to_le_bytes());
    } else if let Some(s) = r.src {
        attr(b, RTA_PREFSRC, &ip_bytes(&s));
    }
    r.metrics.put(b);
    attr(b, RTA_PRIORITY, &r.metric.to_le_bytes());
    if r.hops.is_empty() {
        if let Some(g) = r.gw {
            attr(b, RTA_GATEWAY, &ip_bytes(&g));
        }
        attr(b, RTA_OIF, &r.oif.to_le_bytes());
    } else {
        let mut v = Vec::new();
        for h in &r.hops {
            h.put(&mut v);
        }
        attr(b, RTA_MULTIPATH, &v);
    }
    // Struct rta_cacheinfo: no use counted, no error.
    let mut info = [0; 32];
    if let Some(t) = r.expires {
        // In USER_HZ.
        let left = (t as i64 - super::addr::now_ms() as i64) / 10;
        let left = left.clamp(-(i32::MAX as i64), i32::MAX as i64) as i32;
        info[8..12].copy_from_slice(&left.to_le_bytes());
    }
    attr(b, RTA_CACHEINFO, &info);
    attr(b, RTA_PREF, &[r.pref]);
}

/// Add or delete an IPv6 route (rtm_to_fib6_config).
fn route6(ns: &NetNs, h: &Hdr, b: &[u8], by: Cause) -> Result<(), Fail> {
    let a = attrs(b, 12);
    let flags = u32_at(b, 8);
    if b[3] != 0 {
        let m = "Invalid dsfield (tos): option not available for IPv6";
        return Err(says(EINVAL, m));
    }
    if b[2] > 128 {
        return Err(says(EINVAL, "Invalid source address length"));
    }
    // Routes by source aren't there.
    if b[1] > 128 || b[2] != 0 {
        return Err(EINVAL.into());
    }
    let ip = |ty| match find(&a, ty).map(|v| ip_of(10, cut(v, 16)?)) {
        Some(Ok(IpAddress::Ipv6(a))) => Ok(Some(a)),
        Some(Err(e)) => Err(e),
        _ => Ok(None),
    };
    let int = |ty| find(&a, ty).filter(|v| v.len() >= 4).map(|v| u32_at(v, 0));
    let dst = match find(&a, RTA_DST) {
        Some(v) => {
            // Only as much as the prefix needs.
            if v.len() < (b[1] as usize).div_ceil(8) {
                return Err(EINVAL.into());
            }
            let mut o = [0; 16];
            let n = v.len().min(16);
            o[..n].copy_from_slice(&v[..n]);
            o.into()
        }
        None => Ipv6Addr::UNSPECIFIED,
    };
    let mut e = fib6::Entry::new(dst, b[1]);
    e.table = match int(RTA_TABLE).unwrap_or(b[4] as u32) {
        0 => fib::MAIN,
        t => t,
    };
    e.gw = ip(RTA_GATEWAY)?;
    e.oif = int(RTA_OIF).unwrap_or(0);
    let metric = int(RTA_PRIORITY).unwrap_or(0);
    // Without RTA_MULTIPATH: none.
    let several = find(&a, RTA_MULTIPATH);
    let (hops, _) = nlcheck::next_hops(several.unwrap_or(&[]));
    if several.is_some() && hops.is_empty() {
        let m = "Invalid nexthop configuration - no valid nexthops";
        return Err(says(EINVAL, m));
    }
    let way_gw = |h: &nlcheck::NextHop| match find(&h.attrs, RTA_GATEWAY) {
        Some(v) => match ip_of(10, cut(v, 16)?)? {
            IpAddress::Ipv6(g) => KResult::Ok(Some(g)),
            _ => Ok(None),
        },
        None => Ok(None),
    };
    if h.ty == RTM_DELROUTE {
        let m = fib6::Match {
            table: e.table,
            dst: e.dst,
            metric,
            proto: b[5],
            gw: e.gw,
            oif: e.oif,
            all: true,
        };
        if hops.is_empty() {
            return ns.del_route6(&m, by);
        }
        // One by one; the last failure counts (ip6_route_multipath_del).
        let mut last = Ok(());
        for h in &hops {
            let gw = way_gw(h)?.or(m.gw);
            let oif = if h.oif != 0 { h.oif } else { m.oif };
            let one = fib6::Match { gw, oif, ..m };
            if let Err(f) = ns.del_route6(&one, by) {
                last = Err(f);
            }
        }
        return last;
    }
    if flags & RTM_F_CLONED != 0 {
        return Err(says(EINVAL, "Userspace can not set RTF_CACHE"));
    }
    if metric != 0 {
        e.metric = metric;
    }
    (e.proto, e.ty) = (b[5], b[7]);
    e.src = ip(RTA_PREFSRC)?.filter(|s| !s.is_unspecified());
    e.onlink = flags & RTNH_F_ONLINK != 0;
    let how = fib::How {
        create: h.flags & NLM_F_CREATE != 0,
        excl: h.flags & NLM_F_EXCL != 0,
        replace: h.flags & NLM_F_REPLACE != 0,
        append: h.flags & NLM_F_APPEND != 0,
    };
    e.metrics = metrics(&a, b)?;
    // Medium unless it is high or low.
    e.pref = match find(&a, RTA_PREF) {
        Some(&[p @ (1 | 3), ..]) => p,
        _ => 0,
    };
    e.expires = (int(RTA_EXPIRES).filter(|&t| t != u32::MAX))
        .map(|t| super::addr::now_ms() + t as u64 * 1000);
    if hops.is_empty() {
        return ns.add_route6(e, how, by);
    }
    let mut ways = Vec::new();
    for h in &hops {
        ways.push(fib6::Entry {
            gw: way_gw(h)?.or(e.gw),
            oif: if h.oif != 0 { h.oif } else { e.oif },
            onlink: e.onlink || h.flags as u32 & RTNH_F_ONLINK != 0,
            weight: h.weight,
            ..e.clone()
        });
    }
    ns.add_ways6(ways, how, by)
}

/// RTA_METRICS among the attributes `a` of `b`.
fn metrics(a: &[(u16, &[u8])], b: &[u8]) -> Result<nlcheck::Metrics, Fail> {
    match find(a, RTA_METRICS) {
        // Its place in the message.
        Some(v) => nlcheck::Metrics::parse(v, 16 + v.as_ptr() as usize - b.as_ptr() as usize),
        None => Ok(Default::default()),
    }
}

pub(super) fn route_body(r: &Route) -> Vec<u8> {
    let dlen = r.dst.map_or(0, |c| c.prefix_len());
    let mut b = alloc::vec![
        r.family,
        dlen,
        r.from.map_or(0, |s| ip_bytes(&s).len() as u8 * 8),
        r.tos,
        u8::try_from(r.table).unwrap_or(252),
        r.proto,
        r.scope,
        r.ty
    ];
    b.extend_from_slice(&r.flags.to_le_bytes());
    attr(&mut b, RTA_TABLE, &r.table.to_le_bytes());
    if let Some(d) = r.dst {
        attr(&mut b, RTA_DST, &ip_bytes(&d.address()));
    }
    if let Some(s) = r.from {
        attr(&mut b, RTA_SRC, &ip_bytes(&s));
    }
    let oif = |b: &mut Vec<u8>| {
        if r.oif != 0 {
            attr(b, RTA_OIF, &r.oif.to_le_bytes());
        }
    };
    if r.family == 10 {
        route6_attrs(&mut b, r);
        return b;
    }
    // A looked up route names the interface first (rt_fill_info), one of
    // a table last (fib_dump_info).
    let found = r.flags & RTM_F_CLONED != 0;
    if found {
        oif(&mut b);
    }
    if r.metric != 0 {
        attr(&mut b, RTA_PRIORITY, &r.metric.to_le_bytes());
    }
    r.metrics.put(&mut b);
    if let Some(s) = r.src {
        attr(&mut b, RTA_PREFSRC, &ip_bytes(&s));
    }
    if !r.hops.is_empty() {
        let mut v = Vec::new();
        for h in &r.hops {
            h.put(&mut v);
        }
        attr(&mut b, RTA_MULTIPATH, &v);
        return b;
    }
    if let Some(g) = r.gw {
        attr(&mut b, RTA_GATEWAY, &ip_bytes(&g));
    }
    if !found {
        oif(&mut b);
    }
    b
}

impl SocketOps for NetlinkSocket {
    fn stamps(&self) -> bool {
        false
    }
    fn timeouts(&self) -> &super::timeout::Timeouts {
        &self.timeouts
    }
    fn netns(&self) -> Arc<NetNs> {
        self.ns.clone()
    }
    fn bind(&self, addr: SockAddr) -> KResult<()> {
        let SockAddr::Netlink(pid, groups) = addr else {
            return Err(EINVAL);
        };
        // netlink_bind: groups only for those allowed them, then cut to
        // the family's own; netlink_realloc_groups comes before the checks.
        if groups != 0 && !self.nonroot_recv() {
            admin(&self.ns)?;
        }
        self.inner.lock().group_set |= groups != 0;
        let groups = (groups as u64 & ((1u64 << self.ngroups()) - 1)) as u32;
        // Bound already (also by a send): only to the same port id, checked
        // before rtnetlink_bind's.
        let bound = self.inner.lock().pid;
        if bound != 0 && pid != bound {
            return Err(EINVAL);
        }
        if self.proto == NETLINK_ROUTE && groups as u64 & RTNLGRP_ADMIN != 0 {
            admin(&self.ns)?;
        }
        let mut i = self.inner.lock();
        self.bind_pid(&mut i, pid)?;
        // The groups past 32 are only joined one by one.
        i.groups = i.groups >> 32 << 32 | groups as u64;
        Ok(())
    }
    fn connect(&self, addr: SockAddr, _nb: bool) -> KResult<()> {
        match addr {
            // netlink_connect: AF_UNSPEC disconnects and binds nothing.
            SockAddr::Unspec => {
                let mut i = self.inner.lock();
                i.state = 0;
                i.dst_group = 0;
                Ok(())
            }
            SockAddr::Netlink(0, groups) => {
                // Sending to a group needs NL_CFG_F_NONROOT_SEND, which
                // neither protocol has.
                if groups != 0 {
                    admin(&self.ns).map_err(|_| EPERM)?;
                }
                let mut i = self.inner.lock();
                self.bind_pid(&mut i, 0)?;
                i.state = 1;
                i.dst_group = if groups == 0 {
                    0
                } else {
                    groups.trailing_zeros() + 1
                };
                Ok(())
            }
            SockAddr::Netlink(..) => Err(ECONNREFUSED),
            _ => Err(EINVAL),
        }
    }
    fn listen(&self, _b: usize) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn accept(&self, _nb: bool) -> KResult<(Arc<dyn Node>, SockAddr)> {
        Err(EOPNOTSUPP)
    }
    fn sendto(&self, buf: &[u8], _f: u32, to: Option<SockAddr>, _nb: bool) -> KResult<usize> {
        match to {
            None | Some(SockAddr::Netlink(0, _)) => {}
            Some(SockAddr::Netlink(..)) => return Err(ECONNREFUSED),
            Some(_) => return Err(EINVAL),
        }
        {
            let mut i = self.inner.lock();
            self.bind_pid(&mut i, 0)?;
        }
        self.request(buf)?;
        Ok(buf.len())
    }
    fn recvfrom(&self, buf: &mut [u8], flags: u32, nb: bool) -> KResult<(usize, SockAddr, u32)> {
        let (n, a, f, _) = self.take(buf, flags, nb)?;
        Ok((n, a, f))
    }
    fn recvmsg(
        &self,
        buf: &mut [u8],
        flags: u32,
        nb: bool,
    ) -> KResult<(usize, SockAddr, u32, Ancillary)> {
        let (n, a, f, group) = self.take(buf, flags, nb)?;
        // All from the kernel.
        let cred = self.timeouts.opts.on(super::sockopt::PASSCRED);
        let mut anc = Ancillary {
            cred: cred.then_some([0; 3]),
            ..Default::default()
        };
        if self.inner.lock().opts & 1 << NETLINK_PKTINFO != 0 {
            let g = group.to_le_bytes().to_vec();
            anc.extra.push((SOL_NETLINK, NETLINK_PKTINFO, g));
        }
        Ok((n, a, f, anc))
    }
    fn sendmsg(
        &self,
        buf: &[u8],
        flags: u32,
        to: Option<SockAddr>,
        nb: bool,
        anc: Ancillary,
    ) -> KResult<usize> {
        if !anc.fds.is_empty() || !anc.extra.is_empty() {
            return Err(EINVAL);
        }
        self.sendto(buf, flags, to, nb)
    }
    fn shutdown(&self, _how: u32) -> KResult<()> {
        Ok(())
    }
    fn sockname(&self) -> KResult<SockAddr> {
        let i = self.inner.lock();
        Ok(SockAddr::Netlink(i.pid, i.groups as u32))
    }
    fn peername(&self) -> KResult<SockAddr> {
        // netlink_getname: the kernel, and the connected group as a mask.
        let g = self.inner.lock().dst_group;
        Ok(SockAddr::Netlink(0, if g == 0 { 0 } else { 1 << (g - 1) }))
    }
    fn filter(&self) -> Option<&super::filter::SockFilter> {
        Some(&self.filter)
    }

    fn setsockopt(&self, level: i32, name: i32, v: &[u8]) -> KResult<()> {
        if level == 1 {
            return Ok(());
        }
        if level != SOL_NETLINK {
            return Err(ENOPROTOOPT);
        }
        let val = u32_at(v, 0);
        match name {
            NETLINK_ADD_MEMBERSHIP | NETLINK_DROP_MEMBERSHIP => {
                // Only some let anyone listen (NL_CFG_F_NONROOT_RECV);
                // netlink_realloc_groups comes before the group is checked.
                if !self.nonroot_recv() {
                    admin(&self.ns)?;
                }
                self.inner.lock().group_set = true;
                if !(1..=self.ngroups()).contains(&val) {
                    return Err(EINVAL);
                }
                let bit = 1u64 << (val - 1);
                if self.proto == NETLINK_ROUTE
                    && name == NETLINK_ADD_MEMBERSHIP
                    && bit & RTNLGRP_ADMIN != 0
                {
                    admin(&self.ns)?;
                }
                let mut i = self.inner.lock();
                match name {
                    NETLINK_ADD_MEMBERSHIP => i.groups |= bit,
                    _ => i.groups &= !bit,
                }
            }
            n if NETLINK_FLAGS.contains(&n) => {
                use crate::task::cred::{CAP_NET_BROADCAST, ns_capable};
                if n == NETLINK_LISTEN_ALL_NSID && !ns_capable(&self.ns.owner, CAP_NET_BROADCAST) {
                    return Err(EPERM);
                }
                let mut i = self.inner.lock();
                match val {
                    0 => i.opts &= !(1 << n),
                    _ => i.opts |= 1 << n,
                }
                if n == NETLINK_NO_ENOBUFS && val != 0 {
                    i.congested = false;
                }
            }
            _ => return Err(ENOPROTOOPT),
        }
        Ok(())
    }
    fn getsockopt(&self, level: i32, name: i32) -> KResult<Vec<u8>> {
        Ok(match (level, name) {
            (1, 3) => int_opt(self.ty as i32), // SO_TYPE
            // SO_ERROR
            (1, 4) => match core::mem::take(&mut self.inner.lock().overrun) {
                true => int_opt(ENOBUFS.0),
                false => int_opt(0),
            },
            (1, 7) | (1, 8) => int_opt(RCVBUF as i32), // SO_SNDBUF/RCVBUF
            (1, 38) => int_opt(self.proto as i32),     // SO_PROTOCOL
            (1, 39) => int_opt(AF_NETLINK as i32),     // SO_DOMAIN
            // The whole length is told; only whole u32 words are copied
            // (`sys_getsockopt`).
            (SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS) => {
                let i = self.inner.lock();
                match i.group_set {
                    true => i.groups.to_le_bytes().to_vec(),
                    false => Vec::new(),
                }
            }
            (SOL_NETLINK, n) if NETLINK_FLAGS.contains(&n) => {
                int_opt((self.inner.lock().opts >> n & 1) as i32)
            }
            _ => return Err(ENOPROTOOPT),
        })
    }
}

impl Node for NetlinkSocket {
    fn stat(&self) -> Stat {
        Stat {
            dev: 8,
            ino: self.ino,
            mode: S_IFSOCK | 0o777,
            nlink: 1,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        self.recvfrom(buf, 0, nb).map(|r| r.0)
    }
    fn write_at(&self, _off: u64, buf: &[u8], nb: bool) -> KResult<usize> {
        self.sendto(buf, 0, None, nb)
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&PollHead)) {
        f(&self.head);
    }
    fn poll(&self) -> u16 {
        let mut ev = POLL_SEND;
        let i = self.inner.lock();
        if !i.rx.is_empty() {
            ev |= POLL_READ;
        }
        if i.overrun {
            ev |= crate::fs::POLLERR;
        }
        ev
    }
    fn as_socket(&self) -> Option<&dyn SocketOps> {
        Some(self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
