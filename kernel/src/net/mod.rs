//! Networking: virtio-net + smoltcp, polled from the timer tick. Each
//! network namespace has its own stack, ports and interfaces: the initial
//! one has `lo` and `eth0` (the NIC); a new one only `lo`, down and without
//! addresses until first brought up, as Linux. Only up interfaces' addresses
//! are on the stack.
pub mod addr;
pub mod addrconf;
pub mod cmsg;
pub mod fib;
pub mod fib6;
pub mod fibtrie;
pub mod filter;
pub mod icmp;
pub mod icmperr;
pub mod iface;
mod inroute;
pub mod ipopts;
pub mod mcast;
pub mod neigh;
pub mod netlink;
mod nlcheck;
pub mod optnames;
pub mod packet;
pub mod procnet;
pub mod ra;
pub mod reuse;
pub mod rtnotify;
pub mod rules;
pub mod scope;

/// Live sockets of every kind (Linux's sock_inode_cache objects).
pub static SOCKETS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Held by each socket: counts it in SOCKETS while it lives.
pub struct SockLive(());

impl SockLive {
    pub fn new() -> SockLive {
        SOCKETS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        SockLive(())
    }
}

impl Drop for SockLive {
    fn drop(&mut self) {
        SOCKETS.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
    }
}
pub mod raw;
pub mod rxmeta;
pub mod sockdiag;
pub mod socket;
pub mod sockopt;
pub mod tcpinfo;
pub mod timeout;
pub mod tpacket;
pub mod unix;
pub mod virtio;

use crate::sync::SpinLock;
use crate::task::wait::{WaitQueue, poll_wake};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Cidr};

pub struct Stack {
    pub iface: Interface,
    pub dev: virtio::VirtioNet,
    pub sockets: SocketSet<'static>,
    orphans: Vec<Orphan>,
    /// sock_diag's destroy notices to send once the stack is free: the
    /// SKNLGRP_* group and the message.
    pub(crate) gone: Vec<(u32, Vec<u8>)>,
    /// How many urgent bytes were announced to the connections that had any.
    urgents: alloc::collections::BTreeMap<SocketHandle, u32>,
    /// net.ipv4.tcp_max_tw_buckets
    pub tw_max: usize,
    /// Addresses in lo's subnets held by sockets: the stack takes them as its
    /// own (not shown on lo) while lo is up with the subnet and there is room.
    lo_extra: alloc::collections::BTreeMap<[u8; 4], Hold>,
    /// Which of `fib::push_routes`' lists it has.
    routes_made: u64,
    /// Which of `sync_addrs`' lists it has.
    addrs_made: u64,
    /// How recent TCP connections ended, by (remote address, remote port,
    /// local port): the peer's FIN or RST (newest last, at most 256).
    ends: alloc::collections::VecDeque<((IpAddress, u16, u16), TcpEnd)>,
    /// TCP listeners by socket inode.
    pub listen_q: alloc::collections::BTreeMap<u64, ListenQ>,
    /// UDP and TCP sockets with data queued: when it began arriving
    /// (CLOCK_REALTIME ns), for receive timestamps.
    pub arrival: alloc::collections::BTreeMap<SocketHandle, u64>,
    /// The UDP sockets' ICMP errors.
    pub errors: alloc::collections::BTreeMap<SocketHandle, alloc::sync::Weak<icmperr::Errors>>,
    /// Raw and ping sockets, by inode number.
    pub raw_errors: alloc::collections::BTreeMap<
        u64,
        (icmperr::Sends, bool, alloc::sync::Weak<icmperr::Errors>),
    >,
    /// The error queues of connecting TCP sockets.
    pub tcp_errors: alloc::collections::BTreeMap<SocketHandle, alloc::sync::Weak<icmperr::Errors>>,
    /// Those of raw and ping sockets.
    raw_heads: alloc::collections::BTreeMap<SocketHandle, alloc::sync::Weak<icmperr::Errors>>,
    /// ICMP errors from this host itself.
    unreached: Vec<smoltcp::iface::IcmpError>,
    /// TCP_USER_TIMEOUT (ms) of the TCP sockets that set one, set whenever
    /// a socket is added or retuned (see tcp_timeouts).
    pub user_to: alloc::collections::BTreeMap<SocketHandle, u64>,
    others: neigh::Others,
}

/// A TCP listener's sockets: a few spares in Listen state plus connections
/// not yet accepted.
pub struct ListenQ {
    pub ep: smoltcp::wire::IpListenEndpoint,
    /// The IP version it takes, if not both.
    pub only: Option<smoltcp::wire::IpVersion>,
    pub tune: socket::Tune,
    pub member: alloc::sync::Arc<reuse::Member>,
    pub errors: alloc::sync::Weak<icmperr::Errors>,
    pub place: smoltcp::iface::Place,
    /// listen(2) backlog: connections queued before further SYNs are dropped.
    pub max: usize,
    pub handles: Vec<SocketHandle>,
    /// The listener's options now, and each established connection's copy
    /// of them taken as its handshake completed.
    pub snap: alloc::sync::Arc<crate::sync::SpinLock<socket::Snap>>,
    pub snaps: alloc::collections::BTreeMap<SocketHandle, socket::Snap>,
}

/// Listen-state sockets kept ready per listener, so bursts of SYNs queue.
const SPARE: usize = 4;

impl ListenQ {
    /// Whether `h` holds a connection ready for accept.
    pub fn ready(s: &SocketSet<'static>, h: SocketHandle) -> bool {
        !matches!(
            s.get::<smoltcp::socket::tcp::Socket>(h).state(),
            smoltcp::socket::tcp::State::Listen | smoltcp::socket::tcp::State::SynReceived
        )
    }
}

/// Counters of a namespace: per link (`lo`, then the NIC) for
/// /proc/net/dev and netlink, protocol ones for /proc/net/snmp.
#[derive(Default)]
pub struct Stats {
    pub link: [LinkStats; 2],
    pub ip_in: AtomicU64,
    pub ip_out: AtomicU64,
    pub tcp_active: AtomicU64,
    pub tcp_passive: AtomicU64,
    pub udp_in: AtomicU64,
    pub udp_out: AtomicU64,
    /// IPv4 echo requests sent (by ping and raw sockets) and replies
    /// received by ping sockets.
    pub icmp_out_echo: AtomicU64,
    pub icmp_in_echorep: AtomicU64,
}

#[derive(Default)]
pub struct LinkStats {
    pub rx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_packets: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub tx_dropped: AtomicU64,
}

impl LinkStats {
    pub fn rx(&self, len: usize) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }
    pub fn tx(&self, len: usize) {
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(len as u64, Ordering::Relaxed);
    }
}

pub fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// Woken whenever socket state may have changed.
pub static NET_WQ: WaitQueue = WaitQueue::new();
static UP: AtomicBool = AtomicBool::new(false);
static NEXT_PORT: AtomicU16 = AtomicU16::new(0);

pub const IFF_UP: u16 = 1;
pub const IFF_LOOPBACK: u16 = 8;
pub const IFF_RUNNING: u16 = 0x40;
pub const IFF_BROADCAST: u16 = 2;
pub const IFF_MULTICAST: u16 = 0x1000;
pub const IFF_NOARP: u16 = 0x80;
pub const IFF_PROMISC: u16 = 0x100;
pub const IFF_ALLMULTI: u16 = 0x200;
/// Kept as set: IFF_DEBUG, NOTRAILERS, NOARP, MULTICAST, PORTSEL, AUTOMEDIA
/// and DYNAMIC (__dev_change_flags).
const IFF_PLAIN: u16 = 0xf0a4;

/// A network interface. Every interface of a namespace shares its stack;
/// an interface's addresses are on the stack while it is up.
#[derive(Clone)]
pub struct Link {
    pub name: &'static str,
    pub index: u32,
    pub up: bool,
    /// IFF_PROMISC and IFF_ALLMULTI only as set by hand.
    pub flags: u16,
    /// How many want all frames, and all multicast ones: those flags and
    /// packet sockets.
    pub promisc: u32,
    pub allmulti: u32,
    pub mac: [u8; 6],
    pub mtu: u32,
    /// Not disabled (conf/DEV/disable_ipv6).
    pub ipv6: bool,
    /// An IPv6 router (conf/DEV/forwarding).
    pub forwarding: bool,
    /// Router solicitations to be sent.
    pub solicit: Option<ra::Solicit>,
    pub addrs: Vec<addr::Addr>,
}

impl Link {
    /// The device's own flags, as sysfs shows them.
    pub fn raw_flags(&self) -> u16 {
        let on = |n: u32, f| if n > 0 { f } else { 0 };
        self.flags & !(IFF_RUNNING | IFF_PROMISC | IFF_ALLMULTI)
            | on(self.promisc, IFF_PROMISC)
            | on(self.allmulti, IFF_ALLMULTI)
    }
}

pub struct NetNs {
    pub id: u64,
    /// The user namespace whose CAP_NET_ADMIN governs it.
    pub owner: alloc::sync::Arc<crate::userns::UserNs>,
    stack: SpinLock<Stack>,
    pub(crate) ports: SpinLock<Vec<socket::Claim>>,
    pub links: SpinLock<Vec<Link>>,
    /// When the next address ends (`addr::Life`), in ms since boot.
    addrs_end: core::sync::atomic::AtomicU64,
    /// Notifications to send once the locks above are free.
    notes: SpinLock<Vec<rtnotify::Note>>,
    /// Held while sending those, so that they stay in order. Taken before
    /// `notes`, never with `links`, `fib` or the stack locked.
    sending: SpinLock<()>,
    /// Frames to put on the wire once `links` is free (sync_addrs).
    asks: SpinLock<Vec<Vec<u8>>>,
    /// Counts the address lists made for the stack, under `links`.
    addrs_made: core::sync::atomic::AtomicU64,
    /// The policy rules. Taken after `links`.
    rules: SpinLock<[rules::Rules; 4]>,
    /// Taken after `links` and `rules`.
    fib: SpinLock<fib::Fib>,
    /// The IPv6 routes. Taken after `links` and `fib`.
    fib6: SpinLock<fib6::Fib6>,
    /// Its inet sockets, for /proc/net.
    pub(crate) inet: SpinLock<Vec<alloc::sync::Weak<socket::InetSocket>>>,
    pub stats: alloc::sync::Arc<Stats>,
    /// Its /proc/sys/net values that differ from the defaults, by path
    /// (fs::procfs's net table); every namespace starts at the defaults.
    pub sysctl:
        SpinLock<alloc::collections::BTreeMap<alloc::string::String, alloc::string::String>>,
    /// The interfaces' neighbour settings that were set themselves.
    neigh_own: SpinLock<alloc::collections::BTreeSet<alloc::string::String>>,
    /// Held while neighbour settings are stored and given to the stack.
    /// Taken before all of these.
    conf_order: SpinLock<()>,
}

static INIT: SpinLock<Option<alloc::sync::Arc<NetNs>>> = SpinLock::new(None);
/// Every namespace, for the timer poll. Strong references, so none is freed
/// in the interrupt; ones only this list holds go when another is made.
static ALL: SpinLock<Vec<alloc::sync::Arc<NetNs>>> = SpinLock::new(Vec::new());

/// Loopback addresses, which lo gets when first brought up (as Linux).
fn lo_addrs() -> Vec<addr::Addr> {
    const IFAPROT_KERNEL_LO: u8 = 1;
    let mut v6 = addr::Addr::new(IpCidr::new(core::net::Ipv6Addr::LOCALHOST.into(), 128), "");
    v6.proto = IFAPROT_KERNEL_LO;
    alloc::vec![
        addr::Addr {
            routed: true,
            ..addr::Addr::new(IpCidr::new(Ipv4Addr::LOCALHOST.into(), 8), "lo")
        },
        v6,
    ]
}

fn lo_link(up: bool) -> Link {
    Link {
        name: "lo",
        index: 1,
        up,
        flags: IFF_LOOPBACK | if up { IFF_UP | IFF_RUNNING } else { 0 },
        promisc: 0,
        allmulti: 0,
        mac: [0; 6],
        mtu: 65536,
        ipv6: true,
        forwarding: false,
        solicit: None,
        addrs: if up { lo_addrs() } else { Vec::new() },
    }
}

fn new_stack(mut dev: virtio::VirtioNet) -> Stack {
    let mut seed = [0u8; 8];
    crate::dev::fill_random(&mut seed);
    let mut cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(dev.mac)));
    cfg.random_seed = u64::from_le_bytes(seed);
    let mut iface = Interface::new(cfg, &mut dev, now());
    let mut key = [[0u8; 8]; 2];
    key.iter_mut().for_each(|k| crate::dev::fill_random(k));
    iface.set_isn_key(key.map(u64::from_ne_bytes));
    Stack {
        iface,
        dev,
        sockets: SocketSet::new(Vec::new()),
        orphans: Vec::new(),
        gone: Vec::new(),
        urgents: Default::default(),
        tw_max: 8192,
        lo_extra: alloc::collections::BTreeMap::new(),
        others: neigh::Others::new(),
        routes_made: 0,
        addrs_made: 0,
        ends: alloc::collections::VecDeque::new(),
        listen_q: alloc::collections::BTreeMap::new(),
        arrival: alloc::collections::BTreeMap::new(),
        errors: alloc::collections::BTreeMap::new(),
        tcp_errors: alloc::collections::BTreeMap::new(),
        raw_errors: alloc::collections::BTreeMap::new(),
        raw_heads: alloc::collections::BTreeMap::new(),
        unreached: Vec::new(),
        user_to: alloc::collections::BTreeMap::new(),
    }
}

impl NetNs {
    /// The integers of a /proc/sys/net entry (its default when unset).
    pub fn sysctl_ints<const N: usize>(&self, path: &str, def: [i64; N]) -> [i64; N] {
        let mut v = def;
        if let Some(s) = self.sysctl.lock().get(path) {
            for (i, x) in s.split_whitespace().take(N).enumerate() {
                v[i] = x.parse().unwrap_or(v[i]);
            }
        }
        v
    }

    /// Ports below this need CAP_NET_BIND_SERVICE over the namespace's
    /// owner (net.ipv4.ip_unprivileged_port_start).
    pub fn prot_sock(&self) -> u16 {
        self.sysctl_ints("ipv4/ip_unprivileged_port_start", [1024])[0] as u16
    }

    /// EACCES binding `port` without CAP_NET_BIND_SERVICE where Linux
    /// requires it (inet_port_requires_bind_service).
    pub fn check_bind_port(&self, port: u16) -> crate::errno::KResult<()> {
        if port != 0
            && port < self.prot_sock()
            && !crate::task::cred::ns_capable(&self.owner, crate::task::cred::CAP_NET_BIND_SERVICE)
        {
            return Err(crate::errno::EACCES);
        }
        Ok(())
    }

    /// The next local port to try, in net.ipv4.ip_local_port_range
    /// (Linux 32768 to 60999), from a random start.
    pub fn local_port(&self) -> u16 {
        let [lo, hi] = self.sysctl_ints("ipv4/ip_local_port_range", [32768, 60999]);
        let (lo, hi) = (lo as u32, hi.max(lo) as u32);
        let span = hi - lo + 1;
        if NEXT_PORT.load(Ordering::Relaxed) == 0 {
            let mut b = [0u8; 2];
            crate::dev::fill_random(&mut b);
            let _ = NEXT_PORT.compare_exchange(
                0,
                u16::from_le_bytes(b) | 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        let n = NEXT_PORT.fetch_add(1, Ordering::Relaxed) as u32;
        (lo + n % span) as u16
    }

    /// The most connections a listener queues (net.core.somaxconn).
    pub fn somaxconn(&self) -> usize {
        self.sysctl_ints("core/somaxconn", [4096])[0].max(0) as usize
    }

    /// Whether the caller may make ICMP echo sockets: its effective or a
    /// supplementary group in net.ipv4.ping_group_range (Linux
    /// ping_init_sock); the default 1 0 admits nobody.
    pub fn ping_allowed(&self) -> bool {
        let [lo, hi] = self.sysctl_ints("ipv4/ping_group_range", [1, 0]);
        let (cred, _) = crate::task::cred::current_cred();
        let ok = |g: u32| (lo..=hi).contains(&(g as i64));
        ok(cred.egid)
            || crate::task::current()
                .process
                .groups
                .lock()
                .iter()
                .any(|&g| ok(g))
    }

    /// The counters of link `l`.
    pub fn link_stats(&self, l: &Link) -> &LinkStats {
        &self.stats.link[(l.flags & IFF_LOOPBACK == 0) as usize]
    }

    fn new(
        id: u64,
        owner: alloc::sync::Arc<crate::userns::UserNs>,
        mut dev: virtio::VirtioNet,
        links: Vec<Link>,
    ) -> alloc::sync::Arc<NetNs> {
        dev.tx.ns_id = id;
        let stats = dev.tx.stats.clone();
        let n = alloc::sync::Arc::new(NetNs {
            id,
            owner,
            stats,
            stack: SpinLock::new(new_stack(dev)),
            ports: SpinLock::new(Vec::new()),
            links: SpinLock::new(links),
            addrs_end: core::sync::atomic::AtomicU64::new(u64::MAX),
            addrs_made: core::sync::atomic::AtomicU64::new(0),
            notes: SpinLock::new(Vec::new()),
            asks: SpinLock::new(Vec::new()),
            neigh_own: Default::default(),
            conf_order: SpinLock::new(()),
            sending: SpinLock::new(()),
            rules: SpinLock::new(rules::first()),
            fib: SpinLock::new(fib::Fib::default()),
            fib6: SpinLock::new(fib6::Fib6::default()),
            inet: SpinLock::new(Vec::new()),
            sysctl: SpinLock::new(alloc::collections::BTreeMap::new()),
        });
        n.sync_addrs();
        // ALL below keeps one reference of its own.
        crate::ns::register_held(&n, crate::ns::CLONE_NEWNET, id, n.owner.id, 1);
        let old: Vec<_> = {
            let mut all = ALL.lock();
            let (keep, old) = core::mem::take(&mut *all)
                .into_iter()
                .partition(|x| alloc::sync::Arc::strong_count(x) > 1);
            *all = keep;
            all.push(n.clone());
            old
        };
        drop(old);
        n
    }

    /// A new namespace: `lo` only, down.
    pub fn create(owner: alloc::sync::Arc<crate::userns::UserNs>) -> alloc::sync::Arc<NetNs> {
        Self::new(
            crate::ns::new_id(),
            owner,
            virtio::VirtioNet::loopback(),
            alloc::vec![lo_link(false)],
        )
    }

    /// Put the interfaces' addresses on the stack. This host reaches those of
    /// a down one too, by lo.
    pub(crate) fn sync_addrs(&self) {
        let (links, made) = {
            let links = self.links.lock();
            self.note_ends(&links);
            let made = self.addrs_made.fetch_add(1, Ordering::Relaxed) + 1;
            (links.clone(), made)
        };
        let lo_up = (links.iter()).any(|l| l.up && l.flags & IFF_LOOPBACK != 0);
        let v4 = links
            .iter()
            .filter(|l| l.up || lo_up)
            .flat_map(|l| l.addrs.iter())
            .filter_map(|c| match c.cidr {
                IpCidr::Ipv4(c) if IpAddress::Ipv4(c.address()).is_unicast() => {
                    Some(c.address().octets())
                }
                _ => None,
            })
            .collect();
        let v6 = links
            .iter()
            .filter(|l| l.up || lo_up)
            .flat_map(|l| l.addrs.iter())
            .filter_map(|c| match c.cidr {
                IpCidr::Ipv6(v) if c.usable() && IpAddress::Ipv6(v.address()).is_unicast() => {
                    Some(v.address().octets())
                }
                _ => None,
            })
            .collect();
        let mut v4: Vec<[u8; 4]> = v4;
        let checking = (links.iter().flat_map(|l| &l.addrs))
            .filter_map(|a| match (a.address(), a.dad) {
                (IpAddress::Ipv6(ip), addrconf::Dad::Ask { nonce, .. }) => Some((ip, nonce)),
                _ => None,
            })
            .collect();
        let off_lo = (links.iter().filter(|l| l.flags & IFF_LOOPBACK == 0))
            .flat_map(|l| l.addrs.iter().map(|a| a.address()))
            .collect();
        let noarp = (links.iter()).any(|l| l.flags & (IFF_NOARP | IFF_LOOPBACK) == IFF_NOARP);
        let up = links.iter().filter(|l| l.up);
        let broadcast = up.flat_map(|l| l.addrs.iter().flat_map(|a| a.broadcasts()));
        let broadcast = broadcast.collect::<Vec<_>>();
        self.with(|s| {
            // Not over a newer list.
            if made < s.addrs_made {
                return;
            }
            s.addrs_made = made;
            let extra = &mut s.lo_extra;
            s.iface.update_ip_addrs(|a| {
                a.clear();
                // smoltcp holds unicast addresses only (it panics on others).
                for l in links.iter().filter(|l| l.up || lo_up) {
                    for c in l
                        .addrs
                        .iter()
                        .filter(|c| c.usable() && c.address().is_unicast())
                    {
                        // Not its subnet, if it is down.
                        let whole = match c.address() {
                            IpAddress::Ipv4(_) => 32,
                            IpAddress::Ipv6(_) => 128,
                        };
                        let _ = a.push(match l.up {
                            true => c.cidr,
                            false => IpCidr::new(c.address(), whole),
                        });
                    }
                }
                // Further addresses of lo's subnets, as many as the stack
                // has room for.
                for (k, hold) in extra.iter_mut() {
                    let ip = Ipv4Addr::from(*k);
                    // Not one that an interface has itself by now.
                    let on = lo_up && addr::on_lo(&links, ip) && !v4.contains(k);
                    hold.placed = on && a.push(held(ip)).is_ok();
                    if hold.placed {
                        v4.push(*k);
                    }
                }
            });
            s.iface.set_off_lo(off_lo);
            s.dev.set_local(v4, v6, broadcast);
            let to = HardwareAddress::Ethernet(EthernetAddress(virtio::OWN));
            s.iface.set_noarp(noarp.then_some(to));
            s.neigh_links(&links);
            s.dev.tx.checking = checking;
        });
        let asks = core::mem::take(&mut *self.asks.lock());
        if !asks.is_empty() {
            self.with(|s| {
                for f in asks {
                    s.dev.send_frame(f, false, |_| false, rxmeta::Csum::Proto);
                }
            });
        }
        self.sync_routes();
        self.send_notes();
    }

    /// Bring an interface up or down (SIOCSIFFLAGS).
    pub fn set_up(&self, index: u32, up: bool) {
        self.set_flags(index, if up { IFF_UP } else { 0 }, IFF_UP);
    }

    /// Set the flags in `mask` to those in `new` (dev_change_flags); ones
    /// that can't be changed stay.
    pub fn set_flags(&self, index: u32, new: u16, mask: u16) {
        {
            let mut links = self.links.lock();
            let Some(l) = links.iter_mut().find(|l| l.index == index) else {
                return;
            };
            let mask = mask & (IFF_PLAIN | IFF_UP | IFF_PROMISC | IFF_ALLMULTI);
            let change = (l.flags ^ new) & mask;
            if change == 0 {
                return;
            }
            l.flags ^= change;
            let count = |n: &mut u32, f| {
                if change & f != 0 {
                    *n = if new & f != 0 { *n + 1 } else { *n - 1 };
                }
            };
            count(&mut l.promisc, IFF_PROMISC);
            count(&mut l.allmulti, IFF_ALLMULTI);
            let up = l.flags & IFF_UP != 0;
            l.up = up;
            if up {
                l.flags |= IFF_RUNNING;
            } else {
                l.flags &= !IFF_RUNNING;
            }
            self.note_link(l, change as u32);
            if change & IFF_UP == 0 {
                // Nothing goes with the others.
            } else if up {
                self.note_up(l);
                // lo gets its own addresses (inetdev_event, init_loopback).
                if l.flags & IFF_LOOPBACK != 0 {
                    for a in lo_addrs() {
                        if a.v4().is_some() && !l.addrs.iter().any(|o| o.cidr == a.cidr) {
                            let _ = self.put_addr(l, a, Default::default());
                        }
                    }
                }
                self.own_addrs(l);
            } else {
                self.note_down(l);
            }
        }
        self.sync_addrs();
    }

    /// A packet socket wants all frames of an interface, or all multicast
    /// ones (`flag`), or no longer (packet_dev_mc).
    pub(super) fn want_all(&self, index: u32, flag: u16, on: bool) {
        {
            let mut links = self.links.lock();
            let Some(l) = links.iter_mut().find(|l| l.index == index) else {
                return;
            };
            let n = match flag {
                IFF_PROMISC => &mut l.promisc,
                _ => &mut l.allmulti,
            };
            *n = if on { *n + 1 } else { *n - 1 };
            if flag == IFF_PROMISC {
                self.note_link(l, flag as u32);
            }
        }
        self.send_notes();
    }

    /// Whether `ip` may be bound: an address of this namespace, or any of
    /// 127/8 (bindable even while lo is down, as Linux).
    pub fn is_local(&self, ip: smoltcp::wire::IpAddress) -> bool {
        match ip {
            smoltcp::wire::IpAddress::Ipv4(a) if a.is_loopback() => true,
            IpAddress::Ipv4(a) => {
                let links = self.links.lock();
                let own = |l: &Link| l.addrs.iter().any(|o| o.address() == ip);
                ip.is_unicast() && links.iter().any(own) || addr::on_lo(&links, a)
            }
            _ => self.with(|s| s.iface.has_ip_addr(ip)),
        }
    }

    /// Whether there is a route to `ip`: an up interface's address or
    /// subnet, or the default route (with its interface up).
    /// Set a link's MTU (Linux dev_set_mtu): loopback takes any
    /// non-negative value, Ethernet 68 to 65535.
    pub fn set_mtu(&self, index: u32, mtu: i64) -> crate::errno::KResult<()> {
        let mut links = self.links.lock();
        let l = links
            .iter_mut()
            .find(|l| l.index == index)
            .ok_or(crate::errno::ENODEV)?;
        let ok = if l.flags & IFF_LOOPBACK != 0 {
            (0..=i32::MAX as i64).contains(&mtu)
        } else {
            (68..=65535).contains(&mtu)
        };
        if !ok {
            return Err(crate::errno::EINVAL);
        }
        if l.mtu != mtu as u32 {
            l.mtu = mtu as u32;
            self.note_link(l, 0);
        }
        drop(links);
        self.send_notes();
        Ok(())
    }

    /// The interface for IPv4 multicast to `group` (ip_mc_find_dev): by
    /// index, else by one of its addresses, else the route's. None: no such
    /// interface or no route.
    pub fn mc_dev(&self, group: Ipv4Addr, addr: Ipv4Addr, ifindex: u32) -> Option<u32> {
        let links = self.links.lock();
        if ifindex != 0 {
            return links.iter().find(|l| l.index == ifindex).map(|l| l.index);
        }
        if !addr.is_unspecified() {
            let a = IpAddress::Ipv4(addr);
            return links
                .iter()
                .find(|l| {
                    l.addrs.iter().any(|c| {
                        c.address() == a
                            || (addr.is_loopback() && c.contains_addr(&a) && l.index == 1)
                    })
                })
                .map(|l| l.index);
        }
        drop(links);
        self.route(group, 0).ok().map(|h| h.oif)
    }

    /// The interface that owns local address `ip` (127/8 and ::1: lo),
    /// as Linux's local routes: where a datagram to it is received.
    pub fn owner(&self, ip: IpAddress) -> Option<u32> {
        let links = self.links.lock();
        let lo = |l: &&Link| l.flags & IFF_LOOPBACK != 0;
        let loopback = match ip {
            IpAddress::Ipv4(a) => a.is_loopback(),
            IpAddress::Ipv6(a) => a.is_loopback(),
        };
        if loopback {
            return links.iter().find(lo).map(|l| l.index);
        }
        links
            .iter()
            .find(|l| l.addrs.iter().any(|c| c.address() == ip && c.usable()))
            // All of lo's subnets are its.
            .or_else(|| match ip {
                IpAddress::Ipv4(a) if addr::on_lo(&links, a) => links.iter().find(lo),
                _ => None,
            })
            .map(|l| l.index)
    }

    /// Whether interface `index` is a loopback one.
    pub fn is_loopback_link(&self, index: u32) -> bool {
        self.links
            .lock()
            .iter()
            .any(|l| l.index == index && l.flags & IFF_LOOPBACK != 0)
    }

    /// A source address on interface `index`, as Linux's inet_select_addr
    /// at link scope: its first IPv4 address that is not host-scoped
    /// (127/8), else such an address of another interface (up or not),
    /// else its first address.
    pub fn select_v4(&self, index: u32) -> Option<Ipv4Addr> {
        let links = self.links.lock();
        let usable = |l: &Link| {
            l.addrs.iter().find_map(|c| match c.cidr {
                IpCidr::Ipv4(c) if !c.address().is_loopback() => Some(c.address()),
                _ => None,
            })
        };
        let own = links.iter().find(|l| l.index == index).and_then(usable);
        own.or_else(|| links.iter().find_map(usable)).or_else(|| {
            links
                .iter()
                .find(|l| l.index == index)?
                .addrs
                .iter()
                .find_map(|c| match c.cidr {
                    IpCidr::Ipv4(c) => Some(c.address()),
                    _ => None,
                })
        })
    }

    /// ipi_spec_dst of a packet from `src` to a group or broadcast address by
    /// interface `index`: the source of the route back (fib_compute_spec_dst).
    pub fn spec_dst(&self, src: Ipv4Addr, index: u32) -> Option<Ipv4Addr> {
        match self.is_local(IpAddress::Ipv4(src)) {
            true => Some(src),
            false => self.link_v4(index),
        }
    }

    /// An up interface's first IPv4 address.
    pub fn link_v4(&self, index: u32) -> Option<Ipv4Addr> {
        self.links
            .lock()
            .iter()
            .find(|l| l.index == index && l.up)?
            .addrs
            .iter()
            .find_map(|c| match c.cidr {
                IpCidr::Ipv4(c) => Some(c.address()),
                _ => None,
            })
    }

    pub fn link_exists(&self, index: u32) -> bool {
        self.links.lock().iter().any(|l| l.index == index)
    }

    /// Whether there is a route to `ip` for `f`, which goes there, else why not.
    pub fn routable(&self, ip: IpAddress, f: &rules::Flow) -> crate::errno::KResult<()> {
        match ip {
            IpAddress::Ipv4(_) => self.route_of(f).map(|_| ()),
            IpAddress::Ipv6(_) => self.way6(f).map(|_| ()),
        }
    }

    /// Whether `ip` is non-local and goes out of lo, that is nowhere.
    pub fn lost(&self, ip: IpAddress, f: &rules::Flow) -> bool {
        match ip {
            IpAddress::Ipv4(a) if !a.is_loopback() && self.owner(ip).is_none() => {
                (self.route_of(f)).is_ok_and(|h| h.ty != fib::LOCAL && self.is_loopback_link(h.oif))
            }
            _ => false,
        }
    }

    /// Whether `ip` is this host's, but sent to by `oif` leaves for the wire,
    /// where nobody has it.
    pub fn astray(&self, ip: IpAddress, oif: u32) -> bool {
        oif != 0 && !self.is_loopback_link(oif) && self.is_local(ip) && self.owner(ip) != Some(oif)
    }

    /// The interface that `ip` is a broadcast address of: an up one with
    /// that address range, or the default route's for 255.255.255.255.
    pub fn broadcast_dev(&self, ip: Ipv4Addr) -> Option<u32> {
        if ip.is_broadcast() {
            return self.mc_dev(ip, Ipv4Addr::UNSPECIFIED, 0);
        }
        let links = self.links.lock();
        let has = |l: &&Link| l.addrs.iter().any(|a| a.broadcasts().any(|b| b == ip));
        links.iter().find(|l| l.up && has(l)).map(|l| l.index)
    }

    /// Whether a socket may bind to `ip` as a broadcast address.
    pub fn is_broadcast(&self, ip: IpAddress) -> bool {
        matches!(ip, IpAddress::Ipv4(a) if a.is_broadcast() || self.broadcast_dev(a).is_some())
    }

    /// Run `f` on the stack, then push any resulting packets out.
    pub fn with<R>(&self, f: impl FnOnce(&mut Stack) -> R) -> R {
        let (r, changed, gone) = {
            let mut s = self.stack.lock();
            let r = f(&mut s);
            let changed = s.poll();
            (r, changed, core::mem::take(&mut s.gone))
        };
        let told = !gone.is_empty();
        for (group, m) in gone {
            netlink::publish_diag(self.id, group, &m);
        }
        if changed || told {
            wake();
        }
        r
    }
}

impl NetNs {
    /// The MTU of the device that `flow` to `dest` leaves by.
    pub(crate) fn path_mtu(&self, dest: IpAddress, flow: &rules::Flow) -> u32 {
        let (dev, v4) = match dest {
            IpAddress::Ipv4(_) => (self.route_of(flow).ok().map(|h| h.oif), true),
            IpAddress::Ipv6(_) => (self.way6(flow).ok().map(|e| e.oif), false),
        };
        self.dev_mtu(dev.unwrap_or(flow.oif), v4)
    }

    /// The MTU of device `index`, at most what an IPv4 packet can have.
    pub(crate) fn dev_mtu(&self, index: u32, v4: bool) -> u32 {
        let links = self.links.lock();
        let mtu = links.iter().find(|l| l.index == index).map(|l| l.mtu);
        mtu.map_or(65535, |m| if v4 { m.min(65535) } else { m })
    }
}

/// The initial network namespace.
pub fn init_ns() -> alloc::sync::Arc<NetNs> {
    INIT.lock().clone().expect("network not initialized")
}

/// The caller's network namespace.
pub fn current() -> alloc::sync::Arc<NetNs> {
    if crate::task::has_current() {
        crate::task::current().process.ns.lock().net.clone()
    } else {
        init_ns()
    }
}

/// Keep IPv4 total lengths (including TCP segments) within 16 bits.
const STACK_MTU: usize = u16::MAX as usize;

pub const LOCAL_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);

pub(super) fn now() -> Instant {
    Instant::from_micros((crate::arch::time::monotonic_ns() / 1000) as i64)
}

/// TCP timestamps: milliseconds from a random start, so as not to tell how
/// long the machine has been up.
fn tcp_clock() -> u32 {
    static START: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    if START.load(Ordering::Relaxed) == 0 {
        let mut b = [0u8; 4];
        crate::dev::fill_random(&mut b);
        let new = u32::from_le_bytes(b) | 1;
        let _ = START.compare_exchange(0, new, Ordering::Relaxed, Ordering::Relaxed);
    }
    let start = START.load(Ordering::Relaxed);
    // 0 stands for none.
    (now().total_millis() as u32).wrapping_add(start).max(1)
}

pub fn ephemeral_port() -> u16 {
    if NEXT_PORT.load(Ordering::Relaxed) == 0 {
        let mut b = [0u8; 2];
        crate::dev::fill_random(&mut b);
        let _ = NEXT_PORT.compare_exchange(
            0,
            49152 + u16::from_le_bytes(b) % 8192,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
    let p = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    if p >= 65000 {
        NEXT_PORT.store(49152, Ordering::Relaxed);
    }
    p
}

pub fn init() {
    let owner = crate::userns::init();
    let Some(dev) = virtio::VirtioNet::probe() else {
        crate::kprintln!("net: no virtio-net device");
        *INIT.lock() = Some(NetNs::new(
            crate::ns::INIT_NET_ID,
            owner,
            virtio::VirtioNet::loopback(),
            alloc::vec![lo_link(true)],
        ));
        UP.store(true, Ordering::Release);
        return;
    };
    let mut eth = addr::Addr::new(IpCidr::new(LOCAL_IP.into(), 24), "eth0");
    eth.broadcast = eth.subnet_broadcast().unwrap_or(eth.broadcast);
    eth.routed = true;
    let eth0 = Link {
        name: "eth0",
        index: 2,
        up: true,
        flags: IFF_UP | IFF_RUNNING | IFF_BROADCAST | IFF_MULTICAST,
        promisc: 0,
        allmulti: 0,
        mac: dev.mac,
        mtu: 1500,
        ipv6: true,
        forwarding: false,
        solicit: None,
        addrs: alloc::vec![eth],
    };
    let n = NetNs::new(
        crate::ns::INIT_NET_ID,
        owner,
        dev,
        alloc::vec![lo_link(true), eth0],
    );
    let mut default = fib::Entry::new(Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0));
    default.gw = Some(Ipv4Addr::new(10, 0, 2, 2));
    let how = fib::How {
        create: true,
        excl: false,
        replace: false,
        append: false,
    };
    n.add_route(default, how, Default::default())
        .expect("default route");
    n.conf6_changed(true);
    *INIT.lock() = Some(n);
    UP.store(true, Ordering::Release);
    crate::kprintln!("net: {}/24 via 10.0.2.2", LOCAL_IP);
}

pub fn is_up() -> bool {
    UP.load(Ordering::Acquire)
}

/// A TCP socket closed by its program that is finishing its shutdown.
struct Orphan {
    h: SocketHandle,
    /// The 127/8 addresses it still holds.
    held: Vec<Ipv4Addr>,
    who: (u32, bool),
    /// Keeps its port claimed.
    tie: Arc<()>,
    /// What its destroy notice says, until sent: as Linux frees the socket
    /// once it waits for the peer's FIN or is in TIME-WAIT, or closed.
    note: Option<sockdiag::GoneNote>,
}

impl Stack {
    /// A listener is gone: reset the connections nobody accepted. `of`:
    /// the listener, as its destroy notice has it.
    pub(crate) fn drop_listener(&mut self, ino: u64, of: &sockdiag::GoneNote) {
        use smoltcp::socket::tcp;
        for h in self
            .listen_q
            .remove(&ino)
            .into_iter()
            .flat_map(|q| q.handles)
        {
            let t = self.sockets.get_mut::<tcp::Socket>(h);
            if matches!(t.state(), tcp::State::Listen | tcp::State::Closed) {
                self.sockets.remove(h);
            } else {
                // A handshake not yet done is a request sock: freed unheard.
                let heard = of.heard && t.state() != tcp::State::SynReceived;
                // inet_child_forget: tcp_disconnect, which keeps the source
                // only if the listener was bound to it, and forgets the peer's
                // port; its sequence moves past the peer's window.
                let remote = t.remote_endpoint();
                let window = t.info().remote_window as u32;
                // Its path: lo's for a peer of ours.
                let info = remote.map(|r| {
                    let ours = matches!(r.addr, IpAddress::Ipv4(a) if a.is_loopback())
                        || self.iface.has_ip_addr(r.addr);
                    let pmtu = if ours { 65535 } else { 1500 };
                    let hdr = if r.addr.version() == smoltcp::wire::IpVersion::Ipv6 {
                        60
                    } else {
                        40
                    };
                    tcpinfo::disconnected(tcpinfo::connection(
                        tcp::State::Closed,
                        &t.info(),
                        pmtu,
                        hdr,
                        now(),
                    ))
                });
                t.abort();
                if let Some(r) = remote.filter(|_| heard) {
                    let n = sockdiag::GoneNote {
                        remote: smoltcp::wire::IpEndpoint::new(r.addr, 0),
                        cookie: sockopt::new_cookie(),
                        ..of.clone()
                    };
                    self.gone.push(n.message(7, 0, window + 2, info));
                }
                self.orphan(h, Vec::new(), (0, false), None); // until the RST is out
            }
        }
    }

    /// net.ipv4.tcp_timestamps, which counts as a SYN arrives.
    pub fn set_stamps(&mut self, on: bool) {
        for q in self.listen_q.values_mut() {
            q.tune.stamps = on;
            for &h in &q.handles {
                q.tune.stamp(self.sockets.get_mut(h));
            }
        }
    }

    /// net.ipv4.tcp_window_scaling, which counts as a SYN arrives: for the
    /// listeners' coming connections.
    pub fn set_win_scaling(&mut self, on: bool) {
        for q in self.listen_q.values_mut() {
            q.tune.win_scaling = on;
            for &h in &q.handles {
                self.sockets
                    .get_mut::<smoltcp::socket::tcp::Socket>(h)
                    .set_win_scaling(on);
            }
        }
    }

    /// Keep listeners' Listen-state sockets in line with their backlog:
    /// up to SPARE of them, but never more than the free accept-queue room,
    /// so a full queue admits no new connection (queued ones are kept).
    pub fn refill(&mut self) {
        use smoltcp::socket::tcp;
        let socks = &mut self.sockets;
        let user_to = &mut self.user_to;
        let ends = &mut self.ends;
        for q in self.listen_q.values_mut() {
            let idle = |s: &SocketSet<'static>, h: SocketHandle| {
                s.get::<tcp::Socket>(h).state() == tcp::State::Listen
            };
            let listening = q.handles.iter().filter(|&&h| idle(socks, h)).count();
            let queued = q.handles.len() - listening;
            // Linux admits backlog + 1 connections (acceptq full: > backlog).
            let want = SPARE.min((q.max + 1).saturating_sub(queued));
            if listening > want {
                let mut extra = listening - want;
                q.handles.retain(|&h| {
                    if extra > 0 && idle(socks, h) {
                        extra -= 1;
                        socks.remove(h);
                        false
                    } else {
                        true
                    }
                });
            }
            // Connections just established copy the listener's options.
            for &h in &q.handles {
                if !q.snaps.contains_key(&h) && ListenQ::ready(socks, h) {
                    let own = q.snap.lock().clone().own();
                    let t = socks.get_mut::<tcp::Socket>(h);
                    t.set_filter(own.filter.for_tcp());
                    // A new connection: how an earlier one between the same
                    // ends ended says nothing of it.
                    if let (Some(l), Some(r)) = (t.local_endpoint(), t.remote_endpoint()) {
                        ends.retain(|e| e.0 != (r.addr, r.port, l.port));
                    }
                    q.snaps.insert(h, own);
                }
            }
            for _ in listening..want {
                let mut t = socket::InetSocket::new_tcp(q.tune);
                t.set_filter(q.snap.lock().filter.for_tcp());
                if t.listen(q.ep).is_err() {
                    break;
                }
                t.set_only(q.only);
                t.set_listener(q.member.ino);
                t.set_device(q.member.device.clone());
                let h = socks.add(t);
                q.tune.note_user_timeout(user_to, h);
                q.handles.push(h);
            }
        }
        self.iface
            .set_listeners(self.listen_q.values().map(|q| smoltcp::iface::Listener {
                at: q.ep,
                only: q.only,
                id: q.member.ino,
                device: q.member.device.clone(),
                place: q.place,
                choose: q.member.clone(),
            }));
    }

    /// Linux TCP timeouts, which smoltcp's single socket timeout (counted
    /// from the last segment received) can only express per state: a
    /// connection attempt gives up after the SYN retries (TCP_SYNCNT, or
    /// tcp_syn_retries: 131 s) and unacknowledged data or FIN after the retransmissions
    /// (tcp_retries2, ~15 min); an idle connection never times out.
    ///
    /// TCP_USER_TIMEOUT replaces the retries' limits: while a connection
    /// attempt, data or a FIN waits for the peer, it gives up after that
    /// long without hearing from it (tcp_write_timeout's user timeout), or
    /// after the first probe of a zero window (tcp_probe_timer's).
    /// smoltcp counts from the peer's last packet, Linux from the oldest
    /// unacknowledged data: a peer that keeps sending without
    /// acknowledging ours lasts longer here.
    fn tcp_timeouts(&mut self) {
        use smoltcp::socket::tcp::State;
        use smoltcp::time::Duration;
        let live: alloc::collections::BTreeSet<SocketHandle> =
            self.sockets.iter().map(|(h, _)| h).collect();
        self.user_to.retain(|h, _| live.contains(h));
        for (h, s) in self.sockets.iter_mut() {
            let smoltcp::socket::Socket::Tcp(t) = s else {
                continue;
            };
            let waits = matches!(
                t.state(),
                State::SynSent
                    | State::SynReceived
                    | State::FinWait1
                    | State::Closing
                    | State::LastAck
            ) || (t.state() == State::Established || t.state() == State::CloseWait)
                && t.send_queue() > 0;
            let user = self.user_to.get(&h).copied().filter(|_| waits);
            // The first wait, and what is left of the last.
            let longest = Duration::from_millis(2 * t.limits.rto_max as u64);
            let want = match t.state() {
                _ if user.is_some() => user.map(Duration::from_millis),
                // The stack counts the retries and probes; this is for what
                // it doesn't.
                State::SynSent => Some(t.limits.end(true) + longest),
                State::SynReceived => Some(Duration::from_secs(127)),
                State::FinWait1 | State::Closing | State::LastAck if !t.is_probing() => {
                    Some(t.limits.end(false) + longest)
                }
                _ if t.is_probing() => None,
                _ if t.send_queue() > 0 => Some(t.limits.end(false) + longest),
                _ => None,
            };
            if t.timeout() != want {
                t.set_timeout(want);
            }
            t.set_probe_timeout(user.map(Duration::from_millis));
        }
    }

    /// Take a hold on `a`, an address of lo's subnets: the first puts it on
    /// the stack if lo is up (`on`), or fails with EADDRNOTAVAIL when the
    /// stack has no room (smoltcp's address list is fixed-size).
    pub(crate) fn hold_lo(&mut self, a: Ipv4Addr, on: bool) -> crate::errno::KResult<()> {
        let k = a.octets();
        if let Some(h) = self.lo_extra.get_mut(&k) {
            h.count += 1;
            return Ok(());
        }
        let placed = on && !self.iface.has_ip_addr(a);
        if placed {
            let mut ok = false;
            self.iface.update_ip_addrs(|v| {
                ok = v.push(held(a)).is_ok();
            });
            if !ok {
                return Err(crate::errno::EADDRNOTAVAIL);
            }
            self.dev.add_local(k);
        }
        self.lo_extra.insert(k, Hold { count: 1, placed });
        Ok(())
    }

    /// Drop a hold taken by hold_lo; the last takes the address off the stack
    /// again, unless an interface has it.
    pub(crate) fn release_lo(&mut self, a: Ipv4Addr) {
        let k = a.octets();
        let Some(h) = self.lo_extra.get_mut(&k) else {
            return;
        };
        h.count -= 1;
        if h.count > 0 {
            return;
        }
        if self.lo_extra.remove(&k).is_some_and(|h| h.placed) {
            let c = held(a);
            self.iface.update_ip_addrs(|v| v.retain(|x| *x != c));
            self.dev.remove_local(k);
        }
    }

    fn note_end(&mut self, k: (IpAddress, u16, u16), how: TcpEnd) {
        if let Some(e) = self.ends.iter_mut().find(|e| e.0 == k) {
            e.1 = how;
            return;
        }
        if self.ends.len() >= 256 {
            self.ends.pop_front();
        }
        self.ends.push_back((k, how));
    }

    /// SOCK_DESTROY of a connection not yet accepted (tcp_abort): reset, and
    /// ECONNABORTED for the program that accepts it. Only if `h` is still
    /// that connection, waiting in a backlog: a slot is reused once freed.
    pub(crate) fn abort_child(
        &mut self,
        h: SocketHandle,
        local: smoltcp::wire::IpEndpoint,
        remote: smoltcp::wire::IpEndpoint,
    ) -> bool {
        let waiting = (self.listen_q.values()).any(|q| q.handles.contains(&h))
            && ListenQ::ready(&self.sockets, h);
        if !waiting {
            return false;
        }
        let t = self.sockets.get_mut::<smoltcp::socket::tcp::Socket>(h);
        if t.local_endpoint() != Some(local) || t.remote_endpoint() != Some(remote) {
            return false;
        }
        t.abort();
        self.note_end(
            (remote.addr, remote.port, local.port),
            TcpEnd::Error(crate::errno::ECONNABORTED),
        );
        true
    }

    /// How the connection (remote endpoint, local port) ended, if seen.
    pub(crate) fn tcp_end(&self, remote: smoltcp::wire::IpEndpoint, port: u16) -> Option<TcpEnd> {
        let k = (remote.addr, remote.port, port);
        self.ends.iter().rev().find(|e| e.0 == k).map(|e| e.1)
    }

    /// A new connection between the two: how the last one ended says nothing.
    pub(crate) fn forget_end(&mut self, remote: smoltcp::wire::IpEndpoint, port: u16) {
        self.ends
            .retain(|e| e.0 != (remote.addr, remote.port, port));
    }

    /// Record connections the peer has closed (states past its FIN) and
    /// resets received, so a socket smoltcp has since reset (TIME-WAIT's
    /// end, a RST, a timeout) can tell EOF from ECONNRESET and ETIMEDOUT.
    fn note_ends(&mut self) {
        use smoltcp::socket::tcp::State;
        let mut fins = Vec::new();
        for (_, s) in self.sockets.iter() {
            if let smoltcp::socket::Socket::Tcp(t) = s
                && matches!(
                    t.state(),
                    State::CloseWait | State::LastAck | State::Closing | State::TimeWait
                )
                && let (Some(r), Some(l)) = (t.remote_endpoint(), t.local_endpoint())
            {
                fins.push((r.addr, r.port, l.port));
            }
        }
        for k in fins {
            if !self.ends.iter().any(|e| e.0 == k && e.1 == TcpEnd::Fin) {
                self.note_end(k, TcpEnd::Fin);
            }
        }
        for k in self.dev.take_rsts() {
            self.note_end(k, TcpEnd::Rst);
        }
    }

    /// An orphaned TCP socket keeps `held` until its shutdown is done.
    /// `who`: its owner, and whether it is an IPv6 one.
    /// `note`: its destroy notice, to send as Linux would free it.
    pub(crate) fn orphan(
        &mut self,
        h: SocketHandle,
        held: Vec<Ipv4Addr>,
        who: (u32, bool),
        note: Option<sockdiag::GoneNote>,
    ) -> Arc<()> {
        let tie = Arc::new(());
        let o = Orphan {
            h,
            held,
            who,
            tie: tie.clone(),
            note,
        };
        self.orphans.push(o);
        tie
    }

    /// The destroy notices of orphans that Linux would have freed: those
    /// waiting for the peer's FIN, in TIME-WAIT or closed.
    fn tell_gone(&mut self) {
        use smoltcp::socket::tcp::State::*;
        for o in &mut self.orphans {
            let Some(n) = &mut o.note else { continue };
            let t = self.sockets.get::<smoltcp::socket::tcp::Socket>(o.h);
            let state = t.state();
            n.fin |= matches!(state, CloseWait | LastAck | Closing | TimeWait);
            if !matches!(state, FinWait2 | TimeWait | Closed) {
                continue;
            }
            let rq = t.recv_queue() as u32 + n.fin as u32;
            let wq = t.send_queue() as u32;
            let info = tcpinfo::connection(Closed, &t.info(), n.pmtu, n.hdr, now());
            let m = n.message(7, rq, wq, Some(info));
            self.gone.push(m);
            o.note = None;
        }
    }

    /// Tell owners of new urgent data (sk_send_sigurg), once the stack isn't
    /// locked.
    fn note_urgents(&mut self) -> bool {
        use smoltcp::socket::Socket;
        let mut any = false;
        let old = core::mem::take(&mut self.urgents);
        for (h, s) in self.sockets.iter() {
            let Socket::Tcp(t) = s else { continue };
            if t.urgent_count == 0 {
                continue;
            }
            self.urgents.insert(h, t.urgent_count);
            if old.get(&h) == Some(&t.urgent_count) {
                continue;
            }
            any = true;
            let Some(e) = self.tcp_errors.get(&h).and_then(|w| w.upgrade()) else {
                continue;
            };
            let o = *e.owner.lock();
            if o.id != 0 {
                URGENT.lock().push(o);
            }
        }
        any
    }

    /// Tell the sockets' epoll files what happened. Whether anything did.
    fn tell(&mut self) -> bool {
        use smoltcp::socket::{Events, Socket};
        let mut any = false;
        let mut opened = Vec::new();
        for (h, s) in self.sockets.iter_mut() {
            let (events, errors) = match s {
                Socket::Tcp(t) => (&mut t.events, &self.tcp_errors),
                Socket::Udp(u) => (&mut u.events, &self.errors),
                Socket::Raw(r) => (&mut r.events, &self.raw_heads),
                #[allow(unreachable_patterns)]
                _ => continue,
            };
            let e = core::mem::take(events);
            if e == Events::default() {
                continue;
            }
            any = true;
            if e.opened {
                opened.push(h);
            }
            let Some(to) = errors.get(&h).and_then(|w| w.upgrade()) else {
                continue;
            };
            if e.state {
                to.head.tell(0);
            }
            if e.data {
                to.head.tell(DATA_READY);
            }
            if e.room {
                to.head.tell(crate::fs::POLL_SEND);
            }
        }
        for h in opened {
            let l = self.listen_q.values().find(|q| q.handles.contains(&h));
            if let Some(e) = l.and_then(|q| q.errors.upgrade()) {
                e.head.tell(DATA_READY);
            }
        }
        any
    }

    /// Add a raw or ping socket's handle.
    pub fn add_raw(
        &mut self,
        u: smoltcp::socket::raw::Socket<'static>,
        errors: &alloc::sync::Arc<icmperr::Errors>,
    ) -> SocketHandle {
        let h = self.sockets.add(u);
        self.raw_heads.retain(|_, w| w.strong_count() > 0);
        self.raw_heads
            .insert(h, alloc::sync::Arc::downgrade(errors));
        h
    }

    /// Leave of connections in TIME-WAIT only what `TimeWait` has, as Linux,
    /// whether or not their programs have closed them.
    fn time_waits(&mut self) {
        use smoltcp::socket::{Socket, tcp::State};
        self.iface.end_time_waits(now());
        for (h, s) in self.sockets.iter_mut() {
            let Socket::Tcp(t) = s else { continue };
            if t.state() != State::TimeWait {
                continue;
            }
            let Some(mut w) = t.time_wait(now()) else {
                continue;
            };
            let of = self.tcp_errors.get(&h).and_then(|w| w.upgrade());
            w.v6 = of.is_some_and(|e| e.v6());
            if let Some(o) = self.orphans.iter().find(|o| o.h == h) {
                (w.v6, w.tie) = (o.who.1, o.tie.clone());
            }
            if self.iface.time_waits().len() < self.tw_max {
                self.iface.keep_time_wait(w);
            }
        }
    }

    /// Local ports not to be picked for a connection to `remote`: those of
    /// others to it that are ending, unless their ports may be used again:
    /// after `reuse` ms (tcp_twsk_unique).
    pub(crate) fn busy_ports(
        &mut self,
        remote: smoltcp::wire::IpEndpoint,
        reuse: Option<u64>,
    ) -> alloc::collections::BTreeSet<u16> {
        use smoltcp::socket::tcp::Socket;
        let at = now();
        let again = |w: &smoltcp::socket::tcp::TimeWait| {
            w.stamped() && reuse.is_some_and(|ms| (at - w.since).total_millis() >= ms)
        };
        let ending = self.orphans.iter().filter_map(|o| {
            let t = self.sockets.get::<Socket>(o.h);
            (t.remote_endpoint() == Some(remote)).then(|| t.local_endpoint())?
        });
        let mut busy: alloc::collections::BTreeSet<_> = ending.map(|e| e.port).collect();
        let waits = self.iface.time_waits().values();
        busy.extend(
            waits
                .filter(|w| w.remote == remote && !again(w))
                .map(|w| w.local.port),
        );
        busy
    }

    /// Make way for a connection between the two: false if there is one, or
    /// one in TIME-WAIT its successor couldn't be told from; else where to
    /// start, if it follows one.
    pub(crate) fn take_over(
        &mut self,
        local: smoltcp::wire::IpEndpoint,
        remote: smoltcp::wire::IpEndpoint,
    ) -> Result<Option<u32>, ()> {
        use smoltcp::socket::Socket;
        let same = |s: &Socket| match s {
            Socket::Tcp(t) if t.state() != smoltcp::socket::tcp::State::Closed => {
                (t.local_endpoint(), t.remote_endpoint()) == (Some(local), Some(remote))
            }
            _ => false,
        };
        if self.sockets.iter().any(|(_, s)| same(s)) {
            return Err(());
        }
        let (k, waits) = ((local, remote), self.iface.time_waits());
        match waits.get(&k) {
            None => Ok(None),
            Some(w) if !w.stamped() => Err(()),
            Some(w) => {
                let isn = w.next_isn();
                waits.remove(&k);
                Ok(Some(isn))
            }
        }
    }

    /// SOCK_DESTROY of a connection in TIME-WAIT, or an orphan waiting for
    /// a FIN (tcp_abort of a timewait socket): gone, with nothing sent.
    pub(crate) fn forget_time_wait(
        &mut self,
        local: smoltcp::wire::IpEndpoint,
        remote: smoltcp::wire::IpEndpoint,
    ) {
        self.iface.time_waits().remove(&(local, remote));
        use smoltcp::socket::tcp::{Socket, State};
        for o in &self.orphans {
            let t = self.sockets.get_mut::<Socket>(o.h);
            if t.state() == State::FinWait2
                && t.local_endpoint() == Some(local)
                && t.remote_endpoint() == Some(remote)
            {
                t.forget();
            }
        }
    }

    /// The connections closed by their programs that aren't over, with their
    /// owners.
    pub(crate) fn orphans(
        &self,
        v6: bool,
    ) -> impl Iterator<Item = (&smoltcp::socket::tcp::Socket<'static>, u32)> {
        let these = self.orphans.iter().filter(move |o| o.who.1 == v6);
        these.map(|o| (self.sockets.get(o.h), o.who.0))
    }

    /// Send what waited for neighbours that have answered; what waited for
    /// the others comes back as ICMP errors from this host (arp_error_report,
    /// ndisc_error_report).
    fn neighbours(&mut self) {
        use smoltcp::iface::Outcome;
        for (id, end) in self.iface.take_settled() {
            let to = match end {
                Outcome::Send(a) => Some(a.0),
                _ => None,
            };
            let left = self.dev.tx.settle(id, to);
            if end == Outcome::Unreached {
                let errors = left.iter().filter_map(|f| icmperr::no_host(&f[14..]));
                self.unreached.extend(errors);
            }
        }
    }

    /// Give the ICMP errors received to the sockets they are for.
    fn icmp_errors(&mut self) -> bool {
        let mut got = self.iface.take_icmp_errors();
        got.append(&mut self.unreached);
        if got.is_empty() {
            return false;
        }
        self.errors.retain(|_, w| w.strong_count() > 0);
        let mut any = false;
        self.tcp_errors.retain(|_, w| w.strong_count() > 0);
        for m in &got {
            let Some(mut e) = icmperr::parse(m) else {
                continue;
            };
            e.came_by_lo = matches!(m.src, IpAddress::Ipv4(a) if a.is_loopback())
                || self.iface.ip_addrs().iter().any(|c| c.address() == m.src);
            e.own_on_lo = e.came_by_lo && !self.iface.off_lo().contains(&e.from.addr);
            any |= self.raw_error(&e);
            if e.for_ping() {
                continue;
            }
            if let Some(seq) = e.seq {
                any |= self.tcp_error(&e, seq);
                continue;
            }
            if e.proto != icmperr::UDP {
                continue;
            }
            // The socket a datagram back would go to.
            let mut to: Option<(u32, alloc::sync::Arc<icmperr::Errors>)> = None;
            for (&h, w) in &self.errors {
                let u = self.sockets.get::<smoltcp::socket::udp::Socket>(h);
                let at = u.endpoint();
                if u.is_unbound()
                    || at.port != e.from.port
                    || at.addr.is_some_and(|a| a != e.from.addr)
                {
                    continue;
                }
                if let Some(s) = w.upgrade()
                    && let Some(n) = s.score(&e, at.addr.is_some())
                    && to.as_ref().is_none_or(|t| n > t.0)
                {
                    to = Some((n, s));
                }
            }
            if let Some((_, s)) = to {
                s.deliver(&e);
                any = true;
            }
        }
        any
    }

    /// Tell raw sockets of an error, and the ping socket that sent it.
    fn raw_error(&self, e: &icmperr::Report) -> bool {
        use icmperr::Sends;
        let echo = if e.is_v6() { 58 } else { 1 };
        let (mut any, mut found) = (false, false);
        // Of ping sockets with one identifier the newest hears it (Linux:
        // the last bound).
        for (sends, v6, w) in self.raw_errors.values().rev() {
            let Some(s) = w.upgrade().filter(|_| *v6 == e.is_v6()) else {
                continue;
            };
            match *sends {
                // Nothing is for IPPROTO_RAW (icmp_socket_deliver,
                // icmpv6_notify).
                Sends::Raw(255) => {}
                Sends::Raw(p) if p == e.proto && !e.for_ping() => any |= s.raw(e),
                Sends::Pings if e.proto == echo && !found => found = s.ping(e),
                _ => {}
            }
        }
        any || found
    }

    /// An error about a TCP segment: it ends an attempt to connect. A
    /// connection goes on, and the error is kept for when it times out
    /// (tcp_v4_err, tcp_v6_err).
    fn tcp_error(&mut self, e: &icmperr::Report, seq: u32) -> bool {
        if e.errno == crate::errno::EMSGSIZE {
            return false;
        }
        let of = self.sockets.iter_mut().find_map(|(h, s)| match s {
            smoltcp::socket::Socket::Tcp(t) => (t.local_endpoint() == Some(e.from)
                && t.remote_endpoint() == Some(e.to))
            .then_some((h, t)),
            _ => None,
        });
        let Some((h, t)) = of else {
            return false;
        };
        let errors = self.tcp_errors.get(&h).and_then(|w| w.upgrade());
        if errors.as_ref().is_some_and(|s| !s.hears_tcp(e)) {
            return false;
        }
        if t.hears_error(seq) {
            let told = errors.is_some_and(|s| s.connected(e));
            if !told {
                t.set_soft_error(e.errno.0);
            }
            return told;
        }
        if !t.give_up(seq) {
            return false;
        }
        if let Some(s) = errors {
            s.connect_failed(e);
        }
        let k = (e.to.addr, e.to.port, e.from.port);
        self.note_end(k, TcpEnd::Error(e.errno));
        true
    }

    /// Stamp sockets whose receive queue has become non-empty; forget the
    /// empty and the removed ones.
    fn note_arrivals(&mut self) {
        use smoltcp::socket::Socket;
        let t = crate::arch::time::realtime_ns();
        let old = core::mem::take(&mut self.arrival);
        for (h, sock) in self.sockets.iter() {
            let queued = match sock {
                Socket::Udp(u) => u.recv_queue(),
                Socket::Tcp(c) => c.recv_queue(),
                _ => 0,
            };
            if queued > 0 {
                self.arrival.insert(h, old.get(&h).copied().unwrap_or(t));
            }
        }
    }

    fn poll(&mut self) -> bool {
        let mut changed = false;
        self.tcp_timeouts();
        self.refill();
        for _ in 0..64 {
            let r = self.iface.poll(now(), &mut self.dev, &mut self.sockets);
            self.neighbours();
            self.refill();
            match r {
                PollResult::SocketStateChanged => changed = true,
                PollResult::None if self.dev.looped_pending() => {}
                PollResult::None => break,
            }
        }
        changed |= self.icmp_errors();
        self.note_ends();
        self.note_arrivals();
        changed |= self.note_urgents();
        changed |= self.tell();
        self.tell_gone();
        self.time_waits();
        // Reap orphaned sockets once fully closed.
        let socks = &mut self.sockets;
        let mut freed = Vec::new();
        self.orphans.retain_mut(|Orphan { h, held, .. }| {
            let s = socks.get::<smoltcp::socket::tcp::Socket>(*h);
            if matches!(s.state(), smoltcp::socket::tcp::State::Closed) {
                socks.remove(*h);
                freed.append(held);
                false
            } else {
                true
            }
        });
        for a in freed {
            self.release_lo(a);
        }
        changed
    }
}

/// Owners to get SIGURG.
static URGENT: SpinLock<Vec<crate::fasync::Fown>> = SpinLock::new(Vec::new());

/// What a socket tells its epoll files when data arrives (sock_def_readable).
const DATA_READY: u16 = crate::fs::POLL_READ | crate::fs::POLLPRI | crate::fs::POLLRDBAND;

pub(crate) fn wake() {
    let urgent = core::mem::take(&mut *URGENT.lock());
    urgent.iter().for_each(crate::fasync::send_sigurg);
    NET_WQ.wake_all();
    poll_wake();
    crate::fasync::recheck();
}

/// How long the timer interrupt may work for the neighbours on the
/// namespaces' lo, in ns: what is left, and what each tick (1 ms) adds. Any
/// user can have many namespaces full of them. What a pass takes too long is
/// made up for before the next.
static LO_LEFT: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);
const LO_SHARE: i64 = 50_000;
/// The namespace that comes first in this.
static LO_FIRST: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Timer-tick poll (interrupt context), on one CPU.
pub fn tick() {
    use crate::arch::time::monotonic_raw_ns;
    if !is_up() {
        return;
    }
    packet::tick();
    let Some(all) = ALL.try_lock() else { return };
    let mut changed = false;
    // `all` keeps these from being freed here, too: it drops only what
    // nobody else holds.
    let (mut due, mut told, mut gone) = (Vec::new(), Vec::new(), Vec::new());
    let mut left = (LO_LEFT.load(Ordering::Relaxed) + LO_SHARE).min(LO_SHARE);
    let first = LO_FIRST.load(Ordering::Relaxed) % all.len().max(1);
    let mut put_off = None;
    for i in (first..all.len()).chain(0..first) {
        let n = &all[i];
        let mut claims = false;
        let links = n.links.try_lock().map(|l| neigh::indexes(&l));
        if let Some(mut s) = n.stack.try_lock() {
            changed |= s.poll();
            if !s.gone.is_empty() {
                gone.push((n.clone(), core::mem::take(&mut s.gone)));
            }
            let lo = s.lo_neighs_due();
            if lo && left <= 0 {
                put_off = put_off.or(Some(i));
            }
            let lo = lo && left > 0;
            let start = if lo { monotonic_raw_ns() } else { 0 };
            if lo {
                s.run_lo_neighs();
            }
            // Else the next time.
            if let Some(links) = links
                && n.note_neighs(&mut s, links)
            {
                told.push(n.clone());
            }
            if lo {
                left -= (monotonic_raw_ns() - start) as i64;
            }
            claims = !s.dev.tx.claims.is_empty() || !s.dev.tx.adverts.is_empty();
        }
        if claims || n.addrs_due() {
            due.push(n.clone());
        }
    }
    drop(all);
    for (n, notes) in gone {
        for (group, m) in notes {
            netlink::publish_diag(n.id, group, &m);
        }
        changed = true;
    }
    if let Some(i) = put_off {
        LO_FIRST.store(i, Ordering::Relaxed);
    }
    if !told.is_empty() {
        let start = monotonic_raw_ns();
        told.iter().for_each(|n| n.send_notes());
        left -= (monotonic_raw_ns() - start) as i64;
    }
    LO_LEFT.store(left, Ordering::Relaxed);
    for n in due {
        n.expire_addrs();
    }
    if changed {
        wake();
    } else {
        crate::fasync::tick();
    }
}

/// Sockets' holds on an address of lo's subnets.
struct Hold {
    count: usize,
    /// It is on the stack for them, not as an interface's own.
    placed: bool,
}

/// How the stack has a held address of lo's subnets.
fn held(a: Ipv4Addr) -> IpCidr {
    IpCidr::new(a.into(), if a.is_loopback() { 8 } else { 32 })
}

/// A socket's holds on addresses in lo's subnets besides its own (Stack::hold_lo):
/// taken when it binds, connects or sends to one, kept while it lives.
#[derive(Default)]
pub(crate) struct LoHolds(SpinLock<Vec<Ipv4Addr>>);

impl LoHolds {
    pub(crate) fn take(&self, ns: &NetNs, ip: IpAddress) -> crate::errno::KResult<()> {
        let IpAddress::Ipv4(a) = ip else {
            return Ok(());
        };
        if a == Ipv4Addr::LOCALHOST {
            return Ok(());
        }
        // Also one that an interface has: it may lose it.
        let on = {
            let links = ns.links.lock();
            let has = addr::on_lo(&links, a);
            if !a.is_loopback() && !has {
                return Ok(());
            }
            has && links.iter().any(|l| l.up && l.flags & IFF_LOOPBACK != 0)
        };
        let mut v = self.0.lock();
        if v.contains(&a) {
            return Ok(());
        }
        ns.with(|s| s.hold_lo(a, on))?;
        v.push(a);
        Ok(())
    }

    pub(crate) fn has(&self, a: Ipv4Addr) -> bool {
        self.0.lock().contains(&a)
    }

    /// `drain`, for a socket that lives on.
    pub(crate) fn take_all(&self) -> Vec<Ipv4Addr> {
        core::mem::take(&mut self.0.lock())
    }

    /// The holds, for release (Stack::release_lo) or an orphan.
    pub(crate) fn drain(&mut self) -> Vec<Ipv4Addr> {
        core::mem::take(self.0.get_mut())
    }
}

/// How the peer ended a TCP connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TcpEnd {
    Fin,
    Rst,
    /// It never began.
    Error(crate::errno::Errno),
}
