//! Networking: virtio-net + smoltcp, polled from the timer tick.
pub mod socket;
pub mod unix;
pub mod virtio;

use crate::sync::SpinLock;
use crate::task::wait::{WaitQueue, poll_wake};
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpCidr};

pub struct Stack {
    pub iface: Interface,
    pub dev: virtio::VirtioNet,
    pub sockets: SocketSet<'static>,
    /// Closed-by-user TCP sockets finishing their shutdown.
    orphans: Vec<SocketHandle>,
    /// TCP listeners by socket inode.
    pub listen_q: alloc::collections::BTreeMap<u64, ListenQ>,
}

/// A TCP listener's sockets: a few spares in Listen state (smoltcp answers
/// an unmatched SYN with RST) plus connections not yet accepted.
pub struct ListenQ {
    pub ep: smoltcp::wire::IpListenEndpoint,
    pub nodelay: bool,
    /// listen(2) backlog: connections queued before further SYNs are refused.
    pub max: usize,
    pub handles: Vec<SocketHandle>,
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

pub static STACK: SpinLock<Option<Stack>> = SpinLock::new(None);
/// Woken whenever socket state may have changed.
pub static NET_WQ: WaitQueue = WaitQueue::new();
static UP: AtomicBool = AtomicBool::new(false);
static NEXT_PORT: AtomicU16 = AtomicU16::new(0);

pub const LOCAL_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);

fn now() -> Instant {
    Instant::from_micros((crate::arch::time::monotonic_ns() / 1000) as i64)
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
    let Some(mut dev) = virtio::VirtioNet::probe() else {
        crate::kprintln!("net: no virtio-net device");
        return;
    };
    let mut seed = [0u8; 8];
    crate::dev::fill_random(&mut seed);
    let mut cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(dev.mac)));
    cfg.random_seed = u64::from_le_bytes(seed);
    let mut iface = Interface::new(cfg, &mut dev, now());
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(LOCAL_IP.into(), 24)).unwrap();
        a.push(IpCidr::new(Ipv4Addr::LOCALHOST.into(), 8)).unwrap();
        a.push(IpCidr::new(core::net::Ipv6Addr::LOCALHOST.into(), 128))
            .unwrap();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Addr::new(10, 0, 2, 2))
        .unwrap();
    *STACK.lock() = Some(Stack {
        iface,
        dev,
        sockets: SocketSet::new(Vec::new()),
        orphans: Vec::new(),
        listen_q: alloc::collections::BTreeMap::new(),
    });
    UP.store(true, Ordering::Release);
    crate::kprintln!("net: {}/24 via 10.0.2.2", LOCAL_IP);
}

pub fn is_up() -> bool {
    UP.load(Ordering::Acquire)
}

impl Stack {
    /// Keep listeners' Listen-state sockets in line with their backlog:
    /// up to SPARE of them, but never more than the free accept-queue room,
    /// so a full queue admits no new connection (queued ones are kept).
    pub fn refill(&mut self) {
        use smoltcp::socket::tcp;
        let socks = &mut self.sockets;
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
            for _ in listening..want {
                let mut t = socket::InetSocket::new_tcp(q.nodelay);
                if t.listen(q.ep).is_err() {
                    break;
                }
                q.handles.push(socks.add(t));
            }
        }
    }

    fn poll(&mut self) -> bool {
        let mut changed = false;
        self.refill();
        for _ in 0..64 {
            let r = self.iface.poll(now(), &mut self.dev, &mut self.sockets);
            self.refill();
            match r {
                PollResult::SocketStateChanged => changed = true,
                PollResult::None if self.dev.looped_pending() => {}
                PollResult::None => break,
            }
        }
        // Reap orphaned sockets once fully closed.
        let socks = &mut self.sockets;
        self.orphans.retain(|&h| {
            let s = socks.get::<smoltcp::socket::tcp::Socket>(h);
            if matches!(
                s.state(),
                smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::TimeWait
            ) {
                socks.remove(h);
                false
            } else {
                true
            }
        });
        changed
    }
}

/// Run `f` on the stack, then push any resulting packets out.
pub fn with<R>(f: impl FnOnce(&mut Stack) -> R) -> R {
    let (r, changed) = {
        let mut g = STACK.lock();
        let s = g.as_mut().expect("network not initialized");
        let r = f(s);
        (r, s.poll())
    };
    if changed {
        wake();
    }
    r
}

pub fn orphan(h: SocketHandle) {
    with(|s| s.orphans.push(h));
}

fn wake() {
    NET_WQ.wake_all();
    poll_wake();
}

/// Timer-tick poll (interrupt context).
pub fn tick() {
    if !is_up() {
        return;
    }
    let changed = match STACK.try_lock() {
        Some(mut g) => g.as_mut().is_some_and(|s| s.poll()),
        None => false,
    };
    if changed {
        wake();
    }
}
