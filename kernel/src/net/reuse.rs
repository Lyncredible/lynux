//! SO_REUSEPORT groups (net/core/sock_reuseport.c): sockets of one user on one
//! address and port share what arrives, by a hash of the connection's ends or
//! as a filter says.

use super::filter::{Insn, Packet, run_prog};
use crate::bpf::prog::Prog;
use crate::errno::*;
use crate::sync::SpinLock;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use smoltcp::iface::{Device, Place};
use smoltcp::wire::{IpAddress, IpRepr};

/// What chooses instead of the hash: gives an index in the group.
#[derive(Clone)]
pub enum Steer {
    Classic(Arc<Vec<Insn>>),
    Ebpf(Arc<Prog>),
}

struct Group {
    /// The sockets' inode numbers. The last takes the place of one that goes.
    ids: Vec<u64>,
    steer: Option<Steer>,
}

/// A socket as one that may be in a group.
pub struct Member {
    pub ino: u64,
    /// Its creator's fsuid.
    pub uid: u32,
    /// AF_INET6
    pub v6: bool,
    /// The interface it is bound to.
    pub device: Device,
    group: SpinLock<Option<Arc<SpinLock<Group>>>>,
}

impl Member {
    pub fn new(ino: u64, uid: u32, v6: bool, device: Device) -> Arc<Member> {
        Arc::new(Member {
            ino,
            uid,
            v6,
            device,
            group: SpinLock::new(None),
        })
    }

    /// Its place among those on its port, from now on.
    pub fn place(&self) -> Place {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        Place {
            v4: !self.v6,
            shared: self.group.lock().is_some(),
            seq: SEQ.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Its group, a new one if it has none (reuseport_alloc).
    fn group(&self) -> Arc<SpinLock<Group>> {
        let new = || {
            Arc::new(SpinLock::new(Group {
                ids: alloc::vec![self.ino],
                steer: None,
            }))
        };
        self.group.lock().get_or_insert_with(new).clone()
    }

    /// Receive from now on, along with `peer` if there is one. The caller has
    /// the namespace's ports locked.
    pub fn join(&self, peer: Option<&Member>) {
        let Some(peer) = peer else {
            self.group();
            return;
        };
        let g = peer.group();
        // One of its own, with a filter from before, goes.
        self.leave();
        g.lock().ids.push(self.ino);
        *self.group.lock() = Some(g);
    }

    pub fn leave(&self) {
        let Some(g) = self.group.lock().take() else {
            return;
        };
        let mut g = g.lock();
        if let Some(i) = g.ids.iter().position(|&i| i == self.ino) {
            g.ids.swap_remove(i);
        }
    }

    /// Set what chooses (reuseport_attach_prog); None: the hash again. The
    /// socket has SO_REUSEPORT if `on`, and doesn't receive yet if `idle`.
    pub fn steer(&self, new: Option<Steer>, on: bool, idle: bool) -> KResult<()> {
        let has = self.group.lock().clone();
        let g = match (&new, has) {
            (_, Some(g)) => g,
            (None, None) => return Err(if on { ENOENT } else { EINVAL }),
            (Some(_), None) if on && idle => self.group(),
            (Some(_), None) => return Err(EINVAL),
        };
        let clear = new.is_none();
        let old = core::mem::replace(&mut g.lock().steer, new);
        if clear && old.is_none() {
            return Err(ENOENT);
        }
        Ok(())
    }
}

/// Of `n`, by the ends of the connection; not to be known outside.
fn hash(ip: &IpRepr, ports: &[u8], n: usize) -> usize {
    static SEED: AtomicU64 = AtomicU64::new(0);
    let mut h = SEED.load(Ordering::Relaxed);
    if h == 0 {
        let new = crate::dev::random_u64() | 1;
        h = match SEED.compare_exchange(0, new, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => new,
            Err(other) => other,
        };
    }
    let mut add = |b: &[u8]| {
        for &b in b {
            h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for a in [ip.src_addr(), ip.dst_addr()] {
        match a {
            IpAddress::Ipv4(a) => add(&a.octets()),
            IpAddress::Ipv6(a) => add(&a.octets()),
        }
    }
    add(ports);
    h = (h ^ (h >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    (((h >> 32) * n as u64) >> 32) as usize
}

impl smoltcp::iface::Choose for Member {
    fn choose(
        &self,
        ip: &IpRepr,
        segment: &[u8],
        header: usize,
        takes: &dyn Fn(u64) -> bool,
    ) -> Option<u64> {
        let g = self.group.lock().clone()?;
        let (ids, steer) = {
            let g = g.lock();
            if g.ids.len() < 2 {
                return None;
            }
            (g.ids.clone(), g.steer.clone())
        };
        if let Some(s) = steer {
            let proto = u8::from(ip.next_header());
            let (net, protocol) =
                super::socket::ip_header(ip.src_addr(), ip.dst_addr(), proto, segment.len());
            let p = Packet {
                data: segment.get(header..).unwrap_or(&[]),
                net: &net,
                protocol,
                dev: Some(super::filter::dev_for(ip.src_addr(), ip.dst_addr())),
            };
            let i = match s {
                Steer::Classic(prog) => run_prog(&prog, &p),
                Steer::Ebpf(prog) => super::filter::run_ebpf(&prog, p),
            };
            // One that isn't there: the hash.
            if let Some(&id) = ids.get(i as usize).filter(|&&id| takes(id)) {
                return Some(id);
            }
        }
        // Not to one that is connected elsewhere, but to the next.
        let at = hash(ip, segment.get(..4)?, ids.len());
        let mut from = ids[at..].iter().chain(&ids[..at]);
        from.find(|&&id| takes(id)).copied()
    }
}
