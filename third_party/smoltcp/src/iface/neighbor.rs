//! Lynux: the neighbor table, as Linux's (net/core/neighbour.c): what state
//! each neighbor is in, when it is asked for, and who hears of changes.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::time::{Duration, Instant};
use crate::wire::{EthernetAddress, IpAddress};

/// The states (NUD_*).
pub mod nud {
    pub const NONE: u8 = 0;
    pub const INCOMPLETE: u8 = 0x01;
    pub const REACHABLE: u8 = 0x02;
    pub const STALE: u8 = 0x04;
    pub const DELAY: u8 = 0x08;
    pub const PROBE: u8 = 0x10;
    pub const FAILED: u8 = 0x20;
    pub const NOARP: u8 = 0x40;
    pub const PERMANENT: u8 = 0x80;
    pub const IN_TIMER: u8 = INCOMPLETE | REACHABLE | DELAY | PROBE;
    pub const CONNECTED: u8 = PERMANENT | NOARP | REACHABLE;
    pub const VALID: u8 = CONNECTED | PROBE | STALE | DELAY;
}

/// The flags (NTF_*, the extended ones from bit 8).
pub const LEARNED: u32 = 0x10;
pub const ROUTER: u32 = 0x80;
pub const MANAGED: u32 = 0x100;

const REACHABLE_TIME: Duration = Duration::from_secs(30);
const DELAY_PROBE_TIME: Duration = Duration::from_secs(5);
const RETRANS_TIME: Duration = Duration::from_secs(1);
const LOCKTIME: Duration = Duration::from_secs(1);
const STALE_TIME: Duration = Duration::from_secs(60);
const MANAGED_TIME: Duration = Duration::from_secs(5);
const GC_TIME: Duration = Duration::from_secs(15);
/// Requests to the known address, then to all.
const UCAST: u32 = 3;
const MCAST: u32 = 3;
/// From how many entries of a family on old ones go, and how many there may
/// be (gc_thresh1, 3).
const FEW: usize = 128;
const MOST: usize = 1024;
/// How many of all kinds. Linux has no such limit.
const ALL: usize = 6144;

/// A neighbor.
#[derive(Debug, Clone)]
pub struct Neighbor {
    pub addr: IpAddress,
    /// The last known, whether valid or not.
    pub lladdr: EthernetAddress,
    pub state: u8,
    pub flags: u32,
    pub protocol: u8,
    /// RTN_*
    pub kind: u8,
    pub probes: u32,
    pub confirmed: Instant,
    pub used: Instant,
    pub updated: Instant,
    /// When its state is to be looked at.
    pub timer: Option<Instant>,
    /// Frames wait for it under this id (`waiting_id`), the first from `by`.
    waiting: Option<u32>,
    by: Option<IpAddress>,
}

/// A change to be told of.
#[derive(Debug, Clone)]
pub struct Told {
    /// It is gone.
    pub gone: bool,
    pub neighbor: Neighbor,
    /// Who made it.
    pub pid: u32,
}

/// What an update may do (NEIGH_UPDATE_F_*).
#[derive(Debug, Clone, Copy, Default)]
pub struct Update {
    pub admin: bool,
    /// Replace a known address by another.
    pub replace: bool,
    /// Another address only makes a connected one stale.
    pub weak: bool,
    /// Set or clear ROUTER.
    pub router: Option<bool>,
    pub learned: bool,
    pub managed: bool,
    /// Only the flags count.
    pub flags_only: bool,
    pub pid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Only an administrator may change it.
    Fixed,
    NoAddress,
}

/// What became of the frames for a `waiting_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Send(EthernetAddress),
    /// Nobody answered.
    Unreached,
    /// They go without a word.
    Drop,
}

pub type Settled = (u32, Outcome);

/// A neighbor to ask for: on behalf of whose packet, and where it was last.
pub type Solicit = (IpAddress, Option<IpAddress>, Option<EthernetAddress>);

const WAITING: [u8; 3] = [0x03, 0x4c, 0x59];
/// The device drops frames to it.
const NOWHERE: EthernetAddress = EthernetAddress([0; 6]);

/// Stands for the hardware address that is being asked for as `id`; a
/// group's, so no neighbor's.
fn waiting(id: u32) -> EthernetAddress {
    let b = id.to_be_bytes();
    EthernetAddress([WAITING[0], WAITING[1], WAITING[2], b[1], b[2], b[3]])
}

/// The id of a frame to such an address.
pub fn waiting_id(frame: &[u8]) -> Option<u32> {
    let id = frame.strip_prefix(&WAITING)?;
    Some(u32::from_be_bytes([0, *id.first()?, *id.get(1)?, *id.get(2)?]))
}

/// The neighbors on a link.
#[derive(Debug)]
pub struct Neighbors {
    map: BTreeMap<IpAddress, Neighbor>,
    told: Vec<Told>,
    /// The frames that stop waiting, since last taken.
    settled: Vec<(IpAddress, Settled)>,
    last: u32,
    /// No timer is due before.
    soonest: Option<Instant>,
    managed: Instant,
    gc: Instant,
    /// How long one is reachable: random, so that hosts don't ask in step.
    reachable: Duration,
}

impl Neighbor {
    fn is(&self, states: u8) -> bool {
        self.state & states != 0
    }

    pub fn is_valid(&self) -> bool {
        self.is(nud::VALID)
    }

    /// It may go when room is needed.
    fn is_spare(&self) -> bool {
        !self.is(nud::PERMANENT) && self.flags & LEARNED == 0
    }

    fn settle(&mut self, settled: &mut Vec<(IpAddress, Settled)>, to: Outcome) {
        if let Some(id) = self.waiting.take() {
            settled.push((self.addr, (id, to)));
        }
        self.by = None;
    }

    fn tell(&self, told: &mut Vec<Told>, gone: bool, pid: u32) {
        told.push(Told {
            gone,
            neighbor: self.clone(),
            pid,
        });
    }

    /// Something is sent to it (neigh_event_send).
    fn event(&mut self, now: Instant) {
        self.used = now;
        if self.is(nud::CONNECTED | nud::DELAY | nud::PROBE | nud::INCOMPLETE) {
            return;
        }
        self.updated = now;
        if self.is(nud::STALE) {
            self.state = nud::DELAY;
            self.timer = Some(now + DELAY_PROBE_TIME);
        } else {
            self.state = nud::INCOMPLETE;
            self.probes = UCAST;
            self.timer = Some(now);
        }
    }

    /// Its timer ran out (neigh_timer_handler). Whether to ask for it, and
    /// whether to tell of a change.
    fn expire(&mut self, now: Instant, reachable: Duration) -> (bool, bool) {
        self.timer = None;
        let mut tell = false;
        if !self.is(nud::IN_TIMER) {
            return (false, false);
        }
        let mut next = now + RETRANS_TIME;
        if self.is(nud::REACHABLE) {
            if now <= self.confirmed + reachable {
                next = self.confirmed + reachable;
            } else if now <= self.used + DELAY_PROBE_TIME {
                self.state = nud::DELAY;
                self.updated = now;
                next = now + DELAY_PROBE_TIME;
            } else {
                self.state = nud::STALE;
                self.updated = now;
                return (false, true);
            }
        } else if self.is(nud::DELAY) {
            self.updated = now;
            tell = true;
            if now <= self.confirmed + DELAY_PROBE_TIME {
                self.state = nud::REACHABLE;
                next = self.confirmed + reachable;
            } else {
                self.state = nud::PROBE;
                self.probes = 0;
            }
        }
        let most = if self.is(nud::PROBE) {
            UCAST
        } else {
            UCAST + MCAST
        };
        let asks = self.is(nud::INCOMPLETE | nud::PROBE);
        if asks && self.probes >= most {
            self.state = nud::FAILED;
            return (false, true);
        }
        self.timer = Some(next.max(now + Duration::from_millis(10)));
        (asks, tell)
    }
}

impl Neighbors {
    /// `seed`: any number.
    pub fn new(seed: u32) -> Self {
        let base = REACHABLE_TIME.total_millis();
        Self {
            map: BTreeMap::new(),
            told: Vec::new(),
            settled: Vec::new(),
            last: 0,
            soonest: None,
            managed: Instant::ZERO,
            gc: Instant::ZERO,
            reachable: Duration::from_millis(base / 2 + seed as u64 % base),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Neighbor> {
        self.map.values()
    }

    pub fn get(&self, addr: &IpAddress) -> Option<&Neighbor> {
        self.map.get(addr)
    }

    pub(crate) fn found(&self, addr: &IpAddress) -> bool {
        self.get(addr).is_some_and(|n| n.is_valid())
    }

    pub fn set_protocol(&mut self, addr: &IpAddress, protocol: u8) {
        if let Some(n) = self.map.get_mut(addr) {
            n.protocol = protocol;
        }
    }

    fn wake(&mut self, at: Option<Instant>) {
        self.soonest = [self.soonest, at].into_iter().flatten().min();
    }

    /// Make room for another of the family of `addr` (neigh_forced_gc).
    fn room(&mut self, addr: &IpAddress, now: Instant) -> bool {
        let v = addr.version();
        let spare = |n: &Neighbor| n.addr.version() == v && n.is_spare();
        if self.map.len() < MOST || self.map.values().filter(|n| spare(n)).count() < MOST {
            return true;
        }
        self.drop_if(|n| {
            spare(n)
                && !n.is(nud::IN_TIMER)
                && (n.is(nud::FAILED | nud::NOARP) || n.updated + Duration::from_secs(5) < now)
        });
        self.map.values().filter(|n| spare(n)).count() < MOST
    }

    /// Add `addr`, unless it is there. `fixed`: it is always at that address.
    /// False: there is no room; `exempt` ones need none.
    pub fn create(
        &mut self,
        addr: IpAddress,
        kind: u8,
        fixed: Option<EthernetAddress>,
        exempt: bool,
        now: Instant,
    ) -> bool {
        if self.map.contains_key(&addr) {
            return true;
        }
        if self.map.len() >= ALL || !exempt && !self.room(&addr, now) {
            return false;
        }
        let n = Neighbor {
            addr,
            lladdr: fixed.unwrap_or(NOWHERE),
            state: if fixed.is_some() {
                nud::NOARP
            } else {
                nud::NONE
            },
            flags: 0,
            protocol: 0,
            kind,
            probes: 0,
            confirmed: now - self.reachable * 2,
            used: now,
            updated: now,
            timer: None,
            waiting: None,
            by: None,
        };
        self.map.insert(addr, n);
        let chores = self.managed.min(self.gc);
        self.wake(Some(chores));
        true
    }

    /// Neighbor `addr`, if there, is at `lladdr` and in state `new`
    /// (__neigh_update).
    pub fn update(
        &mut self,
        addr: &IpAddress,
        lladdr: Option<EthernetAddress>,
        new: u8,
        how: Update,
        now: Instant,
    ) -> Result<(), Refused> {
        let Some(n) = self.map.get_mut(addr) else {
            return Ok(());
        };
        let old = n.state;
        if !how.admin && n.is(nud::NOARP | nud::PERMANENT) {
            return Err(Refused::Fixed);
        }
        let mut tell = false;
        if how.admin {
            let on = |b, f| if b { f } else { 0 };
            let flags = on(how.learned, LEARNED) | on(how.managed, MANAGED);
            tell = (n.flags ^ flags) & (LEARNED | MANAGED) != 0;
            n.flags = n.flags & !(LEARNED | MANAGED) | flags;
        }
        let mut result = Ok(());
        let mut router = None;
        'change: {
            if how.flags_only || how.managed {
                n.state = old & !nud::PERMANENT;
                break 'change;
            }
            if new & nud::VALID == 0 {
                n.timer = None;
                n.state = new;
                tell = old & nud::VALID != 0;
                if old & (nud::INCOMPLETE | nud::PROBE) != 0 && new & nud::FAILED != 0 {
                    n.settle(&mut self.settled, Outcome::Unreached);
                    tell = true;
                }
                break 'change;
            }
            let known = old & nud::VALID != 0;
            let mut to = match lladdr {
                Some(a) => a,
                None if known => n.lladdr,
                None => {
                    result = Err(Refused::NoAddress);
                    break 'change;
                }
            };
            let mut new = new;
            if new & nud::CONNECTED != 0 {
                n.confirmed = now;
            }
            router = how.router;
            if known {
                if to != n.lladdr && !how.replace {
                    router = None;
                    if !how.weak || old & nud::CONNECTED == 0 {
                        break 'change;
                    }
                    to = n.lladdr;
                    new = nud::STALE;
                } else if to == n.lladdr && new == nud::STALE && !how.admin {
                    new = old;
                }
            }
            if new != old || to != n.lladdr {
                n.updated = now;
            }
            if new != old {
                if new & nud::PROBE != 0 {
                    n.probes = 0;
                }
                n.timer = match new {
                    _ if new & nud::IN_TIMER == 0 => None,
                    _ if new & nud::REACHABLE != 0 => Some(now + self.reachable),
                    _ => Some(now),
                };
                n.state = new;
                tell = true;
            }
            if to != n.lladdr {
                n.lladdr = to;
                if new & nud::CONNECTED == 0 {
                    n.confirmed = now - REACHABLE_TIME * 2;
                }
                tell = true;
            }
            if !known {
                n.settle(&mut self.settled, Outcome::Send(to));
            }
        }
        if let Some(r) = router
            && (n.flags & ROUTER != 0) != r
        {
            n.flags ^= ROUTER;
            tell = true;
        }
        if tell {
            n.tell(&mut self.told, false, how.pid);
        }
        let timer = n.timer;
        self.wake(timer);
        result
    }

    /// Use `addr` without a packet (NTF_USE).
    pub fn touch(&mut self, addr: &IpAddress, now: Instant) {
        if let Some(n) = self.map.get_mut(addr) {
            n.event(now);
            let timer = n.timer;
            self.wake(timer);
        }
    }

    /// Where a packet from `by` for `addr` goes: a waiting place while that
    /// is being asked for.
    pub(crate) fn resolve(
        &mut self,
        addr: IpAddress,
        by: Option<IpAddress>,
        now: Instant,
    ) -> EthernetAddress {
        const UNICAST: u8 = 1;
        if !self.create(addr, UNICAST, None, false, now) {
            return NOWHERE;
        }
        let behind = (self.settled.iter().rev())
            .find(|s| s.0 == addr && matches!(s.1.1, Outcome::Send(_)))
            .map(|s| s.1.0);
        let n = self.map.get_mut(&addr).unwrap();
        let was = n.timer;
        n.event(now);
        let to = match (n.is_valid(), behind, n.waiting) {
            // The frames before it may not have left.
            (true, Some(id), _) => waiting(id),
            // An administrator may have set one like these.
            (true, None, _) if waiting_id(&n.lladdr.0).is_some() => NOWHERE,
            (true, None, _) => n.lladdr,
            (false, _, Some(id)) => waiting(id),
            (false, _, None) => {
                self.last = (self.last + 1) & 0xff_ffff;
                n.waiting = Some(self.last);
                n.by = by;
                waiting(self.last)
            }
        };
        let timer = n.timer;
        if timer != was {
            self.wake(timer);
        }
        to
    }

    /// `addr` said that it is at `lladdr`, or still where it was (arp_process,
    /// ndisc_recv_na).
    pub(crate) fn heard(
        &mut self,
        addr: IpAddress,
        lladdr: Option<EthernetAddress>,
        state: u8,
        how: Update,
        now: Instant,
    ) {
        let _ = self.update(&addr, lladdr, state, how, now);
    }

    /// Whether what is known of `addr` is old enough to be replaced.
    pub(crate) fn is_settled(&self, addr: &IpAddress, now: Instant) -> bool {
        self.get(addr).is_none_or(|n| now > n.updated + LOCKTIME)
    }

    /// A connection through the neighbor at `lladdr` works (dst_confirm).
    pub(crate) fn confirm(&mut self, lladdr: EthernetAddress, now: Instant) {
        for n in self.map.values_mut() {
            if n.lladdr == lladdr && n.is_valid() {
                n.confirmed = now;
            }
        }
    }

    fn drop_if(&mut self, mut gone: impl FnMut(&Neighbor) -> bool) {
        let (told, settled) = (&mut self.told, &mut self.settled);
        self.map.retain(|_, n| {
            let go = gone(n);
            if go {
                n.settle(settled, Outcome::Drop);
                n.tell(told, true, 0);
            }
            !go
        });
    }

    /// An administrator gives up on `addr`.
    pub fn fail(&mut self, addr: IpAddress, pid: u32) {
        let how = Update {
            admin: true,
            replace: true,
            pid,
            ..Update::default()
        };
        // Not used up by the time: no state that has a timer follows.
        let _ = self.update(&addr, None, nud::FAILED, how, Instant::ZERO);
    }

    pub fn remove(&mut self, addr: &IpAddress) {
        self.drop_if(|n| n.addr == *addr);
    }

    /// The link went down, or (`v4`) lost its last IPv4 address.
    pub fn flush(&mut self, v4: bool) {
        self.drop_if(|n| !v4 || matches!(n.addr, IpAddress::Ipv4(_)));
    }

    /// The periodic work: drop old entries, and look after managed ones.
    fn chores(&mut self, now: Instant) {
        if now >= self.managed {
            self.managed = now + MANAGED_TIME;
            for n in self.map.values_mut().filter(|n| n.flags & MANAGED != 0) {
                n.event(now);
            }
        }
        if now >= self.gc {
            self.gc = now + GC_TIME;
            for v4 in [true, false] {
                let of = |n: &Neighbor| matches!(n.addr, IpAddress::Ipv4(_)) == v4;
                if self.map.values().filter(|n| of(n)).count() < FEW {
                    continue;
                }
                self.drop_if(|n| {
                    of(n)
                        && n.is_spare()
                        && !n.is(nud::IN_TIMER)
                        && (n.is(nud::FAILED) || now > n.used.max(n.confirmed) + STALE_TIME)
                });
            }
        }
    }

    /// Run the timers that are due: the neighbors to ask for.
    pub fn due(&mut self, now: Instant) -> Vec<Solicit> {
        let mut ask = Vec::new();
        if self.soonest.is_none_or(|s| s > now) {
            return ask;
        }
        self.chores(now);
        for n in self.map.values_mut() {
            if n.timer.is_none_or(|t| t > now) {
                continue;
            }
            let (asks, tell) = n.expire(now, self.reachable);
            if n.is(nud::FAILED) {
                n.settle(&mut self.settled, Outcome::Unreached);
            }
            if tell {
                n.tell(&mut self.told, false, 0);
            }
            if asks {
                n.probes += 1;
                let at = n.is(nud::PROBE).then_some(n.lladdr);
                ask.push((n.addr, n.by, at));
            }
        }
        // Entries and their upkeep, if any.
        let chores = (!self.map.is_empty()).then(|| self.managed.min(self.gc));
        let timers = self.map.values().filter_map(|n| n.timer);
        self.soonest = timers.chain(chores).min();
        ask
    }

    pub(crate) fn poll_at(&self) -> Option<Instant> {
        self.soonest
    }

    pub fn take_told(&mut self) -> Vec<Told> {
        core::mem::take(&mut self.told)
    }

    pub(crate) fn take_settled(&mut self) -> Vec<Settled> {
        let s = core::mem::take(&mut self.settled);
        s.into_iter().map(|s| s.1).collect()
    }
}
