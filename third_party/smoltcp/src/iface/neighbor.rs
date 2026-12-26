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

/// The settings of a family (struct neigh_parms, and the table's own).
#[derive(Debug, Clone, Copy)]
pub struct Params {
    pub reachable: Duration,
    pub delay: Duration,
    pub retrans: Duration,
    pub locktime: Duration,
    pub stale: Duration,
    /// How often managed ones are asked for, and old ones looked for.
    pub interval: Duration,
    pub gc: Duration,
    /// Requests to the known address, by the listeners of notifications, to
    /// all, and to all for one that was known.
    pub ucast: u32,
    pub app: u32,
    pub mcast: u32,
    pub mcast_again: u32,
    /// From how many entries on old ones go in time, go at once, and none
    /// is added (gc_thresh1, 2, 3).
    pub limits: [usize; 3],
}

impl Default for Params {
    fn default() -> Self {
        Self {
            reachable: Duration::from_secs(30),
            delay: Duration::from_secs(5),
            retrans: Duration::from_secs(1),
            locktime: Duration::from_secs(1),
            stale: Duration::from_secs(60),
            interval: Duration::from_secs(5),
            gc: Duration::from_secs(15),
            ucast: 3,
            app: 0,
            mcast: 3,
            mcast_again: 0,
            limits: [128, 512, 1024],
        }
    }
}

fn of(addr: &IpAddress) -> usize {
    match addr {
        IpAddress::Ipv4(_) => 0,
        #[allow(unreachable_patterns)]
        _ => 1,
    }
}

/// How many of all kinds. Linux has no such limit.
const ALL: usize = 6144;
/// How many timers run in one pass, and when the next is if more are due:
/// this is done with interrupts off, for tables that any user can fill.
const PASS: usize = 64;
const PAUSE: Duration = Duration::from_millis(10);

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
    /// The listeners are asked for it (neigh_app_ns).
    pub asks: bool,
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
    /// Of each family from here: IPv4, IPv6.
    managed: [Instant; 2],
    gc: [Instant; 2],
    forced: [Instant; 2],
    params: [Params; 2],
    seed: u32,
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
            asks: false,
            neighbor: self.clone(),
            pid,
        });
    }

    /// Something is sent to it (neigh_event_send).
    fn event(&mut self, now: Instant, p: &Params) {
        self.used = now;
        if self.is(nud::CONNECTED | nud::DELAY | nud::PROBE | nud::INCOMPLETE) {
            return;
        }
        self.updated = now;
        if self.is(nud::STALE) {
            self.state = nud::DELAY;
            self.timer = Some(now + p.delay);
        } else if p.mcast == 0 && p.app == 0 {
            self.state = nud::FAILED;
        } else {
            self.state = nud::INCOMPLETE;
            self.probes = p.ucast;
            self.timer = Some(now);
        }
    }

    /// Its timer ran out (neigh_timer_handler). Whether to ask for it, and
    /// whether to tell of a change.
    fn expire(&mut self, now: Instant, reachable: Duration, p: &Params) -> (bool, bool) {
        self.timer = None;
        let mut tell = false;
        if !self.is(nud::IN_TIMER) {
            return (false, false);
        }
        let mut next = now + p.retrans;
        if self.is(nud::REACHABLE) {
            if now <= self.confirmed + reachable {
                next = self.confirmed + reachable;
            } else if now <= self.used + p.delay {
                self.state = nud::DELAY;
                self.updated = now;
                next = now + p.delay;
            } else {
                self.state = nud::STALE;
                self.updated = now;
                return (false, true);
            }
        } else if self.is(nud::DELAY) {
            self.updated = now;
            tell = true;
            if now <= self.confirmed + p.delay {
                self.state = nud::REACHABLE;
                next = self.confirmed + reachable;
            } else {
                self.state = nud::PROBE;
                self.probes = 0;
            }
        }
        let most = if self.is(nud::PROBE) {
            p.mcast_again
        } else {
            p.mcast
        };
        let most = (p.ucast.saturating_add(p.app)).saturating_add(most);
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
        Self {
            map: BTreeMap::new(),
            told: Vec::new(),
            settled: Vec::new(),
            last: 0,
            soonest: None,
            managed: [Instant::ZERO; 2],
            gc: [Instant::ZERO; 2],
            forced: [Instant::ZERO; 2],
            params: Default::default(),
            seed,
        }
    }

    /// The settings for IPv4 and IPv6.
    pub fn set_params(&mut self, params: [Params; 2]) {
        self.params = params;
        if !self.map.is_empty() {
            // An interval may have become shorter.
            self.managed = [Instant::ZERO; 2];
            self.wake(Some(Instant::ZERO));
        }
    }

    /// How long one is reachable: random, so that hosts don't ask in step
    /// (neigh_rand_reach_time).
    fn reachable(&self, addr: &IpAddress) -> Duration {
        let base = self.params[of(addr)].reachable.total_millis();
        Duration::from_millis(base / 2 + self.seed as u64 % base.max(1))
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

    /// Make room for another of the family of `addr` (neigh_alloc,
    /// neigh_forced_gc).
    fn room(&mut self, addr: &IpAddress, now: Instant) -> bool {
        const RECENT: Duration = Duration::from_secs(5);
        let v = of(addr);
        let [_, some, most] = self.params[v].limits;
        let spare = |n: &Neighbor| of(&n.addr) == v && n.is_spare();
        if self.map.len() < some.min(most) {
            return true;
        }
        let count = self.map.values().filter(|n| spare(n)).count();
        let full = count >= most;
        if !full && (count < some || now <= self.forced[v] + RECENT) {
            return true;
        }
        // With the new one; at least one goes.
        let most = (count + 1).saturating_sub(some).max(1);
        let mut left = most;
        self.drop_if(|n| {
            let go = left > 0
                && spare(n)
                && !n.is(nud::IN_TIMER)
                && (n.is(nud::FAILED | nud::NOARP) || n.updated + RECENT < now);
            left -= go as usize;
            go
        });
        self.forced[v] = now;
        !full || left < most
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
            confirmed: now - self.reachable(&addr) * 2,
            used: now,
            updated: now,
            timer: None,
            waiting: None,
            by: None,
        };
        self.map.insert(addr, n);
        self.wake(Some(self.chores_at()));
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
        let (reachable, params) = (self.reachable(addr), self.params[of(addr)]);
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
                    _ if new & nud::REACHABLE != 0 => Some(now + reachable),
                    _ => Some(now),
                };
                n.state = new;
                tell = true;
            }
            if to != n.lladdr {
                n.lladdr = to;
                if new & nud::CONNECTED == 0 {
                    n.confirmed = now - params.reachable * 2;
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
        let params = self.params[of(addr)];
        if let Some(n) = self.map.get_mut(addr) {
            n.event(now, &params);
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
        n.event(now, &self.params[of(&addr)]);
        let to = match (n.is_valid(), behind, n.waiting) {
            // The frames before it may not have left.
            (true, Some(id), _) => waiting(id),
            // An administrator may have set one like these.
            (true, None, _) if waiting_id(&n.lladdr.0).is_some() => NOWHERE,
            (true, None, _) => n.lladdr,
            // Nobody may be asked.
            (false, ..) if n.state == nud::FAILED => NOWHERE,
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
        self.get(addr).is_none_or(|n| now > n.updated + self.params[of(addr)].locktime)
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

    fn chores_at(&self) -> Instant {
        *self.managed.iter().chain(&self.gc).min().unwrap()
    }

    /// The periodic work: drop old entries, and look after managed ones.
    fn chores(&mut self, now: Instant) {
        const LEAST: Duration = Duration::from_millis(10);
        for v in 0..2 {
            let p = self.params[v];
            if now >= self.managed[v] {
                self.managed[v] = now + p.interval.max(LEAST);
                let of = self.map.values_mut().filter(|n| of(&n.addr) == v);
                for n in of.filter(|n| n.flags & MANAGED != 0) {
                    n.event(now, &p);
                }
            }
            if now < self.gc[v] {
                continue;
            }
            self.gc[v] = now + p.gc.max(Duration::from_secs(1));
            if self.map.values().filter(|n| of(&n.addr) == v).count() < p.limits[0] {
                continue;
            }
            self.drop_if(|n| {
                of(&n.addr) == v
                    && n.is_spare()
                    && !n.is(nud::IN_TIMER)
                    && (n.is(nud::FAILED) || now > n.used.max(n.confirmed) + p.stale)
            });
        }
    }

    /// Whether `due` has something to do.
    pub fn is_due(&self, now: Instant) -> bool {
        self.soonest.is_some_and(|s| s <= now)
    }

    /// Run the timers that are due: the neighbors to ask for.
    pub fn due(&mut self, now: Instant) -> Vec<Solicit> {
        let mut ask = Vec::new();
        if !self.is_due(now) {
            return ask;
        }
        self.chores(now);
        let params = self.params;
        let reach = params.map(|p| {
            let base = p.reachable.total_millis();
            Duration::from_millis(base / 2 + self.seed as u64 % base.max(1))
        });
        // Those that wait longest, if they are too many.
        let due = self.map.values().filter_map(|n| n.timer);
        let mut due: Vec<Instant> = due.filter(|t| *t <= now).collect();
        let until = match due.len() > PASS {
            true => *due.select_nth_unstable(PASS - 1).1,
            false => now,
        };
        let mut left = PASS;
        for n in self.map.values_mut() {
            if left == 0 || n.timer.is_none_or(|t| t > until) {
                continue;
            }
            left -= 1;
            let v = of(&n.addr);
            let p = &params[v];
            let (asks, tell) = n.expire(now, reach[v], p);
            if n.is(nud::FAILED) {
                n.settle(&mut self.settled, Outcome::Unreached);
            }
            if tell {
                n.tell(&mut self.told, false, 0);
            }
            if asks {
                let known = n.probes < p.ucast;
                let app = !known && n.probes - p.ucast < p.app;
                n.probes += 1;
                if app {
                    self.told.push(Told {
                        gone: false,
                        asks: true,
                        neighbor: n.clone(),
                        pid: 0,
                    });
                    continue;
                }
                let at = (known && n.is(nud::PROBE)).then_some(n.lladdr);
                // One that an administrator made up: nobody is there.
                if at.is_none_or(|a| waiting_id(&a.0).is_none()) {
                    ask.push((n.addr, n.by, at));
                }
            }
        }
        // Entries and their upkeep, if any.
        let chores = (!self.map.is_empty()).then(|| self.chores_at());
        let timers = self.map.values().filter_map(|n| n.timer);
        self.soonest = timers.chain(chores).min();
        if due.len() > PASS {
            self.soonest = Some(now + PAUSE);
        }
        ask
    }

    /// These of `due` couldn't be asked for: try again soon.
    pub(crate) fn unasked(&mut self, asks: &[Solicit], now: Instant) {
        let soon = now + Duration::from_millis(10);
        for (addr, ..) in asks {
            if let Some(n) = self.map.get_mut(addr) {
                n.probes = n.probes.saturating_sub(1);
                n.timer = Some(soon);
            }
        }
        self.wake(Some(soon));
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
