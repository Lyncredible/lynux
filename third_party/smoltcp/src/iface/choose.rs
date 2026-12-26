use crate::wire::IpRepr;

/// Lynux: decides which of several sockets that match alike gets a packet
/// (`udp::Socket::set_choose`, `Interface::set_listeners`).
pub trait Choose: Send + Sync {
    /// The id of the socket for `segment`, whose own header is `header` long,
    /// of those that `takes` allows. None: no choice, the best match gets it.
    fn choose(
        &self,
        ip: &IpRepr,
        segment: &[u8],
        header: usize,
        takes: &dyn Fn(u64) -> bool,
    ) -> Option<u64>;
}

/// Lynux: the interface a socket is bound to, by its number; 0: none, 1: the
/// loopback one. Whoever gave it may change it at any time.
#[derive(Debug, Clone, Default)]
pub struct Device(pub alloc::sync::Arc<core::sync::atomic::AtomicU32>);

impl Device {
    pub fn get(&self) -> u32 {
        self.0.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the socket takes what came by the loopback interface, or by
    /// another.
    pub fn takes(&self, by_lo: bool) -> bool {
        match self.get() {
            0 => true,
            dev => (dev == 1) == by_lo,
        }
    }
}

/// Lynux: where Linux's list of the sockets on a port has one: new ones come
/// first, but IPv6 ones that share the port (SO_REUSEPORT) last.
#[derive(Debug, Clone, Copy, Default)]
pub struct Place {
    pub v4: bool,
    /// It is in a group, of itself alone perhaps.
    pub shared: bool,
    /// Counts up.
    pub seq: u64,
}

impl Place {
    fn order(&self) -> (bool, u64) {
        match self.shared && !self.v4 {
            true => (true, self.seq),
            false => (false, !self.seq),
        }
    }
}

/// Lynux: the socket that Linux finds in its list: the first with the highest
/// score, but it looks no further than one that shares its port and beats
/// those before it (udp4_lib_lookup2, inet_lhash2_lookup).
pub(crate) fn find<T>(mut all: alloc::vec::Vec<(Place, u8, T)>) -> Option<T> {
    all.sort_by_key(|a| a.0.order());
    let mut best = None;
    for (place, score, it) in all {
        if best.as_ref().is_none_or(|(b, _)| score > *b) {
            best = Some((score, it));
            if place.shared {
                break;
            }
        }
    }
    best.map(|b| b.1)
}
