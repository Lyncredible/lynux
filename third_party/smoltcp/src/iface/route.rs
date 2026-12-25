use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::phy::FlowMeta;
use crate::time::Instant;
use crate::wire::{IpAddress, IpCidr};
#[cfg(feature = "proto-ipv4")]
use crate::wire::{Ipv4Address, Ipv4Cidr};
#[cfg(feature = "proto-ipv6")]
use crate::wire::{Ipv6Address, Ipv6Cidr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RouteTableFull;

impl core::fmt::Display for RouteTableFull {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Route table full")
    }
}

impl core::error::Error for RouteTableFull {}

/// A prefix of addresses that should be routed via a router
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Route {
    pub cidr: IpCidr,
    pub via_router: IpAddress,
    /// Lynux: no router, the addresses are on the link.
    pub direct: bool,
    /// Lynux: packets by this route are dropped.
    pub discard: bool,
    /// Of several routes to one prefix each takes this share of the
    /// destinations, see [`spread`].
    pub weight: u32,
    /// Lynux: the source address for packets by this route.
    pub source: Option<IpAddress>,
    /// `None` means "forever".
    pub preferred_until: Option<Instant>,
    /// `None` means "forever".
    pub expires_at: Option<Instant>,
}

#[cfg(feature = "proto-ipv4")]
const IPV4_DEFAULT: IpCidr = IpCidr::Ipv4(Ipv4Cidr::new(Ipv4Address::new(0, 0, 0, 0), 0));
#[cfg(feature = "proto-ipv6")]
const IPV6_DEFAULT: IpCidr =
    IpCidr::Ipv6(Ipv6Cidr::new(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 0), 0));

impl Route {
    /// Returns a route to 0.0.0.0/0 via the `gateway`, with no expiry.
    #[cfg(feature = "proto-ipv4")]
    pub fn new_ipv4_gateway(gateway: Ipv4Address) -> Route {
        Route {
            cidr: IPV4_DEFAULT,
            via_router: gateway.into(),
            direct: false,
            discard: false,
            weight: 1,
            source: None,
            preferred_until: None,
            expires_at: None,
        }
    }

    /// Returns a route to ::/0 via the `gateway`, with no expiry.
    #[cfg(feature = "proto-ipv6")]
    pub fn new_ipv6_gateway(gateway: Ipv6Address) -> Route {
        Route {
            cidr: IPV6_DEFAULT,
            via_router: gateway.into(),
            direct: false,
            discard: false,
            weight: 1,
            source: None,
            preferred_until: None,
            expires_at: None,
        }
    }

    /// Returns `true` if the route is a default route for IPv6.
    #[cfg(feature = "proto-ipv6")]
    pub fn is_ipv6_gateway(&self) -> bool {
        self.cidr == IPV6_DEFAULT
    }

    /// Returns `true` if the route is a default route for IPv4.
    #[cfg(feature = "proto-ipv4")]
    pub fn is_ipv4_gateway(&self) -> bool {
        self.cidr == IPV4_DEFAULT
    }
}

/// Which of several ways with these `weights` packets to `addr` take. Always
/// the same one, so that a connection stays on its way.
pub fn spread(addr: &IpAddress, weights: impl Iterator<Item = u32> + Clone) -> usize {
    let mut h = 0x811c_9dc5u32;
    let mut add = |b: &[u8]| {
        for &b in b {
            h = (h ^ b as u32).wrapping_mul(0x0100_0193);
        }
    };
    match addr {
        #[cfg(feature = "proto-ipv4")]
        IpAddress::Ipv4(a) => add(&a.octets()),
        #[cfg(feature = "proto-ipv6")]
        IpAddress::Ipv6(a) => add(&a.octets()),
    }
    h = (h ^ h >> 16).wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    let total: u64 = weights.clone().map(u64::from).sum();
    let mut at = (h as u64 * total) >> 32;
    for (i, w) in weights.enumerate() {
        if at < w as u64 {
            return i;
        }
        at -= w as u64;
    }
    0
}

/// Lynux: the packet a route is looked for.
#[derive(Debug, Clone, Copy)]
pub struct PacketFlow {
    pub src: Option<IpAddress>,
    pub dst: IpAddress,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    /// Neighbour discovery: always on the link.
    pub near: bool,
    pub meta: FlowMeta,
}

impl PacketFlow {
    pub fn to(dst: IpAddress) -> Self {
        Self {
            src: None,
            dst,
            proto: 0,
            sport: 0,
            dport: 0,
            near: false,
            meta: FlowMeta::default(),
        }
    }
}

/// Lynux: picks routes by more than the destination, in place of the table.
pub trait Policy: core::fmt::Debug + Send + Sync {
    /// None: there is none, the packet is dropped.
    fn route(&self, flow: &PacketFlow) -> Option<Route>;
    /// Whether `addr` is a router, or on the link by a route.
    fn is_near(&self, addr: &IpAddress) -> bool;
}

/// A routing table.
#[derive(Debug)]
pub struct Routes {
    storage: Vec<Route>,
    pub(crate) policy: Option<Arc<dyn Policy>>,
    /// The packet being sent.
    pub(crate) flow: Option<PacketFlow>,
}

impl Routes {
    /// Creates a new empty routing table.
    pub fn new() -> Self {
        Self {
            storage: Vec::new(),
            policy: None,
            flow: None,
        }
    }

    /// Lynux: use `policy` instead of the table.
    pub fn set_policy(&mut self, policy: Option<Arc<dyn Policy>>) {
        self.policy = policy;
    }

    /// Update the routes of this node.
    pub fn update<F: FnOnce(&mut Vec<Route>)>(&mut self, f: F) {
        f(&mut self.storage);
    }

    /// Add a default ipv4 gateway (ie. "ip route add 0.0.0.0/0 via `gateway`").
    ///
    /// On success, returns the previous default route, if any.
    #[cfg(feature = "proto-ipv4")]
    pub fn add_default_ipv4_route(
        &mut self,
        gateway: Ipv4Address,
    ) -> Result<Option<Route>, RouteTableFull> {
        let old = self.remove_default_ipv4_route();
        self.storage.push(Route::new_ipv4_gateway(gateway));
        Ok(old)
    }

    /// Add a default ipv6 gateway (ie. "ip -6 route add ::/0 via `gateway`").
    ///
    /// On success, returns the previous default route, if any.
    #[cfg(feature = "proto-ipv6")]
    pub fn add_default_ipv6_route(
        &mut self,
        gateway: Ipv6Address,
    ) -> Result<Option<Route>, RouteTableFull> {
        let old = self.remove_default_ipv6_route();
        self.storage.push(Route::new_ipv6_gateway(gateway));
        Ok(old)
    }

    /// Returns the ipv4 default route if there is one in the route table.
    #[cfg(feature = "proto-ipv4")]
    pub fn get_default_ipv4_route(&self) -> Option<Route> {
        self.storage.iter().find(|r| r.is_ipv4_gateway()).copied()
    }

    /// Returns the ipv6 default route if there is one in the route table.
    #[cfg(feature = "proto-ipv6")]
    pub fn get_default_ipv6_route(&self) -> Option<Route> {
        self.storage.iter().find(|r| r.is_ipv6_gateway()).copied()
    }

    /// Remove the default ipv4 gateway
    ///
    /// On success, returns the previous default route, if any.
    #[cfg(feature = "proto-ipv4")]
    pub fn remove_default_ipv4_route(&mut self) -> Option<Route> {
        if let Some((i, _)) = self
            .storage
            .iter()
            .enumerate()
            .find(|(_, r)| r.is_ipv4_gateway())
        {
            Some(self.storage.remove(i))
        } else {
            None
        }
    }

    /// Remove the default ipv6 gateway
    ///
    /// On success, returns the previous default route, if any.
    #[cfg(feature = "proto-ipv6")]
    pub fn remove_default_ipv6_route(&mut self) -> Option<Route> {
        if let Some((i, _)) = self
            .storage
            .iter()
            .enumerate()
            .find(|(_, r)| r.is_ipv6_gateway())
        {
            Some(self.storage.remove(i))
        } else {
            None
        }
    }

    pub(crate) fn lookup(&self, addr: &IpAddress, timestamp: Instant) -> Option<IpAddress> {
        let route = self.best(addr, timestamp)?;
        Some(if route.direct { *addr } else { route.via_router })
    }

    /// Whether packets to `addr` are to be dropped.
    pub(crate) fn discards(&self, addr: &IpAddress, timestamp: Instant) -> bool {
        addr.is_unicast() && self.best(addr, timestamp).is_some_and(|r| r.discard)
    }

    /// Whether `addr` is a router, or on the link by a route.
    pub(crate) fn is_near(&self, addr: &IpAddress, timestamp: Instant) -> bool {
        if let Some(p) = &self.policy {
            return p.is_near(addr);
        }
        (self.storage.iter()).any(|r| !r.direct && !r.discard && r.via_router == *addr)
            || (self.best(addr, timestamp)).is_some_and(|r| r.direct && !r.discard)
    }

    pub(crate) fn best(&self, addr: &IpAddress, timestamp: Instant) -> Option<Route> {
        assert!(addr.is_unicast());
        if let Some(p) = &self.policy {
            let flow = self.flow.filter(|f| f.dst == *addr);
            let flow = flow.unwrap_or_else(|| PacketFlow::to(*addr));
            return Some(p.route(&flow).unwrap_or(Route {
                cidr: IpCidr::new(*addr, 0),
                via_router: *addr,
                direct: true,
                discard: true,
                weight: 1,
                source: None,
                preferred_until: None,
                expires_at: None,
            }));
        }

        let valid = |r: &&Route| !r.expires_at.is_some_and(|t| timestamp > t);
        let fits = (self.storage.iter())
            .filter(valid)
            .filter(|r| r.cidr.contains_addr(addr));
        // The most specific prefix, and of its routes one.
        let best = fits.clone().max_by_key(|r| r.cidr.prefix_len())?;
        let mut same = fits.filter(|r| r.cidr.prefix_len() == best.cidr.prefix_len());
        let i = match same.clone().nth(1) {
            Some(_) => spread(addr, same.clone().map(|r| r.weight)),
            None => 0,
        };
        same.nth(i).copied()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    #[cfg(feature = "proto-ipv6")]
    mod mock {
        use super::super::*;
        pub const ADDR_1A: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 2, 0, 0, 0, 1);
        pub const ADDR_1B: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 2, 0, 0, 0, 13);
        pub const ADDR_1C: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 2, 0, 0, 0, 42);
        pub fn cidr_1() -> Ipv6Cidr {
            Ipv6Cidr::new(Ipv6Address::new(0xfe80, 0, 0, 2, 0, 0, 0, 0), 64)
        }

        pub const ADDR_2A: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0x3364, 0, 0, 0, 1);
        pub const ADDR_2B: Ipv6Address = Ipv6Address::new(0xfe80, 0, 0, 0x3364, 0, 0, 0, 21);
        pub fn cidr_2() -> Ipv6Cidr {
            Ipv6Cidr::new(Ipv6Address::new(0xfe80, 0, 0, 0x3364, 0, 0, 0, 0), 64)
        }
    }

    #[cfg(all(feature = "proto-ipv4", not(feature = "proto-ipv6")))]
    mod mock {
        use super::super::*;
        pub const ADDR_1A: Ipv4Address = Ipv4Address::new(192, 0, 2, 1);
        pub const ADDR_1B: Ipv4Address = Ipv4Address::new(192, 0, 2, 13);
        pub const ADDR_1C: Ipv4Address = Ipv4Address::new(192, 0, 2, 42);
        pub fn cidr_1() -> Ipv4Cidr {
            Ipv4Cidr::new(Ipv4Address::new(192, 0, 2, 0), 24)
        }

        pub const ADDR_2A: Ipv4Address = Ipv4Address::new(198, 51, 100, 1);
        pub const ADDR_2B: Ipv4Address = Ipv4Address::new(198, 51, 100, 21);
        pub fn cidr_2() -> Ipv4Cidr {
            Ipv4Cidr::new(Ipv4Address::new(198, 51, 100, 0), 24)
        }
    }

    use self::mock::*;

    #[test]
    fn test_fill() {
        let mut routes = Routes::new();

        assert_eq!(
            routes.lookup(&ADDR_1A.into(), Instant::from_millis(0)),
            None
        );
        assert_eq!(
            routes.lookup(&ADDR_1B.into(), Instant::from_millis(0)),
            None
        );
        assert_eq!(
            routes.lookup(&ADDR_1C.into(), Instant::from_millis(0)),
            None
        );
        assert_eq!(
            routes.lookup(&ADDR_2A.into(), Instant::from_millis(0)),
            None
        );
        assert_eq!(
            routes.lookup(&ADDR_2B.into(), Instant::from_millis(0)),
            None
        );

        let route = Route {
            cidr: cidr_1().into(),
            via_router: ADDR_1A.into(),
            direct: false,
            discard: false,
            weight: 1,
            source: None,
            preferred_until: None,
            expires_at: None,
        };
        routes.update(|storage| {
            storage.push(route).unwrap();
        });

        assert_eq!(
            routes.lookup(&ADDR_1A.into(), Instant::from_millis(0)),
            Some(ADDR_1A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_1B.into(), Instant::from_millis(0)),
            Some(ADDR_1A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_1C.into(), Instant::from_millis(0)),
            Some(ADDR_1A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_2A.into(), Instant::from_millis(0)),
            None
        );
        assert_eq!(
            routes.lookup(&ADDR_2B.into(), Instant::from_millis(0)),
            None
        );

        let route2 = Route {
            cidr: cidr_2().into(),
            via_router: ADDR_2A.into(),
            direct: false,
            discard: false,
            weight: 1,
            source: None,
            preferred_until: Some(Instant::from_millis(10)),
            expires_at: Some(Instant::from_millis(10)),
        };
        routes.update(|storage| {
            storage.push(route2).unwrap();
        });

        assert_eq!(
            routes.lookup(&ADDR_1A.into(), Instant::from_millis(0)),
            Some(ADDR_1A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_1B.into(), Instant::from_millis(0)),
            Some(ADDR_1A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_1C.into(), Instant::from_millis(0)),
            Some(ADDR_1A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_2A.into(), Instant::from_millis(0)),
            Some(ADDR_2A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_2B.into(), Instant::from_millis(0)),
            Some(ADDR_2A.into())
        );

        assert_eq!(
            routes.lookup(&ADDR_1A.into(), Instant::from_millis(10)),
            Some(ADDR_1A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_1B.into(), Instant::from_millis(10)),
            Some(ADDR_1A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_1C.into(), Instant::from_millis(10)),
            Some(ADDR_1A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_2A.into(), Instant::from_millis(10)),
            Some(ADDR_2A.into())
        );
        assert_eq!(
            routes.lookup(&ADDR_2B.into(), Instant::from_millis(10)),
            Some(ADDR_2A.into())
        );
    }
}
