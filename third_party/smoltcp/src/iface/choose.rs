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
