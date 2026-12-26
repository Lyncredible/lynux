use super::*;

use crate::socket::tcp::Socket;

impl InterfaceInner {
    pub(crate) fn process_tcp<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        _handled_by_raw_socket: bool,
        ip_repr: IpRepr,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        let (src_addr, dst_addr) = (ip_repr.src_addr(), ip_repr.dst_addr());

        // Per RFC 1122 §3.2.1.3, the unspecified address must never appear as a source
        // or destination in any IP datagram. Drop such TCP segments early to avoid
        // creating sockets with unspecified peers (which would later panic on egress).
        // This is not done at the iface level because it might be useful with
        // UDP or raw sockets, but it's definitely not useful for TCP.
        if src_addr.is_unspecified() || dst_addr.is_unspecified() {
            return None;
        }
        // Lynux: nor is there TCP with a group (tcp_v4_rcv: PACKET_HOST).
        if !src_addr.is_unicast() || !dst_addr.is_unicast() || self.is_broadcast(&dst_addr) && !self.has_ip_addr(dst_addr) {
            return None;
        }

        let tcp_packet = check!(TcpPacket::new_checked(ip_payload));
        let mut tcp_repr = check!(TcpRepr::parse(
            &tcp_packet,
            &src_addr,
            &dst_addr,
            &self.caps.checksum
        ));

        // Lynux: a connection in TIME-WAIT comes before listeners.
        let ends = (
            crate::wire::IpEndpoint::new(dst_addr, tcp_repr.dst_port),
            crate::wire::IpEndpoint::new(src_addr, tcp_repr.src_port),
        );
        let (now, stay) = (self.now, self.time_waits_stay);
        let mut again = false;
        self.next_isn = None;
        if let Some(w) = self.time_waits.get_mut(&ends) {
            use crate::socket::tcp::Waited;
            match w.process(now, &ip_repr, &tcp_repr, stay) {
                Waited::Taken => return None,
                Waited::Reply((ip, tcp)) => return Some(Packet::new(ip, IpPayload::Tcp(tcp))),
                Waited::Over => {
                    self.time_waits.remove(&ends);
                    return None;
                }
                Waited::New => again = true,
            }
        }

        let by_lo = self.came_by_lo(&ip_repr);
        // Lynux: the listener for a new connection (inet_lhash2_lookup): one on
        // the address, then one on the interface or an IPv4 one, best both.
        let mut listener = None;
        // Without SYN or ACK a segment gets no answer there either.
        if tcp_repr.ack_number.is_none() {
            let takes = |l: &&Listener| {
                l.at.port == tcp_repr.dst_port
                    && l.at.addr.is_none_or(|a| a == dst_addr)
                    && l.only.is_none_or(|v| v == dst_addr.version())
                    && l.device.takes(by_lo)
            };
            let score = |l: &Listener| (l.device.get() != 0) as u8 + l.place.v4 as u8;
            let all = || self.listeners.iter().filter(takes);
            let on = all().any(|l| l.at.addr.is_some());
            let best = all().filter(|l| l.at.addr.is_some() == on);
            let best = best.map(|l| (l.place, score(l), l)).collect();
            if let Some(best) = crate::iface::find(best) {
                let header = tcp_packet.header_len() as usize;
                let alike = |id| all().any(|l| l.id == id);
                let id = (best.choose).choose(&ip_repr, ip_payload, header, &alike);
                listener = Some(id.unwrap_or(best.id));
            }
        }

        if again && let Some(w) = self.time_waits.get(&ends) {
            if listener.is_none() {
                let (ip, tcp) = w.answer(&ip_repr, &tcp_repr);
                return Some(Packet::new(ip, IpPayload::Tcp(tcp)));
            }
            self.next_isn = Some(w.next_isn());
            self.time_waits.remove(&ends);
        }

        for tcp_socket in sockets
            .items_mut()
            .filter_map(|i| Socket::downcast_mut(&mut i.socket))
        {
            if tcp_socket.listener().is_some_and(|id| listener != Some(id)) {
                continue;
            }
            if !tcp_socket.device.takes(by_lo) {
                continue;
            }
            if tcp_socket.accepts(self, &ip_repr, &tcp_repr) {
                // Lynux: the socket's filter.
                match tcp_socket.filtered(&ip_repr, ip_payload) {
                    None => return None,
                    Some(k) => tcp_repr.payload = &tcp_repr.payload[..k.min(tcp_repr.payload.len())],
                }
                let reply = tcp_socket.process(self, &ip_repr, &tcp_repr);
                // Lynux: the reply goes with the socket's packet id.
                #[cfg(feature = "packetmeta-id")]
                if reply.is_some() {
                    self.reply_meta_id = tcp_socket.meta_id();
                    self.reply_flow = tcp_socket.flow();
                }
                return reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
            }
        }

        // Lynux: see `Interface::set_listeners`.
        if listener.is_some() {
            return None;
        }

        if tcp_repr.control == TcpControl::Rst
            || ip_repr.dst_addr().is_unspecified()
            || ip_repr.src_addr().is_unspecified()
        {
            // Never reply to a TCP RST packet with another TCP RST packet.
            // Never send a TCP RST packet with unspecified addresses.
            // Lynux: a raw socket that got a copy doesn't change that, as Linux.
            None
        } else {
            // The packet wasn't handled by a socket, send a TCP RST packet.
            let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
            Some(Packet::new(ip, IpPayload::Tcp(tcp)))
        }
    }
}
