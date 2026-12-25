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

        let tcp_packet = check!(TcpPacket::new_checked(ip_payload));
        let mut tcp_repr = check!(TcpRepr::parse(
            &tcp_packet,
            &src_addr,
            &dst_addr,
            &self.caps.checksum
        ));

        for tcp_socket in sockets
            .items_mut()
            .filter_map(|i| Socket::downcast_mut(&mut i.socket))
        {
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
                }
                return reply.map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
            }
        }

        // Lynux: see `Interface::set_listeners`.
        let full = |(l, only): &(IpListenEndpoint, Option<IpVersion>)| {
            l.port == tcp_repr.dst_port
                && l.addr.is_none_or(|a| a == dst_addr)
                && only.is_none_or(|v| v == dst_addr.version())
        };
        if tcp_repr.control == TcpControl::Syn
            && tcp_repr.ack_number.is_none()
            && self.listeners.iter().any(full)
        {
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
