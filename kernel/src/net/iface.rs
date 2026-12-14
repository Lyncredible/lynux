//! Interface ioctls on any socket (netdevice(7)), in the socket's network
//! namespace: SIOCGIFCONF, SIOCGIFINDEX/NAME, SIOCG/SIFFLAGS, and the
//! address, netmask, broadcast, MTU and hardware-address getters; and
//! SIOCETHTOOL's link, offload and timestamping queries.
use super::{Link, NetNs};
use crate::errno::*;
use crate::uaccess;
use alloc::vec::Vec;
use smoltcp::wire::IpCidr;

const SIOCGIFNAME: u32 = 0x8910;
const SIOCGIFCONF: u32 = 0x8912;
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const SIOCGIFADDR: u32 = 0x8915;
const SIOCGIFBRDADDR: u32 = 0x8919;
const SIOCGIFNETMASK: u32 = 0x891b;
const SIOCGIFMTU: u32 = 0x8921;
const SIOCSIFMTU: u32 = 0x8922;
const SIOCGIFHWADDR: u32 = 0x8927;
const SIOCGIFINDEX: u32 = 0x8933;
const SIOCETHTOOL: u32 = 0x8946;
const IFREQ: usize = 40;
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;

pub fn is_ifreq(cmd: u32) -> bool {
    matches!(
        cmd,
        SIOCGIFNAME
            | SIOCGIFCONF
            | SIOCGIFFLAGS
            | SIOCSIFFLAGS
            | SIOCGIFADDR
            | SIOCGIFBRDADDR
            | SIOCGIFNETMASK
            | SIOCGIFMTU
            | SIOCSIFMTU
            | SIOCGIFHWADDR
            | SIOCGIFINDEX
            | SIOCETHTOOL
    )
}

fn v4(l: &Link) -> Option<(core::net::Ipv4Addr, u8)> {
    l.addrs.iter().find_map(|c| match c {
        IpCidr::Ipv4(c) => Some((c.address(), c.prefix_len())),
        _ => None,
    })
}

fn sockaddr_in(b: &mut [u8], a: core::net::Ipv4Addr) {
    b[..16].fill(0);
    b[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
    b[4..8].copy_from_slice(&a.octets());
}

fn name_of(r: &[u8; IFREQ]) -> &[u8] {
    let n = r[..16].iter().position(|&c| c == 0).unwrap_or(16);
    &r[..n]
}

pub fn ioctl(ns: &NetNs, cmd: u32, arg: u64) -> KResult<u64> {
    if cmd == SIOCGIFCONF {
        return ifconf(ns, arg);
    }
    let mut r: [u8; IFREQ] = uaccess::read(arg)?;
    let links = ns.links.lock().clone();
    if cmd == SIOCGIFNAME {
        let idx = i32::from_le_bytes(r[16..20].try_into().unwrap());
        let l = links.iter().find(|l| l.index as i32 == idx).ok_or(ENODEV)?;
        r[..16].fill(0);
        r[..l.name.len()].copy_from_slice(l.name.as_bytes());
        uaccess::write_bytes(arg, &r)?;
        return Ok(0);
    }
    let l = links
        .iter()
        .find(|l| l.name.as_bytes() == name_of(&r))
        .ok_or(ENODEV)?;
    if cmd == SIOCETHTOOL {
        let data = u64::from_le_bytes(r[16..24].try_into().unwrap());
        return ethtool(ns, l, data);
    }
    let u = &mut r[16..];
    match cmd {
        SIOCGIFINDEX => u[..4].copy_from_slice(&l.index.to_le_bytes()),
        SIOCGIFFLAGS => u[..2].copy_from_slice(&l.flags.to_le_bytes()),
        SIOCSIFFLAGS => {
            if !crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN) {
                return Err(EPERM);
            }
            let f = u16::from_le_bytes([u[0], u[1]]);
            if (f & super::IFF_UP != 0) != l.up {
                ns.set_up(l.index, f & super::IFF_UP != 0);
            }
            return Ok(0);
        }
        SIOCGIFADDR | SIOCGIFNETMASK | SIOCGIFBRDADDR => {
            let (a, p) = v4(l).ok_or(EADDRNOTAVAIL)?;
            let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
            let v = match cmd {
                SIOCGIFADDR => a,
                SIOCGIFNETMASK => mask.into(),
                _ if l.flags & super::IFF_BROADCAST == 0 => return Err(EADDRNOTAVAIL),
                _ => (u32::from(a) | !mask).into(),
            };
            sockaddr_in(u, v);
        }
        SIOCGIFMTU => u[..4].copy_from_slice(&l.mtu.to_le_bytes()),
        SIOCSIFMTU => {
            if !crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN) {
                return Err(EPERM);
            }
            let mtu = i32::from_le_bytes(u[..4].try_into().unwrap());
            ns.set_mtu(l.index, mtu as i64)?;
            return Ok(0);
        }
        SIOCGIFHWADDR => {
            let ty = if l.flags & super::IFF_LOOPBACK != 0 {
                ARPHRD_LOOPBACK
            } else {
                ARPHRD_ETHER
            };
            u[..16].fill(0);
            u[0..2].copy_from_slice(&ty.to_le_bytes());
            u[2..8].copy_from_slice(&l.mac);
        }
        _ => return Err(ENOTTY),
    }
    uaccess::write_bytes(arg, &r)?;
    Ok(0)
}

/// SIOCGIFCONF: an ifreq (name, IPv4 address) per interface with one; a
/// NULL buffer asks for the length needed.
fn ifconf(ns: &NetNs, arg: u64) -> KResult<u64> {
    let len: i32 = uaccess::read(arg)?;
    let buf: u64 = uaccess::read(arg + 8)?;
    let mut out: Vec<[u8; IFREQ]> = Vec::new();
    for l in ns.links.lock().iter() {
        if let Some((a, _)) = v4(l) {
            let mut r = [0u8; IFREQ];
            r[..l.name.len()].copy_from_slice(l.name.as_bytes());
            sockaddr_in(&mut r[16..], a);
            out.push(r);
        }
    }
    if buf == 0 {
        uaccess::write::<i32>(arg, (out.len() * IFREQ) as i32)?;
        return Ok(0);
    }
    let n = out.len().min(len.max(0) as usize / IFREQ);
    for (i, r) in out.iter().take(n).enumerate() {
        uaccess::write_bytes(buf + (i * IFREQ) as u64, r)?;
    }
    uaccess::write::<i32>(arg, (n * IFREQ) as i32)?;
    Ok(0)
}

const ETHTOOL_GDRVINFO: u32 = 0x3;
const ETHTOOL_GLINK: u32 = 0xa;
const ETHTOOL_GRXCSUM: u32 = 0x14;
const ETHTOOL_SRXCSUM: u32 = 0x15;
const ETHTOOL_GTXCSUM: u32 = 0x16;
const ETHTOOL_STXCSUM: u32 = 0x17;
const ETHTOOL_GSG: u32 = 0x18;
const ETHTOOL_SSG: u32 = 0x19;
const ETHTOOL_GTSO: u32 = 0x1e;
const ETHTOOL_STSO: u32 = 0x1f;
const ETHTOOL_GGSO: u32 = 0x23;
const ETHTOOL_SGSO: u32 = 0x24;
const ETHTOOL_GFLAGS: u32 = 0x25;
const ETHTOOL_SFLAGS: u32 = 0x26;
const ETHTOOL_GGRO: u32 = 0x2b;
const ETHTOOL_SGRO: u32 = 0x2c;
const ETHTOOL_GET_TS_INFO: u32 = 0x41;
/// SOF_TIMESTAMPING_TX_SOFTWARE | RX_SOFTWARE | SOFTWARE.
const SOFT_TS: u32 = 0x1a;

/// SIOCETHTOOL: `data` points at a command-tagged struct. lo offloads
/// segmentation and checksums; the NIC only GSO and GRO, as software.
fn ethtool(ns: &NetNs, l: &Link, data: u64) -> KResult<u64> {
    let cmd: u32 = uaccess::read(data)?;
    let lo = l.flags & super::IFF_LOOPBACK != 0;
    let value = |v: u32| -> KResult<u64> {
        uaccess::write::<[u32; 2]>(data, [cmd, v])?;
        Ok(0)
    };
    match cmd {
        ETHTOOL_GET_TS_INFO => {
            let mut b = [0u32; 11];
            b[0] = cmd;
            b[1] = SOFT_TS;
            b[2] = u32::MAX; // no PHC
            uaccess::write(data, b)?;
            Ok(0)
        }
        ETHTOOL_GDRVINFO if !lo => {
            let mut b = [0u8; 196];
            b[..4].copy_from_slice(&cmd.to_le_bytes());
            b[4..14].copy_from_slice(b"virtio_net");
            b[36..41].copy_from_slice(b"1.0.0");
            b[100..107].copy_from_slice(b"virtio0");
            uaccess::write_bytes(data, &b)?;
            Ok(0)
        }
        ETHTOOL_GLINK => value(l.up as u32),
        ETHTOOL_GTSO | ETHTOOL_GSG | ETHTOOL_GTXCSUM | ETHTOOL_GRXCSUM => value(lo as u32),
        ETHTOOL_GGSO | ETHTOOL_GGRO => value(1),
        ETHTOOL_GFLAGS => value(0),
        ETHTOOL_STSO | ETHTOOL_SSG | ETHTOOL_STXCSUM | ETHTOOL_SRXCSUM | ETHTOOL_SGSO
        | ETHTOOL_SGRO | ETHTOOL_SFLAGS => {
            if !crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN) {
                return Err(EPERM);
            }
            Ok(0)
        }
        _ => Err(EOPNOTSUPP),
    }
}
