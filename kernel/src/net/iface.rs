//! Interface ioctls on any socket (netdevice(7)), in the socket's network
//! namespace: SIOCGIFCONF, SIOCGIFINDEX/NAME, SIOCG/SIFFLAGS, and the
//! address, netmask, broadcast, MTU and hardware-address getters; and
//! SIOCETHTOOL's link, offload and timestamping queries.
use super::addr::{self, Set};
use super::{Link, NetNs};
use crate::errno::*;
use crate::uaccess;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

const SIOCADDRT: u32 = 0x890b;
const SIOCDELRT: u32 = 0x890c;
const SIOCGIFNAME: u32 = 0x8910;
const SIOCGIFCONF: u32 = 0x8912;
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const SIOCGIFADDR: u32 = 0x8915;
const SIOCSIFADDR: u32 = 0x8916;
const SIOCDIFADDR: u32 = 0x8936;
const SIOCGIFDSTADDR: u32 = 0x8917;
const SIOCSIFDSTADDR: u32 = 0x8918;
const SIOCGIFBRDADDR: u32 = 0x8919;
const SIOCSIFBRDADDR: u32 = 0x891a;
const SIOCGIFNETMASK: u32 = 0x891b;
const SIOCSIFNETMASK: u32 = 0x891c;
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
        SIOCGIFNAME | SIOCGIFCONF | SIOCGIFFLAGS | SIOCSIFFLAGS | SIOCGIFADDR | SIOCSIFADDR
            ..=SIOCSIFNETMASK
                | SIOCGIFMTU
                | SIOCSIFMTU
                | SIOCGIFHWADDR
                | SIOCGIFINDEX
                | SIOCETHTOOL
                | SIOCDIFADDR
                | SIOCADDRT
                | SIOCDELRT
    )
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

/// The ioctls of IPv4 addresses, which only AF_INET and AF_PACKET sockets
/// have; an IPv6 one has SIOCSIFADDR and SIOCDIFADDR of its own.
pub fn is_addr(cmd: u32) -> bool {
    matches!(
        cmd,
        SIOCGIFADDR | SIOCDIFADDR | SIOCSIFADDR..=SIOCSIFNETMASK
    )
}

/// SIOCSIFADDR and SIOCDIFADDR on an IPv6 socket, with a struct in6_ifreq
/// (addrconf_add_ifaddr, addrconf_del_ifaddr).
pub fn ioctl6(ns: &NetNs, cmd: u32, arg: u64) -> KResult<u64> {
    if !matches!(cmd, SIOCSIFADDR | SIOCDIFADDR) {
        return Err(ENOTTY);
    }
    if !crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN) {
        return Err(EPERM);
    }
    let r: [u8; 24] = uaccess::read(arg)?;
    let ip = core::net::Ipv6Addr::from(<[u8; 16]>::try_from(&r[..16]).unwrap());
    let int = |o: usize| u32::from_le_bytes(r[o..o + 4].try_into().unwrap());
    let plen = u8::try_from(int(16)).ok().filter(|p| *p <= 128);
    let plen = plen.ok_or(EINVAL)?;
    {
        let mut links = ns.links.lock();
        let total: usize = links.iter().map(|l| l.addrs.len()).sum();
        let l = (links.iter_mut().find(|l| l.index == int(20))).ok_or(ENODEV)?;
        let at = l.addrs.iter().position(|a| a.address() == ip.into());
        if cmd == SIOCDIFADDR {
            let i = at.filter(|&i| l.addrs[i].prefix_len() == plen);
            ns.take_addr(l, i.ok_or(EADDRNOTAVAIL)?, Default::default());
        } else {
            if ip.is_multicast() || ip.is_unspecified() {
                return Err(EADDRNOTAVAIL);
            }
            if ip.is_loopback() && l.flags & super::IFF_LOOPBACK == 0 {
                return Err(EADDRNOTAVAIL);
            }
            if at.is_some() {
                return Err(EEXIST);
            }
            if total >= addr::MAX_ADDRS {
                return Err(ENOBUFS);
            }
            let new = addr::Addr::new(smoltcp::wire::IpCidr::new(ip.into(), plen), l.name);
            ns.put_addr6(l, new, Default::default())?;
        }
    }
    ns.sync_addrs();
    Ok(0)
}

pub fn ioctl(ns: &NetNs, cmd: u32, arg: u64) -> KResult<u64> {
    if cmd == SIOCGIFCONF {
        return ifconf(ns, arg);
    }
    if cmd == SIOCDIFADDR {
        return Err(ENOTTY);
    }
    let mut r: [u8; IFREQ] = uaccess::read(arg)?;
    let admin = || match crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN)
    {
        true => Ok(()),
        false => Err(EPERM),
    };
    if matches!(
        cmd,
        SIOCSIFFLAGS | SIOCSIFMTU | SIOCSIFADDR | SIOCSIFNETMASK
    ) || matches!(cmd, SIOCSIFBRDADDR | SIOCSIFDSTADDR)
    {
        admin()?;
    }
    let links = ns.links.lock().clone();
    if cmd == SIOCGIFNAME {
        let idx = i32::from_le_bytes(r[16..20].try_into().unwrap());
        let l = links.iter().find(|l| l.index as i32 == idx).ok_or(ENODEV)?;
        r[..16].fill(0);
        r[..l.name.len()].copy_from_slice(l.name.as_bytes());
        uaccess::write_bytes(arg, &r)?;
        return Ok(0);
    }
    // "eth0:1": an address with that label, on eth0.
    let label = String::from_utf8_lossy(name_of(&r)).into_owned();
    let dev = label.split(':').next().unwrap_or("");
    let l = links.iter().find(|l| l.name == dev).ok_or(ENODEV)?;
    if cmd == SIOCETHTOOL {
        let data = u64::from_le_bytes(r[16..24].try_into().unwrap());
        return ethtool(ns, l, data);
    }
    let u = &mut r[16..];
    match cmd {
        SIOCGIFINDEX => u[..4].copy_from_slice(&l.index.to_le_bytes()),
        SIOCGIFFLAGS => u[..2].copy_from_slice(&l.flags.to_le_bytes()),
        SIOCSIFFLAGS => {
            let f = u16::from_le_bytes([u[0], u[1]]);
            if label != l.name {
                addr::find(l, &label).ok_or(EADDRNOTAVAIL)?;
                if f & super::IFF_UP == 0 {
                    ns.drop_alias(l.index, &label)?;
                }
                return Ok(0);
            }
            if (f & super::IFF_UP != 0) != l.up {
                ns.set_up(l.index, f & super::IFF_UP != 0);
            }
            return Ok(0);
        }
        SIOCSIFADDR | SIOCSIFNETMASK | SIOCSIFBRDADDR | SIOCSIFDSTADDR => {
            if u[..2] != 2u16.to_le_bytes() {
                return Err(EINVAL);
            }
            let what = match cmd {
                SIOCSIFADDR => Set::Addr,
                SIOCSIFNETMASK => Set::Mask,
                SIOCSIFBRDADDR => Set::Broadcast,
                _ => Set::Peer,
            };
            ns.set_v4(l.index, &label, what, Ipv4Addr::new(u[4], u[5], u[6], u[7]))?;
            return Ok(0);
        }
        SIOCGIFADDR | SIOCGIFNETMASK | SIOCGIFBRDADDR | SIOCGIFDSTADDR => {
            // An address given (4.4BSD's way) picks among those labelled so.
            let own = Ipv4Addr::new(u[4], u[5], u[6], u[7]);
            let given = u[..2] == 2u16.to_le_bytes();
            let a = (l.addrs.iter())
                .find(|a| given && a.label == label && a.address() == own.into())
                .or_else(|| addr::find(l, &label).map(|i| &l.addrs[i]))
                .ok_or(EADDRNOTAVAIL)?;
            let (ip, p) = a.v4().ok_or(EADDRNOTAVAIL)?;
            let v = match cmd {
                SIOCGIFADDR => ip,
                SIOCGIFNETMASK => addr::mask(p).into(),
                SIOCGIFBRDADDR => a.broadcast,
                _ => a.peer,
            };
            sockaddr_in(u, v);
        }
        SIOCGIFMTU => u[..4].copy_from_slice(&l.mtu.to_le_bytes()),
        SIOCSIFMTU => {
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

/// SIOCGIFCONF: an ifreq (label, address) per IPv4 address; a
/// NULL buffer asks for the length needed.
fn ifconf(ns: &NetNs, arg: u64) -> KResult<u64> {
    let len: i32 = uaccess::read(arg)?;
    let buf: u64 = uaccess::read(arg + 8)?;
    let mut out: Vec<[u8; IFREQ]> = Vec::new();
    for l in ns.links.lock().iter() {
        for a in &l.addrs {
            let Some((ip, _)) = a.v4() else { continue };
            let mut r = [0u8; IFREQ];
            let n = a.label.len().min(15);
            r[..n].copy_from_slice(&a.label.as_bytes()[..n]);
            sockaddr_in(&mut r[16..], ip);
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
