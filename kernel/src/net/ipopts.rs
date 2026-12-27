//! IP, IPv6 and UDP options that every kind of internet socket takes the
//! same way: how their arguments are read, and those that are kept
//! without effect. As on Linux 7.0 (found by the test `ipsweep`).
use super::optnames::{is_type, is_udp};
use super::socket::{AF_INET6, SockAddr, SocketOps};
use crate::errno::*;
use crate::uaccess;
use alloc::vec::Vec;

const RAW: i32 = 3;

/// Errors of the argument that come before those of the name.
pub fn before(s: &dyn SocketOps, level: i32, name: i32, val: u64, len: u32) -> KResult<()> {
    let raw = is_type(s, RAW);
    let v6 = s.domain() == AF_INET6 as u32;
    match level {
        0 if matches!(name, 3 | 22) && len >= 4 && !(raw && v6) => _ = uaccess::read::<i32>(val)?,
        // IP_MULTICAST_IF
        0 if name == 32 && len > 0 && val == 0 && !is_type(s, 1) && !(raw && v6) => {
            return Err(EFAULT);
        }
        // UDP's, raw IPv6 sockets' own, and IPV6_NEXTHOP.
        17 if is_udp(s) => _ = int(val, len)?,
        255 if raw && v6 => _ = int(val, len)?,
        41 if v6 && name == 22 && len < 4 => return Err(EINVAL),
        _ => {}
    }
    Ok(())
}

/// An int, and nothing less.
fn int(val: u64, len: u32) -> KResult<i32> {
    if len < 4 {
        return Err(EINVAL);
    }
    uaccess::read(val)
}

/// The argument of level 0, 17 or 41's option `name`, as a socket's
/// setsockopt expects it: an int from fewer bytes, or none, if so read.
pub fn argument(level: i32, name: i32, val: u64, len: u32) -> KResult<Option<Vec<u8>>> {
    let some = |v: i32| Ok(Some(v.to_le_bytes().to_vec()));
    match (level, name) {
        // ip_setsockopt: a shorter one is a byte.
        (0, 1..=3 | 5..=15 | 18..=26 | 33 | 34 | 49) => {
            if len >= 4 {
                some(uaccess::read(val)?)
            } else if len >= 1 {
                some(uaccess::read::<u8>(val)? as i32)
            } else if matches!(name, 2 | 15 | 19 | 21 | 33 | 34 | 49) {
                Err(EINVAL)
            } else {
                some(0)
            }
        }
        // MCAST_JOIN_GROUP and MCAST_LEAVE_GROUP
        (0, 42 | 45) if len < 136 => Err(EINVAL),
        (0, 50 | 51) | (41, 76) if len != 4 => Err(EINVAL),
        (0, 50 | 51) | (17, _) | (41, 7 | 36) => some(int(val, len)?),
        // Only whether it can be read.
        (0, 4) | (41, 6) | (58 | 255, _) if len > 0 && val == 0 => Err(EFAULT),
        // MCAST_JOIN_SOURCE_GROUP and the like, MCAST_MSFILTER.
        (41, 43 | 44 | 46 | 47) if len < 264 => Err(EINVAL),
        (41, 48) if len < 144 => Err(EINVAL),
        (41, 50) if len < 20 => Err(EINVAL),
        (41, 54 | 55 | 57 | 59) if len > 0 && val == 0 => Err(EINVAL),
        // IP_IPSEC_POLICY, IP_XFRM_POLICY and IPv6's.
        (0, 16 | 17) | (41, 34 | 35) => match (val, len) {
            (0, 0) => some(0),
            (_, 0) => Err(EMSGSIZE),
            _ => {
                uaccess::read::<u8>(val)?;
                Err(EINVAL)
            }
        },
        // No pointer is 0.
        (41, 62 | 70 | 77) if len < 4 => some(0),
        (
            41,
            1..=5
            | 8
            | 11
            | 16..=19
            | 22..=26
            | 29..=31
            | 33
            | 49
            | 51
            | 53
            | 56
            | 58
            | 60
            | 62
            | 66
            | 67
            | 70
            | 72..=78,
        ) => {
            if len < 4 {
                return Err(EINVAL);
            }
            some(if val == 0 { 0 } else { uaccess::read(val)? })
        }
        // IPV6_JOIN_ANYCAST and _LEAVE_ANYCAST
        (41, 27 | 28) if len < 20 => Err(EINVAL),
        _ => Ok(None),
    }
}

/// Whether option `name` is kept here for `s`.
fn kept(s: &dyn SocketOps, level: i32, name: i32) -> bool {
    // Raw and ping sockets tell of these (cmsg::Told).
    let told = match level {
        0 => matches!(name, 6 | 7 | 18 | 23 | 25),
        41 => matches!(name, 2..=5 | 8 | 11 | 53 | 56 | 58),
        _ => false,
    };
    if told && !is_type(s, 1) && !is_udp(s) {
        return false;
    }
    match level {
        0 => {
            matches!(name, 4 | 6 | 7 | 18 | 21 | 23 | 25 | 26 | 50 | 51)
                || name == 5
                || is_type(s, RAW) && matches!(name, 15 | 19 | 22 | 24)
        }
        17 => matches!(name, 100..=104),
        41 => {
            matches!(name, 2..=5 | 8 | 11 | 22 | 24 | 30 | 31 | 33 | 53 | 56 | 58 | 60 | 70 | 72 | 73 | 75..=78)
                || is_type(s, RAW) && name == 26
        }
        _ => false,
    }
}

/// ip_options_compile, for a socket's: as kept, padded.
fn ip_options(v: &[u8]) -> KResult<Vec<u8>> {
    if v.len() > 40 {
        return Err(EINVAL);
    }
    let mut out = v.to_vec();
    out.resize(v.len().next_multiple_of(4), 0);
    let mut i = 0;
    while i < out.len() {
        match out[i] {
            0 => {
                out[i..].fill(0);
                break;
            }
            1 => i += 1,
            _ => {
                let n = out.get(i + 1).copied().unwrap_or(0) as usize;
                if n < 2 || i + n > out.len() {
                    return Err(EINVAL);
                }
                i += n;
            }
        }
    }
    Ok(out)
}

/// setsockopt of an option kept here; None: it is the socket's own.
pub fn set(s: &dyn SocketOps, level: i32, name: i32, val: &[u8]) -> Option<KResult<()>> {
    let v = val
        .get(..4)
        .map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap()));
    match (level, name) {
        // IPV6_ADDRFORM: refused for an IPv4 peer too, which Linux converts.
        (41, 1) if v != 2 => return Some(Err(EINVAL)),
        (41, 1) if is_type(s, RAW) => return Some(Err(ENOPROTOOPT)),
        (41, 1) => return Some(Err(s.peername().map_or(ENOTCONN, |_| EADDRNOTAVAIL))),
        // IPV6_2292PKTOPTIONS
        (41, 6) => return Some(if val.len() >= 16 { Err(EINVAL) } else { Ok(()) }),
        (41, 32) => return Some(Err(EINVAL)),
        // Sticky headers: whole ones, or none.
        (41, 54 | 55 | 57 | 59) if val.is_empty() => return Some(Ok(())),
        (41, 54 | 55 | 57 | 59) => {
            let whole = val.len() >= 8 && val.len() == (val[1] as usize + 1) * 8;
            return Some(if whole { Ok(()) } else { Err(EINVAL) });
        }
        _ => {}
    }
    if !kept(s, level, name) {
        return None;
    }
    let refused = |e| Some(Err(e));
    let v = match (level, name) {
        (0, 4) => {
            let r = ip_options(val);
            return Some(r.map(|v| s.timeouts().opts.keep(level, name, v)));
        }
        // IP_ROUTER_ALERT: raw sockets', once.
        (0, 5) if !is_type(s, RAW) => return refused(EINVAL),
        (0, 5) => match (v != 0, s.timeouts().opts.kept(level, name).is_some()) {
            (true, true) => return refused(EADDRINUSE),
            (false, false) => return refused(ENOBUFS),
            (false, true) => {
                s.timeouts().opts.forget(level, name);
                return Some(Ok(()));
            }
            _ => 1,
        },
        (0, 21) | (41, 73) if !(0..=255).contains(&v) => return refused(EINVAL),
        // IP_RECVFRAGSIZE
        (0, 25) if is_type(s, 1) => return refused(EINVAL),
        (0, 26) | (41, 31) if !matches!(v, 0 | 1) => return refused(EINVAL),
        (0, 50) | (41, 76) if v != 0 => {
            if s.netns().link_exists(u32::from_be(v as u32)) {
                v
            } else {
                return refused(EADDRNOTAVAIL);
            }
        }
        // IP_LOCAL_PORT_RANGE
        (0, 51) => {
            let (lo, hi) = (v as u32 & 0xffff, v as u32 >> 16);
            if lo != 0 && hi != 0 && lo > hi {
                return refused(EINVAL);
            }
            v
        }
        (0, 21) | (41, 73) => v,
        (17, 100) if !matches!(v, 0 | 2 | 3) => return refused(ENOPROTOOPT),
        (17, 103) if !(0..=65535).contains(&v) => return refused(EINVAL),
        (17, 100 | 103) => v,
        // IPV6_NEXTHOP
        (41, 22) => return refused(ENOPROTOOPT),
        (41, 24) if v != 0 && v < 1280 => return refused(EINVAL),
        (41, 24) => v,
        // IPV6_V6ONLY: a raw socket has its number.
        (41, 26) => return refused(EINVAL),
        (41, 72) => match prefer(v) {
            Some(v) => v,
            None => return refused(EINVAL),
        },
        _ => (v != 0) as i32,
    };
    s.timeouts()
        .opts
        .keep(level, name, v.to_le_bytes().to_vec());
    // The socket hears of UDP_GRO too.
    ((level, name) != (17, 104)).then_some(Ok(()))
}

const PREFER_TMP: i32 = 1;
const PREFER_PUBLIC: i32 = 2;
const PREFER_COA: i32 = 4;
const PREFER_PUBTMP_DEFAULT: i32 = 0x100;
const PREFER_HOME: i32 = 0x400;

/// IPV6_ADDR_PREFERENCES (ip6_sock_set_addr_preferences): what is told of
/// them after asking for `v`.
fn prefer(v: i32) -> Option<i32> {
    let one = |bits: i32| (v & bits).count_ones() <= 1;
    if !one(PREFER_PUBLIC | PREFER_TMP | PREFER_PUBTMP_DEFAULT)
        || !one(PREFER_HOME | PREFER_COA)
        || !one(8 | 0x800)
    {
        return None;
    }
    let mut out = match v {
        _ if v & PREFER_PUBLIC != 0 => PREFER_PUBLIC,
        _ if v & PREFER_TMP != 0 => PREFER_TMP,
        _ => PREFER_PUBTMP_DEFAULT,
    };
    out |= if v & PREFER_COA != 0 {
        PREFER_COA
    } else {
        PREFER_HOME
    };
    Some(out)
}

/// getsockopt of `name` into `len` bytes, if it is told of here.
pub fn get(s: &dyn SocketOps, level: i32, name: i32, len: usize) -> Option<KResult<Vec<u8>>> {
    let raw = is_type(s, RAW);
    let int = |v: i32| Some(Ok(v.to_le_bytes().to_vec()));
    match (level, name) {
        // IP_PKTOPTIONS and IPV6_2292PKTOPTIONS
        (0, 9) | (41, 6 | 54 | 55 | 57 | 59) => return Some(Ok(Vec::new())),
        // IP_PROTOCOL: the socket's number, that is its port.
        (0, 52) => {
            let port = match s.sockname() {
                Ok(SockAddr::Inet(_, p) | SockAddr::Inet6(_, p, _)) => p,
                _ => 0,
            };
            return int(port as i32);
        }
        // The multicast filters, with less than a name.
        (0, 41 | 48) if raw => return Some(Err(EINVAL)),
        (41, 1) if raw => return Some(Err(ENOPROTOOPT)),
        (41, 1) => {
            return match s.peername() {
                Ok(_) => int(AF_INET6 as i32),
                Err(_) => Some(Err(ENOTCONN)),
            };
        }
        (41, 24) if s.peername().is_err() => return Some(Err(ENOTCONN)),
        (41, 24) => return None,
        (41, 32) => return Some(Err(if len < 32 { EINVAL } else { ENOENT })),
        // IPV6_PATHMTU
        (41, 61) if len < 32 => return Some(Err(EINVAL)),
        (41, 61) => {
            return Some(match s.peername().and_then(|_| s.getsockopt(41, 24)) {
                // No address, then the MTU.
                Ok(mtu) => Ok([alloc::vec![0; 28], mtu].concat()),
                Err(_) => Err(ENOTCONN),
            });
        }
        // MCAST_MSFILTER
        (41, 48) => return Some(Err(if len < 144 { EINVAL } else { EADDRNOTAVAIL })),
        _ => {}
    }
    if !kept(s, level, name) {
        return None;
    }
    if let Some(v) = s.timeouts().opts.kept(level, name) {
        return Some(Ok(v));
    }
    match (level, name) {
        (0, 4) => Some(Ok(Vec::new())),
        (41, 70) => int(1), // IPV6_AUTOFLOWLABEL
        (41, 72) => int(PREFER_PUBTMP_DEFAULT | PREFER_HOME),
        _ => int(0),
    }
}
