//! Socket syscalls.
use super::fs::{file, install_fd, iovecs};
use crate::errno::*;
use crate::fd::{File, O_NONBLOCK, O_RDWR};
use crate::fs::Node;
use crate::net::socket::*;
use crate::net::unix::UnixSocket;
use crate::uaccess;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

const SOCK_NONBLOCK: u32 = 0o4000;
const SOCK_CLOEXEC: u32 = 0o2000000;

fn sock(fd: i32) -> KResult<Arc<File>> {
    let f = file(fd)?;
    is_sock(&f)?;
    Ok(f)
}

fn is_sock(f: &File) -> KResult<()> {
    f.node.as_socket().map(|_| ()).ok_or(ENOTSOCK)
}

fn ops(f: &File) -> &dyn SocketOps {
    f.node.as_socket().unwrap()
}

fn install(node: Arc<dyn Node>, flags: u32) -> KResult<u64> {
    let nb = if flags & SOCK_NONBLOCK != 0 {
        O_NONBLOCK
    } else {
        0
    };
    install_fd(
        File::new(node, O_RDWR | nb, String::new()),
        flags & SOCK_CLOEXEC != 0,
    )
}

/// The checks Linux makes before any family code (__sys_socket_create,
/// __sock_create): unknown type flags, then the family's range, then the
/// type's.
fn socket_args(domain: u32, ty: u32) -> KResult<()> {
    const SOCK_TYPE_MASK: u32 = 0xf;
    const SOCK_MAX: u32 = 11;
    if ty & !SOCK_TYPE_MASK & !(SOCK_CLOEXEC | O_NONBLOCK) != 0 {
        return Err(EINVAL);
    }
    if domain >= 46 {
        return Err(EAFNOSUPPORT); // NPROTO
    }
    if ty & SOCK_TYPE_MASK >= SOCK_MAX {
        return Err(EINVAL);
    }
    Ok(())
}

pub fn sys_socket(domain: u32, ty: u32, proto: u32) -> KResult<u64> {
    socket_args(domain, ty)?;
    let kind = ty & 0xf;
    let node: Arc<dyn Node> = match domain as u16 {
        AF_UNIX => match kind {
            1 | 2 | 5 => UnixSocket::new(kind),
            _ => return Err(EPROTONOSUPPORT),
        },
        AF_INET | AF_INET6 => {
            let v6 = domain as u16 == AF_INET6;
            if !crate::net::is_up() {
                return Err(EAFNOSUPPORT);
            }
            // Linux ping_init_sock: ICMP echo sockets only for the groups
            // in net.ipv4.ping_group_range, whatever the capabilities.
            if kind == SOCK_DGRAM
                && (proto == 1 && !v6 || proto == 58 && v6)
                && !crate::net::current().ping_allowed()
            {
                return Err(EACCES);
            }
            match (kind, proto) {
                (SOCK_STREAM, 0 | 6) => InetSocket::new(true, v6),
                (SOCK_DGRAM, 0 | 17) => InetSocket::new(false, v6),
                (SOCK_DGRAM, 1) if !v6 => crate::net::icmp::IcmpSocket::new(false),
                (SOCK_DGRAM, 58) if v6 => crate::net::icmp::IcmpSocket::new(true),
                (3, _) => crate::net::raw::RawSocket::new(v6, proto)?,
                _ => return Err(EPROTONOSUPPORT),
            }
        }
        crate::net::netlink::AF_NETLINK => crate::net::netlink::NetlinkSocket::new(kind, proto)?,
        crate::net::packet::AF_PACKET => {
            if !crate::net::is_up() {
                return Err(EAFNOSUPPORT);
            }
            crate::net::packet::PacketSocket::new(kind, proto)?
        }
        _ => return Err(EAFNOSUPPORT),
    };
    install(node, ty)
}

pub fn sys_socketpair(domain: u32, ty: u32, _proto: u32, sv: u64) -> KResult<u64> {
    // Linux checks the flags, then stores the two reserved fd numbers in
    // sv (EFAULT) before it creates the sockets and checks the family.
    if ty & !0xf & !(SOCK_CLOEXEC | O_NONBLOCK) != 0 {
        return Err(EINVAL);
    }
    uaccess::write::<[i32; 2]>(sv, [-1, -1])?;
    socket_args(domain, ty)?;
    if domain as u16 != AF_UNIX {
        return Err(EOPNOTSUPP);
    }
    let (a, b) = UnixSocket::pair(ty & 0xf);
    let fa = install(a, ty)?;
    let fb = match install(b, ty) {
        Ok(fb) => fb,
        Err(e) => {
            let _ = crate::task::current().files().lock().close(fa as i32);
            return Err(e);
        }
    };
    uaccess::write::<[i32; 2]>(sv, [fa as i32, fb as i32])?;
    Ok(0)
}

// The *_file forms work on an open file, for io_uring's registered files.

pub fn sys_bind(fd: i32, addr: u64, len: u32) -> KResult<u64> {
    bind_file(&*file(fd)?, addr, len)
}

pub fn bind_file(f: &File, addr: u64, len: u32) -> KResult<u64> {
    is_sock(f)?;
    ops(f).bind(SockAddr::from_user(addr, len)?)?;
    Ok(0)
}

pub fn sys_connect(fd: i32, addr: u64, len: u32) -> KResult<u64> {
    connect_file(&*file(fd)?, addr, len)
}

pub fn connect_file(f: &File, addr: u64, len: u32) -> KResult<u64> {
    // Linux looks up the fd (EBADF), copies the address in
    // (move_addr_to_kernel: a length past sockaddr_storage is EINVAL, a bad
    // pointer EFAULT), and only then wants a socket (ENOTSOCK).
    if len as i32 > 128 || (len as i32) < 0 {
        return Err(EINVAL);
    }
    if len > 0 {
        let mut b = [0u8; 128];
        uaccess::read_bytes(addr, &mut b[..len as usize])?;
    }
    is_sock(f)?;
    let addr = match SockAddr::from_user(addr, len) {
        // The socket looks at its state first.
        Err(EAFNOSUPPORT) => SockAddr::Raw(Default::default()),
        a => a?,
    };
    ops(f).connect(addr, f.nonblock())?;
    Ok(0)
}

pub fn sys_listen(fd: i32, backlog: i32) -> KResult<u64> {
    listen_file(&*file(fd)?, backlog)
}

pub fn listen_file(f: &File, backlog: i32) -> KResult<u64> {
    is_sock(f)?;
    // Negative means the system maximum, as on Linux.
    ops(f).listen(if backlog < 0 { 4096 } else { backlog as usize })?;
    Ok(0)
}

pub fn sys_accept4(fd: i32, addr: u64, lenp: u64, flags: u32) -> KResult<u64> {
    accept_file(&*file(fd)?, addr, lenp, flags)
}

pub fn accept_file(f: &File, addr: u64, lenp: u64, flags: u32) -> KResult<u64> {
    // Only SOCK_CLOEXEC and SOCK_NONBLOCK, checked after the fd is found
    // (EBADF) and before it must be a socket (ENOTSOCK).
    if flags & !(crate::fd::O_CLOEXEC | crate::fd::O_NONBLOCK) != 0 {
        return Err(EINVAL);
    }
    is_sock(f)?;
    let (n, peer) = ops(f).accept(f.nonblock())?;
    peer.to_user(addr, lenp)?;
    install(n, flags)
}

/// MSG_CMSG_COMPAT: refused from 64-bit callers.
const MSG_CMSG_COMPAT: u32 = 0x8000_0000;

/// Linux's import_ubuf: the buffer is range-checked (EFAULT) before the
/// fd is looked at; a length past MAX_RW_COUNT is cut to it.
fn ubuf(buf: u64, len: u64) -> KResult<u64> {
    let len = len.min(uaccess::MAX_RW_COUNT);
    if !uaccess::access_ok(buf, len) {
        return Err(EFAULT);
    }
    Ok(len)
}

pub fn sys_sendto(fd: i32, buf: u64, len: u64, flags: u32, addr: u64, alen: u32) -> KResult<u64> {
    let len = ubuf(buf, len)?;
    sendto_file(&*file(fd)?, buf, len, flags, addr, alen)
}

pub fn sendto_file(f: &File, buf: u64, len: u64, flags: u32, addr: u64, alen: u32) -> KResult<u64> {
    let len = ubuf(buf, len)?;
    is_sock(f)?;
    let to = if addr != 0 {
        Some(dest(f, addr, alen)?)
    } else {
        None
    };
    send_iov(f, &[(buf, len)], flags, to, Ancillary::default())
}

/// The address of a send.
fn dest(f: &File, addr: u64, len: u32) -> KResult<SockAddr> {
    // SO_DOMAIN AF_INET, SO_PROTOCOL IPPROTO_UDP
    let is = |name, v: i32| {
        (ops(f).getsockopt(SOL_SOCKET, name)).is_ok_and(|b| b[..] == v.to_le_bytes())
    };
    SockAddr::dest(addr, len, || is(39, 2) && is(38, 17))
}

/// io_uring's: send what several buffers hold.
pub fn sendto_bufs(f: &File, v: &[(u64, u64)], flags: u32, addr: u64, alen: u32) -> KResult<u64> {
    is_sock(f)?;
    if v.iter().any(|&(b, l)| !uaccess::access_ok(b, l)) {
        return Err(EFAULT);
    }
    let to = match addr {
        0 => None,
        a => Some(dest(f, a, alen)?),
    };
    send_iov(f, v, flags, to, Ancillary::default())
}

/// io_uring's: receive into several buffers.
pub fn recv_bufs(f: &File, v: &[(u64, u64)], flags: u32) -> KResult<u64> {
    is_sock(f)?;
    if v.iter().any(|&(b, l)| !uaccess::access_ok(b, l)) {
        return Err(EFAULT);
    }
    let len: u64 = v.iter().map(|x| x.1).sum();
    let (data, (n, ..)) = receive_by(f, len as usize, flags, |b, nb| {
        ops(f).recvfrom(b, flags, nb)
    })?;
    if !discards(f, flags) {
        let mut rest = &data[..n.min(data.len())];
        for &(b, l) in v {
            let (now, then) = rest.split_at(rest.len().min(l as usize));
            uaccess::write_bytes(b, now)?;
            rest = then;
        }
    }
    Ok(n as u64)
}

/// Send what `iov` names: one message, or a stream's bytes in large pieces.
fn send_iov(
    f: &File,
    iov: &[(u64, u64)],
    flags: u32,
    to: Option<SockAddr>,
    mut anc: Ancillary,
) -> KResult<u64> {
    use super::fs::{MESSAGE, by_message, gather};
    let total: u64 = iov.iter().map(|x| x.1).sum();
    if total <= MESSAGE as u64 {
        return send_anc(f, &gather(f, iov)?, flags, to, anc);
    }
    if by_message(f) {
        return Err(EMSGSIZE);
    }
    let mut done = 0;
    while done < total {
        // The next piece of `iov`.
        let (mut skip, mut room) = (done, MESSAGE as u64);
        let mut part = Vec::new();
        for &(b, l) in iov {
            let off = skip.min(l);
            let n = (l - off).min(room);
            skip -= off;
            room -= n;
            part.push((b + off, n));
        }
        let want = MESSAGE as u64 - room;
        // Only the last byte of all is urgent.
        let fl = match done + want < total {
            true => flags & !MSG_OOB,
            false => flags,
        };
        // SIGPIPE only if nothing was sent.
        let fl = fl | if done > 0 { MSG_NOSIGNAL } else { 0 };
        let r = gather(f, &part)
            .and_then(|d| send_anc(f, &d, fl, to.clone(), core::mem::take(&mut anc)));
        match r {
            Err(_) if done > 0 => break,
            r => {
                let n = r?;
                done += n;
                if n < want {
                    break;
                }
            }
        }
    }
    Ok(done)
}

/// Receive up to `len` bytes by `get`, given the buffer and whether not to
/// wait. For a large one the message is waited for first, so that no large
/// buffer is held meanwhile and it is as large as the message.
pub fn receive_by<T>(
    f: &File,
    len: usize,
    flags: u32,
    mut get: impl FnMut(&mut [u8], bool) -> KResult<T>,
) -> KResult<(Vec<u8>, T)> {
    use crate::fs::{POLL_SEND, POLLRDHUP};
    use crate::net::socket::{MSG_DONTWAIT, MSG_PEEK, SIOCINQ};
    use crate::task::wait::{POLL_WAIT, WaitError, poll_generation, wait_event};
    const MSG_ERRQUEUE: u32 = 0x2000;
    const LARGE: usize = 1 << 20;
    let nb = f.nonblock() || flags & MSG_DONTWAIT != 0;
    let next = || ops(f).queue_ioctl(SIOCINQ);
    if len <= 64 << 10 || flags & MSG_ERRQUEUE != 0 || !super::fs::by_message(f) || next().is_err()
    {
        let mut data = uaccess::zeroed(len.min(LARGE))?;
        let r = get(&mut data, nb)?;
        return Ok((data, r));
    }
    let opts = ops(f).timeouts();
    let dl = opts.recv.deadline();
    // SO_PEEK_OFF may be about a later message.
    let any = flags & MSG_PEEK != 0 && opts.opts.peek_off().is_some();
    // The generation of the last attempt: poll may be ready for something
    // this receive doesn't get (SO_PEEK_OFF, a packet ring).
    let mut tried = None;
    loop {
        if !nb {
            let ready = || {
                (tried.is_none_or(|g| g < poll_generation()) && f.poll() & !POLL_SEND != 0)
                    .then_some(())
            };
            match wait_event(&[&POLL_WAIT], dl, true, ready) {
                Ok(()) => {}
                Err(WaitError::TimedOut) => return Err(EAGAIN),
                Err(_) if dl.is_some() => return Err(EINTR),
                Err(_) => return Err(ERESTARTSYS),
            }
        }
        let generation = poll_generation();
        tried = Some(generation);
        // Shut down: a receive that may wait gives what is there, or 0.
        let end = !nb && f.poll() & POLLRDHUP != 0;
        let n = match any {
            true => super::fs::MESSAGE,
            false => next().unwrap_or(0).max(LARGE),
        };
        let mut data = uaccess::zeroed(len.min(n))?;
        match get(&mut data, !end) {
            // Another reader had it.
            Err(EAGAIN) if !nb && !end => {}
            r => return r.map(|r| (data, r)),
        }
    }
}

/// SIGPIPE for a write to `f` that gave EPIPE: from pipes and stream
/// sockets only.
pub fn sigpipe(f: &File) {
    let ty = f.node.as_socket().map(|s| s.getsockopt(1, 3)); // SO_TYPE
    if ty.is_none_or(|t| t.is_ok_and(|v| v[..] == 1i32.to_le_bytes())) {
        crate::task::signal::send_thread(&crate::task::current_arc(), crate::task::signal::SIGPIPE);
    }
}

fn send_anc(
    f: &File,
    data: &[u8],
    flags: u32,
    to: Option<SockAddr>,
    anc: Ancillary,
) -> KResult<u64> {
    match ops(f).sendmsg(data, flags | MSG_NOSIGNAL, to, f.nonblock(), anc) {
        Err(EPIPE) if flags & MSG_NOSIGNAL == 0 => {
            sigpipe(f);
            Err(EPIPE)
        }
        r => r.map(|n| n as u64),
    }
}

pub fn sys_recvfrom(fd: i32, buf: u64, len: u64, flags: u32, addr: u64, lenp: u64) -> KResult<u64> {
    let len = ubuf(buf, len)?;
    recvfrom_file(&*file(fd)?, buf, len, flags, addr, lenp)
}

pub fn recvfrom_file(
    f: &File,
    buf: u64,
    len: u64,
    flags: u32,
    addr: u64,
    lenp: u64,
) -> KResult<u64> {
    let len = ubuf(buf, len)?;
    is_sock(f)?;
    let (data, (n, from, _)) = receive_by(f, len as usize, flags, |b, nb| {
        ops(f).recvfrom(b, flags, nb)
    })?;
    if !discards(f, flags) {
        uaccess::write_bytes(buf, &data[..n.min(data.len())])?;
    }
    name_to_user(&source(f, &from, flags), addr, lenp)?;
    Ok(n as u64)
}

/// MSG_TRUNC on TCP: the data is counted (and read), not copied.
fn discards(f: &File, flags: u32) -> bool {
    flags & super::super::net::socket::MSG_TRUNC != 0 && ops(f).is_tcp()
}

/// The source address a receive reports: none for TCP data and unnamed
/// unix senders (Linux leaves msg_namelen 0).
fn source(f: &File, from: &SockAddr, flags: u32) -> Vec<u8> {
    const MSG_ERRQUEUE: u32 = 0x2000;
    let unnamed = match from {
        SockAddr::Unix(p) => p.is_empty(),
        // A UDP receive ended by shutdown.
        SockAddr::Unspec => flags & MSG_ERRQUEUE == 0,
        _ => false,
    };
    if unnamed || ops(f).is_tcp() && flags & MSG_ERRQUEUE == 0 {
        return Vec::new();
    }
    from.to_bytes()
}

struct MsgHdr {
    name: u64,
    namelen: u32,
    iov: Vec<(u64, u64)>,
    control: u64,
    controllen: u64,
}

fn read_msghdr(m: u64) -> KResult<MsgHdr> {
    Ok(MsgHdr {
        name: uaccess::read(m)?,
        namelen: uaccess::read(m + 8)?,
        iov: iovecs(uaccess::read(m + 16)?, uaccess::read(m + 24)?)?,
        control: uaccess::read(m + 32)?,
        controllen: uaccess::read(m + 40)?,
    })
}

const SOL_SOCKET: i32 = 1;
const SO_BINDTODEVICE: i32 = 25;
const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;
const SCM_PIDFD: i32 = 4;
const SO_INQ: i32 = 84;
const MSG_CTRUNC: u32 = 8;
const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;

/// Parse cmsgs: SCM_RIGHTS fds become open files in flight.
/// `unix`: other levels are skipped (no protocol control messages);
/// elsewhere they go to the socket in `extra`, which judges them.
/// `inet`: as Linux's ip_cmsg_send / ip6_datagram_send_ctl, SCM_RIGHTS
/// and SCM_CREDENTIALS are ignored, and the other SOL_SOCKET ones go to
/// the socket too (__sock_cmsg_send).
fn read_control(h: &MsgHdr, unix: bool, inet: bool) -> KResult<Ancillary> {
    let mut anc = Ancillary::default();
    if h.control == 0 || h.controllen == 0 {
        return Ok(anc);
    }
    let len = (h.controllen as usize).min(64 * 1024);
    let c = uaccess::read_vec(h.control, len)?;
    let mut off = 0;
    while off + 16 <= len {
        let clen = u64::from_le_bytes(c[off..off + 8].try_into().unwrap()) as usize;
        let level = i32::from_le_bytes(c[off + 8..off + 12].try_into().unwrap());
        let ty = i32::from_le_bytes(c[off + 12..off + 16].try_into().unwrap());
        if clen < 16 || off + clen > len {
            return Err(EINVAL);
        }
        if inet && level == SOL_SOCKET {
            if ty != SCM_RIGHTS && ty != SCM_CREDENTIALS {
                anc.extra
                    .push((level, ty, c[off + 16..off + clen].to_vec()));
            }
        } else if level == SOL_SOCKET && ty == SCM_RIGHTS {
            for k in (off + 16..off + clen).step_by(4) {
                if k + 4 > off + clen {
                    break;
                }
                let fd = i32::from_le_bytes(c[k..k + 4].try_into().unwrap());
                let f = file(fd)?;
                // A ring could keep itself (Linux's __scm_send).
                if f.node.as_any().is::<crate::io_uring::Ring>() {
                    return Err(EINVAL);
                }
                anc.fds.push(f);
            }
            if anc.fds.len() > 253 {
                return Err(EINVAL);
            }
        } else if level == SOL_SOCKET && ty == SCM_CREDENTIALS {
            if clen != 16 + 12 {
                return Err(EINVAL);
            }
            let w = |k: usize| u32::from_le_bytes(c[off + k..off + k + 4].try_into().unwrap());
            anc.cred = Some(scm_creds(w(16) as i32, w(20), w(24))?);
        } else if level == SOL_SOCKET {
            return Err(EINVAL);
        } else if !unix {
            anc.extra
                .push((level, ty, c[off + 16..off + clen].to_vec()));
        }
        off += clen.next_multiple_of(8);
    }
    Ok(anc)
}

/// Explicit SCM_CREDENTIALS, checked as Linux's scm_check_creds: the
/// caller's own pid unless CAP_SYS_ADMIN over its PID namespace, one of its
/// real, effective or saved ids unless CAP_SETUID / CAP_SETGID. Returns the
/// global pid and kernel ids.
fn scm_creds(pid: i32, uid: u32, gid: u32) -> KResult<[u32; 3]> {
    use crate::task::cred::{CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN, current_cred, ns_capable};
    let (c, uns) = current_cred();
    let (Some(ku), Some(kg)) = (uns.down(uid, false), uns.down(gid, true)) else {
        return Err(EINVAL);
    };
    let me = crate::pidns::vnr(crate::task::current().pid());
    let pid_ok =
        pid > 0 && pid as u32 == me || ns_capable(&crate::pidns::current().owner, CAP_SYS_ADMIN);
    let uid_ok = [c.uid, c.euid, c.suid].contains(&ku) || ns_capable(&uns, CAP_SETUID);
    let gid_ok = [c.gid, c.egid, c.sgid].contains(&kg) || ns_capable(&uns, CAP_SETGID);
    if !(pid_ok && uid_ok && gid_ok) {
        return Err(EPERM);
    }
    let t = if pid > 0 {
        crate::pidns::find_task(pid as u32)
    } else {
        None
    };
    Ok([t.ok_or(ESRCH)?.tid(), ku, kg])
}

/// Close descriptors installed for a receive that did not complete: the
/// caller never learns their numbers.
fn close_fds(fds: &[i32]) {
    let files = crate::task::current().files();
    let mut t = files.lock();
    for &fd in fds {
        let _ = t.close(fd);
    }
}

/// Linux put_cmsg: the header must fit, the payload may be truncated,
/// and alignment padding counts towards msg_controllen but is never written.
struct ControlWriter {
    addr: u64,
    room: usize,
    used: usize,
    flags: u32,
}

impl ControlWriter {
    fn push(&mut self, level: i32, ty: i32, data: &[u8]) -> KResult<()> {
        let full = 16 + data.len();
        if self.room < full {
            self.flags |= MSG_CTRUNC;
        }
        if self.room < 16 {
            return Ok(());
        }
        let len = full.min(self.room);
        let mut record = Vec::with_capacity(len);
        record.extend_from_slice(&(len as u64).to_le_bytes());
        record.extend_from_slice(&level.to_le_bytes());
        record.extend_from_slice(&ty.to_le_bytes());
        record.extend_from_slice(&data[..len - 16]);
        let addr = self.addr.checked_add(self.used as u64).ok_or(EFAULT)?;
        uaccess::write_bytes(addr, &record)?;
        let space = full.next_multiple_of(8).min(self.room);
        self.room -= space;
        self.used += space;
        Ok(())
    }
}

/// Install received fds and copy the control buffer. The caller owns
/// rollback of the fds if a later step of the receive fails.
fn write_control(h: &MsgHdr, anc: Ancillary, flags: u32) -> KResult<(u64, u32, Vec<i32>)> {
    let mut out = ControlWriter {
        addr: h.control,
        room: if h.control == 0 {
            0
        } else {
            h.controllen as usize
        },
        used: 0,
        flags: flags & MSG_CMSG_CLOEXEC,
    };
    for (level, ty, d) in &anc.extra {
        out.push(*level, *ty, d)?;
    }
    if let Some(c) = anc.cred {
        // As the receiver's PID and user namespaces see them.
        let mut data = [0u8; 12];
        data[..4].copy_from_slice(&crate::pidns::vnr(c[0]).to_le_bytes());
        data[4..8].copy_from_slice(&crate::userns::munge(c[1], false).to_le_bytes());
        data[8..].copy_from_slice(&crate::userns::munge(c[2], true).to_le_bytes());
        out.push(SOL_SOCKET, SCM_CREDENTIALS, &data)?;
    }
    // SCM_RIGHTS differs: only complete descriptors, never an empty header.
    let mut installed = Vec::new();
    if !anc.fds.is_empty() {
        let fit = out.room.saturating_sub(16) / 4;
        if fit < anc.fds.len() {
            out.flags |= MSG_CTRUNC;
        }
        let mut data = Vec::new();
        for f in anc.fds.into_iter().take(fit) {
            // A full fd table also truncates the list.
            let Ok(fd) = install_fd(f, flags & MSG_CMSG_CLOEXEC != 0) else {
                out.flags |= MSG_CTRUNC;
                break;
            };
            installed.push(fd as i32);
            data.extend_from_slice(&(fd as i32).to_le_bytes());
        }
        if !installed.is_empty()
            && let Err(e) = out.push(SOL_SOCKET, SCM_RIGHTS, &data)
        {
            close_fds(&installed);
            return Err(e);
        }
    }
    if let Some(p) = anc.pidfd {
        if out.room <= 16 {
            out.flags |= MSG_CTRUNC;
        } else {
            // Without a free descriptor the error takes its place.
            let fd = p.install();
            installed.extend(fd.ok());
            let v = fd.unwrap_or_else(|e| -e.0);
            if let Err(e) = out.push(SOL_SOCKET, SCM_PIDFD, &v.to_le_bytes()) {
                close_fds(&installed);
                return Err(e);
            }
        }
    }
    if let Some(n) = anc.inq
        && let Err(e) = out.push(SOL_SOCKET, SO_INQ, &n.to_le_bytes())
    {
        close_fds(&installed);
        return Err(e);
    }
    Ok((out.used as u64, out.flags, installed))
}

fn sendmsg_one(f: &File, m: u64, flags: u32) -> KResult<u64> {
    let h = read_msghdr(m)?;
    let to = if h.name != 0 && h.namelen != 0 {
        Some(dest(f, h.name, h.namelen)?)
    } else {
        None
    };
    // AF_UNIX (SO_DOMAIN): as Linux's __scm_send, other levels are skipped.
    let dom = ops(f).getsockopt(SOL_SOCKET, 39).ok();
    let is = |d: i32| dom.as_deref() == Some(&d.to_le_bytes()[..]);
    let anc = read_control(&h, is(1), is(2) || is(10))?;
    send_iov(f, &h.iov, flags, to, anc)
}

/// What one receive gave: control data and descriptors already stored.
struct Received {
    n: usize,
    data: Vec<u8>,
    from: Vec<u8>,
    clen: u64,
    flags: u32,
    fds: Vec<i32>,
    /// `data` isn't copied out.
    discard: bool,
}

fn receive(f: &File, h: &MsgHdr, flags: u32) -> KResult<Received> {
    let total: u64 = h.iov.iter().map(|x| x.1).sum();
    let (data, (n, from, mflags, mut anc)) = receive_by(f, total as usize, flags, |b, nb| {
        ops(f).recvmsg(b, flags, nb)
    })?;
    // A receive timestamp comes first, as Linux's sock_recv_timestamp.
    let at = || {
        anc.stamp
            .or_else(|| ops(f).rx_stamp())
            .unwrap_or_else(crate::arch::time::realtime_ns)
    };
    let t = ops(f).timeouts();
    // Unix and netlink sockets' data never passed a device.
    let dom = ops(f).getsockopt(SOL_SOCKET, 39);
    let local = dom.is_ok_and(|d| [1i32, 16].iter().any(|x| d[..] == x.to_le_bytes()));
    let ts = [
        t.tstamp.cmsg(at()),
        t.opts
            .timestamping(at(), t.tstamp.is_new())
            .filter(|_| !local),
    ];
    anc.extra.splice(0..0, ts.into_iter().flatten());
    let (clen, cflags, fds) = write_control(h, anc, flags)?;
    Ok(Received {
        n,
        data,
        from: source(f, &from, flags),
        clen,
        flags: mflags | cflags,
        fds,
        discard: discards(f, flags),
    })
}

/// One recvmsg. `mmsg`: also store msg_len (recvmmsg). Received fds are kept
/// only if every copy to userspace succeeds.
fn recvmsg_one(f: &File, m: u64, flags: u32, mmsg: bool) -> KResult<u64> {
    recvmsg_hdr(f, m, &read_msghdr(m)?, flags, mmsg)
}

fn recvmsg_hdr(f: &File, m: u64, h: &MsgHdr, flags: u32, mmsg: bool) -> KResult<u64> {
    let r = receive(f, h, flags)?;
    let data = if r.discard { &[][..] } else { &r.data };
    let c = recvmsg_copyout(h, m, r.n, data, &r.from, r.clen, r.flags, mmsg);
    if c.is_err() {
        close_fds(&r.fds);
    }
    c.map(|_| r.n as u64)
}

/// The length a buffer-selecting recvmsg asks for: its only iovec's (0,
/// meaning the buffer's, without one).
pub fn msghdr_len(m: u64) -> KResult<u64> {
    match uaccess::read::<u64>(m + 24)? {
        0 => Ok(0),
        1 => Ok(iovecs(uaccess::read(m + 16)?, 1)?[0].1),
        _ => Err(EINVAL),
    }
}

/// recvmsg into `buf` instead of the message's iovec (io_uring's provided
/// buffers).
pub fn recvmsg_into(f: &File, m: u64, flags: u32, buf: (u64, u64)) -> KResult<u64> {
    if flags & MSG_CMSG_COMPAT != 0 {
        return Err(EINVAL);
    }
    is_sock(f)?;
    let h = MsgHdr {
        name: uaccess::read(m)?,
        namelen: uaccess::read(m + 8)?,
        iov: vec![buf],
        control: uaccess::read(m + 32)?,
        controllen: uaccess::read(m + 40)?,
    };
    recvmsg_hdr(f, m, &h, flags, false)
}

/// io_uring's multishot recvmsg: `buf` gets struct io_uring_recvmsg_out,
/// room for the name and the control data (`m`'s lengths), then the
/// payload. Returns the payload's length and the total.
pub fn recvmsg_multishot(f: &File, m: u64, flags: u32, buf: (u64, u64)) -> KResult<(u64, u64)> {
    if flags & MSG_CMSG_COMPAT != 0 {
        return Err(EINVAL);
    }
    is_sock(f)?;
    let namelen: u32 = uaccess::read(m + 8)?;
    let controllen: u64 = uaccess::read(m + 40)?;
    if (namelen as i32) < 0 {
        return Err(EINVAL);
    }
    let control = 16 + namelen as u64;
    let hdr = control
        .checked_add(controllen)
        .filter(|&h| h <= i32::MAX as u64)
        .ok_or(EOVERFLOW)?;
    if buf.1 < hdr {
        return Err(EFAULT);
    }
    let h = MsgHdr {
        name: 0,
        namelen,
        iov: vec![(buf.0 + hdr, buf.1 - hdr)],
        control: if controllen > 0 { buf.0 + control } else { 0 },
        controllen,
    };
    let r = receive(f, &h, flags)?;
    let n = r.n.min(r.data.len());
    let copy = || -> KResult<()> {
        if !r.discard {
            uaccess::write_bytes(h.iov[0].0, &r.data[..n])?;
        }
        let name = &r.from;
        let k = name.len().min(namelen as usize);
        uaccess::write_bytes(buf.0 + 16, &name[..k])?;
        let named = if namelen > 0 { name.len() as u32 } else { 0 };
        uaccess::write::<[u32; 4]>(buf.0, [named, r.clen as u32, n as u32, r.flags])
    };
    if let Err(e) = copy() {
        close_fds(&r.fds);
        return Err(e);
    }
    Ok((r.n as u64, hdr + n as u64))
}

#[allow(clippy::too_many_arguments)]
fn recvmsg_copyout(
    h: &MsgHdr,
    m: u64,
    n: usize,
    data: &[u8],
    b: &[u8],
    clen: u64,
    mflags: u32,
    mmsg: bool,
) -> KResult<()> {
    let mut off = 0;
    for (b, l) in &h.iov {
        let k = (*l as usize).min(n.min(data.len()) - off);
        uaccess::write_bytes(*b, &data[off..off + k])?;
        off += k;
    }
    if h.name != 0 {
        let k = (h.namelen as usize).min(b.len());
        uaccess::write_bytes(h.name, &b[..k])?;
        uaccess::write::<u32>(m + 8, b.len() as u32)?;
    }
    uaccess::write::<u64>(m + 40, clen)?; // msg_controllen
    uaccess::write::<i32>(m + 48, mflags as i32)?;
    if mmsg {
        uaccess::write::<u32>(m + 56, n as u32)?; // msg_len
    }
    Ok(())
}

pub fn sys_sendmsg(fd: i32, m: u64, flags: u32) -> KResult<u64> {
    if flags & MSG_CMSG_COMPAT != 0 {
        return Err(EINVAL);
    }
    sendmsg_file(&*file(fd)?, m, flags)
}

pub fn sendmsg_file(f: &File, m: u64, flags: u32) -> KResult<u64> {
    if flags & MSG_CMSG_COMPAT != 0 {
        return Err(EINVAL);
    }
    is_sock(f)?;
    sendmsg_one(f, m, flags)
}

pub fn sys_recvmsg(fd: i32, m: u64, flags: u32) -> KResult<u64> {
    if flags & MSG_CMSG_COMPAT != 0 {
        return Err(EINVAL);
    }
    recvmsg_file(&*file(fd)?, m, flags)
}

pub fn recvmsg_file(f: &File, m: u64, flags: u32) -> KResult<u64> {
    if flags & MSG_CMSG_COMPAT != 0 {
        return Err(EINVAL);
    }
    is_sock(f)?;
    recvmsg_one(f, m, flags, false)
}

pub fn sys_sendmmsg(fd: i32, v: u64, n: u32, flags: u32) -> KResult<u64> {
    if flags & MSG_CMSG_COMPAT != 0 {
        return Err(EINVAL);
    }
    let f = sock(fd)?;
    let mut i = 0;
    while i < n.min(1024) {
        let m = v + i as u64 * 64;
        match sendmsg_one(&f, m, flags) {
            Ok(k) => uaccess::write::<u32>(m + 56, k as u32)?,
            Err(e) if i == 0 => return Err(e),
            Err(_) => break,
        }
        i += 1;
    }
    Ok(i as u64)
}

/// recvmmsg: like Linux, the timeout is checked after each received datagram
/// (a blocking receive itself is not bounded); the remaining time is written back.
pub fn sys_recvmmsg(fd: i32, v: u64, n: u32, flags: u32, timeout: u64) -> KResult<u64> {
    // Linux: flags, then the timeout, then the fd.
    if flags & MSG_CMSG_COMPAT != 0 {
        return Err(EINVAL);
    }
    let end = if timeout != 0 {
        let [sec, nsec]: [i64; 2] = uaccess::read(timeout)?;
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            return Err(EINVAL);
        }
        Some(
            crate::arch::time::monotonic_ns().saturating_add(
                (sec as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(nsec as u64),
            ),
        )
    } else {
        None
    };
    let f = sock(fd)?;
    let mut i = 0;
    let mut fl = flags;
    while i < n.min(1024) {
        let m = v + i as u64 * 64;
        match recvmsg_one(&f, m, fl, true) {
            Ok(_) => {}
            Err(e) if i == 0 => return Err(e),
            Err(e) => {
                // Kept for the next call (Linux do_recvmmsg).
                if e != EAGAIN && e.0 < 512 {
                    ops(&f).set_error(e);
                }
                break;
            }
        }
        i += 1;
        if fl & 0x10000 != 0 {
            fl |= MSG_DONTWAIT; // MSG_WAITFORONE
        }
        if let Some(end) = end {
            let now = crate::arch::time::monotonic_ns();
            let left = end.saturating_sub(now);
            uaccess::write::<[i64; 2]>(
                timeout,
                [(left / 1_000_000_000) as i64, (left % 1_000_000_000) as i64],
            )?;
            if left == 0 {
                break;
            }
        }
    }
    Ok(i as u64)
}

pub fn sys_shutdown(fd: i32, how: u32) -> KResult<u64> {
    shutdown_file(&*file(fd)?, how)
}

pub fn shutdown_file(f: &File, how: u32) -> KResult<u64> {
    is_sock(f)?;
    if how > 2 {
        return Err(EINVAL);
    }
    ops(f).shutdown(how)?;
    Ok(0)
}

pub fn sys_getsockname(fd: i32, addr: u64, lenp: u64) -> KResult<u64> {
    let f = sock(fd)?;
    ops(&f).sockname()?.to_user(addr, lenp)?;
    Ok(0)
}

pub fn sys_getpeername(fd: i32, addr: u64, lenp: u64) -> KResult<u64> {
    let f = sock(fd)?;
    ops(&f).peername()?.to_user(addr, lenp)?;
    Ok(0)
}

/// ENOPROTOOPT or EOPNOTSUPP for options that don't exist; setting a
/// SOL_SOCKET one with a short value is EINVAL first (sk_setsockopt).
fn check_name(f: &File, set: bool, level: i32, name: i32, len: i32) -> KResult<()> {
    match crate::net::optnames::check(ops(f), set, level, name) {
        Err(ENOPROTOOPT) if level == SOL_SOCKET && len < 4 => Err(EINVAL),
        r => r,
    }
}

pub fn sys_setsockopt(fd: i32, level: i32, name: i32, val: u64, len: u32) -> KResult<u64> {
    let f = sock(fd)?;
    if (len as i32) < 0 {
        return Err(EINVAL);
    }
    if level == 6 && crate::net::optnames::is_tcp(ops(&f)) {
        // The argument comes before the name (do_tcp_setsockopt).
        match name {
            13 | 31 if len > 0 => _ = uaccess::read::<u8>(val)?, // TCP_CONGESTION, TCP_ULP
            33 if matches!(len, 16 | 32) => _ = uaccess::read::<u8>(val)?, // TCP_FASTOPEN_KEY
            13 | 31 | 33 => return Err(EINVAL),
            _ if len < 4 => return Err(EINVAL),
            _ => _ = uaccess::read::<i32>(val)?,
        }
    }
    use crate::net::{ipopts, optnames};
    let ip = matches!(level, 0 | 17 | 41 | 58 | 255) && optnames::is_inet(ops(&f));
    if ip {
        ipopts::before(ops(&f), level, name, val, len)?;
    }
    check_name(&f, true, level, name, len as i32)?;
    let arg = match ip {
        true => ipopts::argument(level, name, val, len)?,
        false => None,
    };
    if crate::net::timeout::Tstamp::is_option(level, name) {
        if (len as i32) < 4 {
            return Err(EINVAL);
        }
        let v: i32 = uaccess::read(val)?;
        ops(&f).timeouts().tstamp.set(name, v != 0);
        ops(&f).options_changed();
        return Ok(0);
    }
    if let Some(t) = ops(&f).timeouts().option(level, name) {
        if (len as i32) < 4 {
            return Err(EINVAL);
        }
        // SOL_SOCKET first reads an int, even for a short timeval.
        if len < 16 {
            uaccess::read::<i32>(val)?;
            return Err(EINVAL);
        }
        t.set(uaccess::read(val)?)?;
        ops(&f).options_changed();
        return Ok(0);
    }
    if level == SOL_SOCKET && (len as i32) < if name == SO_BINDTODEVICE { 0 } else { 4 } {
        return Err(EINVAL);
    }
    let v = if let Some(v) = arg {
        v
    } else if val != 0 || level == SOL_SOCKET && len > 0 {
        // The longest option: MCAST_MSFILTER with its ten sources.
        uaccess::read_vec(val, (len as usize).min(144 + 10 * 128))?
    } else {
        Vec::new()
    };
    let shared = if level == SOL_SOCKET {
        crate::net::sockopt::set(ops(&f), name, &v)
            .or_else(|| ops(&f).filter()?.setsockopt(name, &v))
    } else {
        None
    };
    let shared = shared.or_else(|| match ip {
        true => ipopts::set(ops(&f), level, name, &v),
        false => None,
    });
    shared.unwrap_or_else(|| ops(&f).setsockopt(level, name, &v))?;
    ops(&f).options_changed();
    Ok(0)
}

pub fn sys_getsockopt(fd: i32, level: i32, name: i32, val: u64, lenp: u64) -> KResult<u64> {
    let f = sock(fd)?;
    check_name(&f, false, level, name, 4)?;
    // PACKET_HDRLEN reads its argument, the TPACKET version.
    if level == 263
        && name == 11
        && let Some(p) = f
            .node
            .as_any()
            .downcast_ref::<crate::net::packet::PacketSocket>()
    {
        let len: i32 = uaccess::read(lenp)?;
        if len < 4 {
            return Err(EINVAL);
        }
        let ver: i32 = uaccess::read(val)?;
        uaccess::write::<u32>(val, p.hdrlen(ver)?)?;
        uaccess::write::<u32>(lenp, 4)?;
        return Ok(0);
    }
    // TCP_AO_INFO and TCP_AO_REPAIR look at the length first.
    if level == 6 && matches!(name, 40 | 42) && crate::net::optnames::is_tcp(ops(&f)) {
        let len: i32 = uaccess::read(lenp)?;
        let listening = ops(&f).getsockopt(SOL_SOCKET, 30)? != [0; 4];
        return Err(match name {
            40 if len > 56 => E2BIG,
            42 if len > 0 || listening => EPERM,
            _ => EINVAL,
        });
    }
    // The multicast filters name a membership in the buffer.
    use crate::net::socket::{IP_MSFILTER, InetSocket, MCAST_MSFILTER};
    let inet = f.node.as_any().downcast_ref::<InetSocket>();
    let raw = f.node.as_any().downcast_ref::<crate::net::raw::RawSocket>();
    if level == 0
        && matches!(name, IP_MSFILTER | MCAST_MSFILTER)
        && (inet.is_some() || raw.is_some_and(|r| r.is_v4()))
    {
        let len: i32 = uaccess::read(lenp)?;
        let head = if name == IP_MSFILTER { 16 } else { 144 };
        let v = uaccess::read_vec(val, (len.max(0) as usize).min(head))?;
        // As long as the caller's count allows, not `len` (as Linux).
        let v = match (inet, raw) {
            (Some(s), _) => s.mc_filter(name, &v)?,
            (_, Some(r)) => r.mc_filter(name, &v).unwrap()?,
            _ => unreachable!(),
        };
        uaccess::write_bytes(val, &v)?;
        uaccess::write::<u32>(lenp, v.len() as u32)?;
        return Ok(0);
    }
    if level == SOL_SOCKET {
        let len: i32 = uaccess::read(lenp)?;
        if len < 0 {
            return Err(EINVAL);
        }
        if let Some(r) = ops(&f)
            .filter()
            .and_then(|fl| fl.getsockopt(name, len as u32))
        {
            let (v, out) = r?;
            uaccess::write_bytes(val, &v)?;
            uaccess::write::<u32>(lenp, out)?;
            return Ok(0);
        }
        use crate::net::sockopt::{PEERGROUPS, PEERPIDFD};
        if matches!(name, PEERGROUPS | PEERPIDFD) {
            let (groups, peer) = ops(&f).peer().ok_or(ENODATA)?;
            if name == PEERPIDFD {
                let fd = peer.install()?;
                let n = (len as usize).min(4);
                let r = uaccess::write_bytes(val, &fd.to_le_bytes()[..n])
                    .and_then(|_| uaccess::write::<u32>(lenp, n as u32));
                if r.is_err() {
                    close_fds(&[fd]);
                }
                return r.map(|_| 0);
            }
            uaccess::write::<u32>(lenp, groups.len() as u32 * 4)?;
            if (len as usize) < groups.len() * 4 {
                return Err(ERANGE);
            }
            for (i, g) in groups.iter().enumerate() {
                uaccess::write::<u32>(val + 4 * i as u64, crate::userns::munge(*g, true))?;
            }
            return Ok(0);
        }
        if let Some(r) = crate::net::sockopt::get(ops(&f), name, len as usize) {
            let v = r?;
            let n = (len as usize).min(v.len());
            uaccess::write_bytes(val, &v[..n])?;
            uaccess::write::<u32>(lenp, n as u32)?;
            return Ok(0);
        }
    }
    let v = match ops(&f).timeouts().option(level, name) {
        Some(t) => t.bytes(),
        None if crate::net::timeout::Tstamp::is_option(level, name) => {
            (ops(&f).timeouts().tstamp.get(name) as i32)
                .to_le_bytes()
                .to_vec()
        }
        None => {
            let ip = matches!(level, 0 | 17 | 41) && crate::net::optnames::is_inet(ops(&f));
            let own = match ip {
                // IPV6_FLOWLABEL_MGR takes a request: only IPV6_FL_A_GET.
                true if (level, name) == (41, 32)
                    && uaccess::read::<i32>(lenp)? >= 32
                    && uaccess::read_vec(val, 32)?[20] != 0 =>
                {
                    return Err(EINVAL);
                }
                true => {
                    let len: i32 = uaccess::read(lenp)?;
                    crate::net::ipopts::get(ops(&f), level, name, len.max(0) as usize)
                }
                false => None,
            };
            own.unwrap_or_else(|| ops(&f).getsockopt(level, name))?
        }
    };
    let len: u32 = uaccess::read(lenp)?;
    if level == 6 && (len as i32) < 0 {
        return Err(EINVAL);
    }
    let mut n = (len as usize).min(v.len());
    // But IP_MULTICAST_IF.
    if (level, name != 32) == (0, true) && (1..4).contains(&len) && v.len() == 4 && v[1..] == [0; 3]
    {
        n = 1; // ip_getsockopt: a byte
    }
    if level == 270 && crate::net::optnames::is_netlink(ops(&f)) {
        // netlink_getsockopt: a negative length, or less than an int for a
        // flag, is EINVAL.
        if (len as i32) < 0 || name != 9 && (len as usize) < 4 && v.len() == 4 {
            return Err(EINVAL);
        }
    }
    // NETLINK_LIST_MEMBERSHIPS: the words that fit, and the whole length.
    if (level, name) == (270, 9) && crate::net::optnames::is_netlink(ops(&f)) {
        uaccess::write_bytes(val, &v[..n / 4 * 4])?;
        uaccess::write::<u32>(lenp, v.len() as u32)?;
        return Ok(0);
    }
    uaccess::write_bytes(val, &v[..n])?;
    uaccess::write::<u32>(lenp, n as u32)?;
    Ok(0)
}
