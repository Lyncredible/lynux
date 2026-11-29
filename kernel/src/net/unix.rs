//! AF_UNIX sockets: connected pairs (socketpair). Named sockets are not supported.
use super::socket::{SockAddr, SocketOps};
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub struct UnixSocket {
    ty: u32,
    /// (receive end, send end) once connected.
    ends: SpinLock<Option<(Arc<dyn Node>, Option<Arc<dyn Node>>)>>,
    ino: u64,
}

impl UnixSocket {
    pub fn new(ty: u32) -> Arc<UnixSocket> {
        let ino = crate::fs::procfs_ino();
        Arc::new(UnixSocket {
            ty,
            ends: SpinLock::new(None),
            ino,
        })
    }

    pub fn pair(ty: u32) -> (Arc<UnixSocket>, Arc<UnixSocket>) {
        let (r1, w1) = crate::pipe::new_pair();
        let (r2, w2) = crate::pipe::new_pair();
        let a = Self::new(ty);
        let b = Self::new(ty);
        *a.ends.lock() = Some((r1, Some(w2)));
        *b.ends.lock() = Some((r2, Some(w1)));
        (a, b)
    }

    fn ends(&self) -> KResult<(Arc<dyn Node>, Option<Arc<dyn Node>>)> {
        self.ends.lock().clone().ok_or(ENOTCONN)
    }
}

impl SocketOps for UnixSocket {
    fn bind(&self, _addr: SockAddr) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn connect(&self, addr: SockAddr, _nb: bool) -> KResult<()> {
        let SockAddr::Unix(p) = addr else {
            return Err(EAFNOSUPPORT);
        };
        if p.starts_with('@') {
            return Err(ECONNREFUSED);
        }
        // No listeners exist: report ENOENT for missing paths, else refused.
        match crate::syscall::fs::lookup_at(crate::syscall::fs::AT_FDCWD, &p, true) {
            Ok(_) => Err(ECONNREFUSED),
            Err(e) => Err(e),
        }
    }
    fn listen(&self, _b: usize) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn accept(&self, _nb: bool) -> KResult<(Arc<dyn Node>, SockAddr)> {
        Err(EINVAL)
    }
    fn sendto(&self, buf: &[u8], _flags: u32, _to: Option<SockAddr>, nb: bool) -> KResult<usize> {
        let (_, w) = self.ends()?;
        let w = w.ok_or(EPIPE)?;
        w.write_at(0, buf, nb || _flags & super::socket::MSG_DONTWAIT != 0)
    }
    fn recvfrom(&self, buf: &mut [u8], flags: u32, nb: bool) -> KResult<(usize, SockAddr, u32)> {
        let (r, _) = self.ends()?;
        let n = r.read_at(0, buf, nb || flags & super::socket::MSG_DONTWAIT != 0)?;
        Ok((n, SockAddr::Unix(Default::default()), 0))
    }
    fn shutdown(&self, how: u32) -> KResult<()> {
        let mut e = self.ends.lock();
        let Some((_, w)) = e.as_mut() else {
            return Err(ENOTCONN);
        };
        if how == 1 || how == 2 {
            *w = None; // peer sees EOF
        }
        Ok(())
    }
    fn sockname(&self) -> KResult<SockAddr> {
        Ok(SockAddr::Unix(Default::default()))
    }
    fn peername(&self) -> KResult<SockAddr> {
        self.ends()?;
        Ok(SockAddr::Unix(Default::default()))
    }
    fn setsockopt(&self, _l: i32, _n: i32, _v: &[u8]) -> KResult<()> {
        Ok(())
    }
    fn getsockopt(&self, level: i32, name: i32) -> KResult<Vec<u8>> {
        Ok(match (level, name) {
            (1, 3) => (self.ty as i32).to_le_bytes().to_vec(),
            (1, 39) => 1i32.to_le_bytes().to_vec(),
            _ => 0i32.to_le_bytes().to_vec(),
        })
    }
}

impl Node for UnixSocket {
    fn stat(&self) -> Stat {
        Stat {
            dev: 8,
            ino: self.ino,
            mode: S_IFSOCK | 0o777,
            nlink: 1,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        self.recvfrom(buf, 0, nb).map(|r| r.0)
    }
    fn write_at(&self, _off: u64, buf: &[u8], nb: bool) -> KResult<usize> {
        self.sendto(buf, 0, None, nb)
    }
    fn poll(&self) -> u16 {
        match self.ends.lock().as_ref() {
            None => POLLOUT | POLLHUP,
            Some((r, w)) => {
                (r.poll() & (POLLIN | POLLHUP))
                    | w.as_ref()
                        .map(|w| w.poll() & (POLLOUT | POLLERR))
                        .unwrap_or(0)
            }
        }
    }
    fn as_socket(&self) -> Option<&dyn SocketOps> {
        Some(self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
