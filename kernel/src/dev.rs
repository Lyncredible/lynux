//! Character devices.
use crate::errno::*;
use crate::fs::*;
use alloc::sync::Arc;

pub const fn mkdev(major: u64, minor: u64) -> u64 {
    (major << 8) | minor
}

struct Simple {
    rdev: u64,
    inode: Arc<dyn Node>,
}

impl Node for Simple {
    crate::forward_inode_attrs!();
    fn stat(&self) -> Stat {
        self.inode.stat()
    }
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn takes_write(&self) -> bool {
        true
    }
    fn poll(&self) -> u16 {
        // random_poll: it never fills up.
        match self.rdev {
            0x108 => POLL_READ,
            _ => POLL_READ | POLL_WRITE,
        }
    }
    fn can_poll(&self) -> bool {
        self.rdev == 0x108
    }
    /// lseek succeeds and stays at 0 (Linux null_lseek/noop_llseek), so
    /// appending to /dev/null works.
    fn seek(&self, _off: i64, _whence: u32) -> Option<KResult<u64>> {
        Some(Ok(0))
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        match self.rdev {
            0x103 => Ok(0),
            0x105 | 0x107 => {
                buf.fill(0);
                Ok(buf.len())
            }
            _ => {
                fill_random(buf);
                Ok(buf.len())
            }
        }
    }
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if self.rdev == 0x107 {
            Err(ENOSPC)
        } else {
            Ok(buf.len())
        }
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        match self.rdev {
            0x108 | 0x109 => random_ioctl(cmd, arg),
            _ => Err(ENOTTY),
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Linux random_ioctl. The pool is always full, and added entropy unused.
fn random_ioctl(cmd: u32, arg: u64) -> KResult<u64> {
    use crate::uaccess;
    const RNDGETENTCNT: u32 = 0x8004_5200;
    const RNDADDTOENTCNT: u32 = 0x4004_5201;
    const RNDADDENTROPY: u32 = 0x4008_5203;
    const RNDZAPENTCNT: u32 = 0x5204;
    const RNDCLEARPOOL: u32 = 0x5206;
    const RNDRESEEDCRNG: u32 = 0x5207;
    let admin = || {
        if crate::task::cred::capable(crate::task::cred::CAP_SYS_ADMIN) {
            Ok(())
        } else {
            Err(EPERM)
        }
    };
    match cmd {
        RNDGETENTCNT => uaccess::write::<i32>(arg, 256)?,
        RNDADDTOENTCNT => {
            admin()?;
            if uaccess::read::<i32>(arg)? < 0 {
                return Err(EINVAL);
            }
        }
        RNDADDENTROPY => {
            admin()?;
            if uaccess::read::<i32>(arg)? < 0 {
                return Err(EINVAL);
            }
            let len: i32 = uaccess::read(arg + 4)?;
            if len < 0 {
                return Err(EFAULT);
            }
            let mut b = [0u8; 256];
            for off in (0..len as usize).step_by(b.len()) {
                let n = b.len().min(len as usize - off);
                uaccess::read_bytes(arg + 8 + off as u64, &mut b[..n])?;
            }
        }
        RNDZAPENTCNT | RNDCLEARPOOL | RNDRESEEDCRNG => admin()?,
        _ => return Err(EINVAL),
    }
    Ok(0)
}

/// Open device `rdev`; `inode` is the device file (its stat is reported, as on Linux).
pub fn open(inode: Arc<dyn Node>, rdev: u64, flags: u32) -> KResult<Arc<dyn Node>> {
    match rdev {
        0x103 | 0x105 | 0x107 | 0x108 | 0x109 => Ok(Arc::new(Simple { rdev, inode })),
        crate::kmsg::RDEV => crate::kmsg::open(inode, flags),
        crate::rtc::RDEV => crate::rtc::open(inode),
        r if r >> 8 == crate::blk::MAJOR => crate::blk::open(inode, rdev),
        r if r >> 8 == 7 => crate::vt::open_vcs(inode, rdev),
        _ => crate::tty::open(inode, rdev, flags),
    }
}

static RNG: crate::sync::SpinLock<u64> = crate::sync::SpinLock::new(0);

fn rdrand() -> Option<u64> {
    for _ in 0..10 {
        let v: u64;
        let ok: u8;
        unsafe { core::arch::asm!("rdrand {}", "setc {}", out(reg) v, out(reg_byte) ok) };
        if ok != 0 {
            return Some(v);
        }
    }
    None
}

pub fn has_rdrand() -> bool {
    let ecx: u32;
    unsafe {
        core::arch::asm!("push rbx", "cpuid", "pop rbx", inout("eax") 1u32 => _, out("ecx") ecx, out("edx") _);
    }
    ecx & (1 << 30) != 0
}

pub fn random_u64() -> u64 {
    if has_rdrand()
        && let Some(v) = rdrand()
    {
        return v;
    }
    let mut s = RNG.lock();
    if *s == 0 {
        *s = crate::arch::msr::rdtsc() | 1;
    }
    // xorshift64*
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    s.wrapping_mul(0x2545_f491_4f6c_dd1d) ^ crate::arch::msr::rdtsc()
}

pub fn fill_random(buf: &mut [u8]) {
    for chunk in buf.chunks_mut(8) {
        let v = random_u64().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
}
