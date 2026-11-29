//! Serial console TTY (minimal; full line discipline in task 08).
use crate::errno::*;
use crate::fs::*;
use alloc::sync::Arc;

pub struct Console;

impl Node for Console {
    fn stat(&self) -> Stat {
        Stat {
            dev: 5,
            ino: 2000,
            mode: S_IFCHR | 0o620,
            nlink: 1,
            rdev: crate::dev::mkdev(5, 1),
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, _buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(0)
    }
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        for &b in buf {
            if b == b'\n' {
                crate::serial::write_byte(b'\r');
            }
            crate::serial::write_byte(b);
        }
        Ok(buf.len())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub fn open(rdev: u64, _flags: u32) -> KResult<Arc<dyn Node>> {
    match rdev {
        0x500 | 0x501 | 0x440 => Ok(Arc::new(Console)),
        _ => Err(ENXIO),
    }
}

use crate::task::Process;

pub fn serial_input(_b: u8) {}
pub fn process_exited(_p: &Arc<Process>) {}
pub fn process_forked(_parent: &Arc<Process>, _child: &Arc<Process>) {}
pub fn session_created(_p: &Arc<Process>) {}
