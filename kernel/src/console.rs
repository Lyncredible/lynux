//! Kernel log output (serial).
use crate::sync::SpinLock;
use core::fmt::{self, Write};

static LOCK: SpinLock<()> = SpinLock::new(());

struct Out;
impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                crate::serial::write_byte(b'\r');
            }
            crate::serial::write_byte(b);
        }
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments) {
    let _g = LOCK.lock();
    let _ = Out.write_fmt(args);
}

/// Used by the panic handler: bypass the lock.
pub fn _print_nolock(args: fmt::Arguments) {
    let _ = Out.write_fmt(args);
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => ($crate::console::_print(format_args!($($arg)*)));
}

#[macro_export]
macro_rules! kprintln {
    () => ($crate::kprint!("\n"));
    ($($arg:tt)*) => ($crate::kprint!("{}\n", format_args!($($arg)*)));
}
