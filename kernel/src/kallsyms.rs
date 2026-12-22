//! The kernel's symbol table (/proc/kallsyms). `tools/kallsyms.py` writes
//! it into `TABLE` after linking, so no address moves: "LYNXSYMS", a u32
//! count, then per symbol (by address) a u64 address, the nm type letter,
//! a u8 name length and the name. An unpatched image has only the linker
//! script's markers.
use alloc::string::String;
use alloc::vec::Vec;

const SIZE: usize = 1 << 20;
const MAGIC: &[u8; 8] = b"LYNXSYMS";

#[used]
#[unsafe(link_section = ".rodata.kallsyms")]
static TABLE: [u8; SIZE] = [0; SIZE];

unsafe extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __data_start: u8;
    static __bss_start: u8;
    static __bss_end: u8;
    static __kernel_end: u8;
}

/// The table's bytes as patched (read through a pointer the compiler
/// can't see through: it believes them zero).
fn table() -> &'static [u8] {
    let p = core::hint::black_box(TABLE.as_ptr());
    unsafe { core::slice::from_raw_parts(p, SIZE) }
}

/// (address, type, name) by address.
pub fn symbols() -> Vec<(u64, u8, &'static str)> {
    let t = table();
    if &t[..8] != MAGIC {
        let a = |s: &u8| s as *const u8 as u64;
        return unsafe {
            alloc::vec![
                (a(&__text_start), b'T', "_text"),
                (a(&__text_start), b'T', "_stext"),
                (a(&__text_end), b'T', "_etext"),
                (a(&__rodata_start), b'D', "__start_rodata"),
                (a(&__data_start), b'D', "_sdata"),
                (a(&__bss_start), b'B', "__bss_start"),
                (a(&__bss_end), b'B', "__bss_stop"),
                (a(&__kernel_end), b'B', "_end"),
            ]
        };
    }
    let n = u32::from_le_bytes(t[8..12].try_into().unwrap()) as usize;
    let mut v = Vec::with_capacity(n);
    let mut i = 12;
    for _ in 0..n {
        let addr = u64::from_le_bytes(t[i..i + 8].try_into().unwrap());
        let ty = t[i + 8];
        let len = t[i + 9] as usize;
        let name = core::str::from_utf8(&t[i + 10..i + 10 + len]).unwrap_or("?");
        v.push((addr, ty, name));
        i += 10 + len;
    }
    v
}

/// /proc/kallsyms: "%px %c %s" per symbol; addresses zero unless
/// `show` (kallsyms_show_value: CAP_SYSLOG with kptr_restrict 0 and
/// perf_event_paranoid above 1).
pub fn text(show: bool) -> String {
    let mut o = String::new();
    for (a, t, n) in symbols() {
        let a = if show { a } else { 0 };
        o += &alloc::format!("{a:016x} {} {n}\n", t as char);
    }
    o
}
