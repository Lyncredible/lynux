#![no_std]
#![no_main]
#![allow(
    clippy::missing_safety_doc,
    clippy::new_without_default,
    clippy::too_many_arguments,
    clippy::upper_case_acronyms
)]

pub mod arch;
pub mod console;
pub mod pvh;
pub mod qemu;
pub mod serial;
pub mod sync;

/// Base of the direct map of physical memory.
pub const HHDM: u64 = 0xffff_8000_0000_0000;

pub fn phys_to_virt(p: u64) -> *mut u8 {
    (p + HHDM) as *mut u8
}

unsafe fn cstr_at(p: u64) -> &'static str {
    if p == 0 {
        return "";
    }
    let base = phys_to_virt(p);
    let mut n = 0;
    while unsafe { *base.add(n) } != 0 {
        n += 1;
    }
    core::str::from_utf8(unsafe { core::slice::from_raw_parts(base, n) }).unwrap_or("")
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_entry(start_info: u32) -> ! {
    serial::init();
    kprintln!("Lynux {} booting", env!("CARGO_PKG_VERSION"));
    let si = unsafe { &*(phys_to_virt(start_info as u64) as *const pvh::StartInfo) };
    if si.magic != pvh::MAGIC {
        panic!("bad PVH magic {:#x}", si.magic);
    }
    let cmdline = unsafe { cstr_at(si.cmdline_paddr) };
    kprintln!("cmdline: {}", cmdline);
    if si.version >= 1 {
        let mm = unsafe {
            core::slice::from_raw_parts(
                phys_to_virt(si.memmap_paddr) as *const pvh::MemmapEntry,
                si.memmap_entries as usize,
            )
        };
        for e in mm {
            kprintln!(
                "mem {:#012x}-{:#012x} type {}",
                e.addr,
                e.addr + e.size,
                e.ty
            );
        }
    }
    if cmdline.split(' ').any(|a| a == "test=boot") {
        kprintln!("TEST PASS boot");
        qemu::exit(qemu::EXIT_SUCCESS);
    }
    kprintln!("nothing to do; halting");
    qemu::exit(qemu::EXIT_SUCCESS);
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    console::_print_nolock(format_args!("\nKERNEL PANIC: {}\n", info));
    qemu::exit(qemu::EXIT_FAILURE)
}
