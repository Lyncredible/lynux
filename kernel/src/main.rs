#![no_std]
#![no_main]
#![allow(
    clippy::collapsible_if,
    clippy::type_complexity,
    clippy::missing_safety_doc,
    clippy::needless_range_loop,
    clippy::new_without_default,
    clippy::too_many_arguments,
    clippy::upper_case_acronyms
)]

extern crate alloc;

pub mod arch;
pub mod console;
pub mod dev;
pub mod errno;
pub mod fs;
pub mod ktest;
pub mod mm;
pub mod pipe;
pub mod pvh;
pub mod qemu;
pub mod serial;
pub mod sync;
pub mod trap;
pub mod tty;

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

unsafe extern "C" {
    static __kernel_end: u8;
}
const KERNEL_VMA: u64 = 0xffff_ffff_8000_0000;

pub struct BootInfo {
    pub cmdline: &'static str,
    pub initrd: Option<(u64, u64)>,
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_entry(start_info: u32) -> ! {
    serial::init();
    kprintln!("Lynux {} booting", env!("CARGO_PKG_VERSION"));
    let si = unsafe { &*(phys_to_virt(start_info as u64) as *const pvh::StartInfo) };
    if si.magic != pvh::MAGIC || si.version < 1 {
        panic!(
            "bad PVH start info magic={:#x} version={}",
            si.magic, si.version
        );
    }
    let cmdline = unsafe { cstr_at(si.cmdline_paddr) };
    kprintln!("cmdline: {}", cmdline);
    let mm = unsafe {
        core::slice::from_raw_parts(
            phys_to_virt(si.memmap_paddr) as *const pvh::MemmapEntry,
            si.memmap_entries as usize,
        )
    };
    let mods = unsafe {
        core::slice::from_raw_parts(
            phys_to_virt(si.modlist_paddr) as *const pvh::ModEntry,
            si.nr_modules as usize,
        )
    };
    let kend = unsafe { &__kernel_end as *const u8 as u64 } - KERNEL_VMA;
    let mut reserved = [(0u64, 0u64); 8];
    reserved[0] = (0x100000, kend);
    for (i, m) in mods.iter().take(4).enumerate() {
        reserved[1 + i] = (m.paddr, m.paddr + m.size);
    }
    mm::frame::init(mm, &reserved);
    mm::paging::init();
    arch::gdt::init();
    arch::idt::init();
    arch::pic::init();
    arch::init_fpu();
    arch::time::calibrate_tsc();
    arch::time::init_pit();
    arch::pic::unmask(0);
    serial::enable_rx_irq();
    arch::pic::unmask(4);
    let (free, total) = mm::frame::stats();
    kprintln!("memory: {} MiB free of {} MiB", free / 256, total / 256);
    let boot = BootInfo {
        cmdline,
        initrd: mods.first().map(|m| (m.paddr, m.size)),
    };
    main(boot)
}

fn init_rootfs(boot: &BootInfo) {
    use alloc::sync::Arc;
    let root: Arc<dyn fs::Node> = fs::tmpfs::TmpNode::new_root();
    fs::path::set_root(root.clone());
    if let Some((pa, len)) = boot.initrd {
        let data = unsafe { core::slice::from_raw_parts(phys_to_virt(pa), len as usize) };
        let t0 = arch::time::monotonic_ns();
        match fs::cpio::unpack(data, &root) {
            Ok(n) => kprintln!(
                "initramfs: {} entries, {} KiB in {} ms",
                n,
                len / 1024,
                (arch::time::monotonic_ns() - t0) / 1_000_000
            ),
            Err(e) => kprintln!("initramfs: unpack failed: {:?}", e),
        }
        mm::frame::free_range(pa, pa + len);
    }
}

/// Called on every timer interrupt.
pub fn timer_tick(_tf: &mut arch::TrapFrame) {}

/// Called for each byte received on COM1.
pub fn serial_rx(_b: u8) {}

/// User-mode exception; returns true if handled.
pub fn user_exception(_tf: &mut arch::TrapFrame) -> bool {
    false
}

/// Kernel-mode page fault (e.g. on user memory access); returns true if fixed up.
pub fn kernel_page_fault(_tf: &mut arch::TrapFrame, _addr: u64) -> bool {
    false
}

fn main(boot: BootInfo) -> ! {
    arch::enable_interrupts();
    init_rootfs(&boot);
    for arg in boot.cmdline.split(' ') {
        if let Some(t) = arg.strip_prefix("test=") {
            ktest::run(t);
        }
    }
    kprintln!("nothing to do; halting");
    arch::halt_forever()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    console::_print_nolock(format_args!("\nKERNEL PANIC: {}\n", info));
    qemu::exit(qemu::EXIT_FAILURE)
}
