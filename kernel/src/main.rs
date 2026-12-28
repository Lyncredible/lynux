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

pub mod aio;
pub mod arch;
pub mod blk;
pub mod bpf;
pub mod cgroup;
pub mod console;
pub mod dev;
pub mod epoll;
pub mod errno;
pub mod eventfd;
pub mod exec;
pub mod fanotify;
pub mod fasync;
pub mod fd;
pub mod fs;
pub mod init;
pub mod inotify;
pub mod io_uring;
pub mod ipc;
pub mod kallsyms;
pub mod kbd;
pub mod kcore;
pub mod keys;
pub mod kmsg;
pub mod ktest;
pub mod landlock;
pub mod mm;
pub mod mqueue;
pub mod net;
pub mod ns;
pub mod ntp;
pub mod oom;
pub mod pci;
pub mod perf;
pub mod pidfd;
pub mod pidns;
pub mod pipe;
pub mod pty;
pub mod pvh;
pub mod qemu;
pub mod rng;
pub mod rtc;
pub mod seccomp;
pub mod serial;
pub mod signalfd;
pub mod smp;
pub mod sync;
pub mod syscall;
pub mod task;
pub mod timerfd;
pub mod trap;
pub mod tty;
pub mod uaccess;
pub mod unotify;
pub mod userfaultfd;
pub mod userns;
pub mod vdso;
pub mod vt;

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
pub const KERNEL_VMA: u64 = 0xffff_ffff_8000_0000;

pub struct BootInfo {
    pub cmdline: &'static str,
    pub initrd: Option<(u64, u64)>,
    pub rsdp: u64,
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_entry(start_info: u32) -> ! {
    smp::init_bsp_early();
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
    console::boot_level(cmdline);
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
    reserved[5] = (smp::TRAMPOLINE, smp::TRAMPOLINE + 0x2000);
    for (i, m) in mods.iter().take(4).enumerate() {
        reserved[1 + i] = (m.paddr, m.paddr + m.size);
    }
    mm::frame::init(mm, &reserved);
    mm::paging::init();
    mm::kstack::init();
    mm::pieces::init();
    smp::init_bsp_gdt();
    arch::idt::init();
    arch::pic::init();
    arch::init_fpu();
    arch::detect_cpuid_fault();
    fs::procfs::init_cpu_bugs();
    arch::time::calibrate_tsc();
    arch::time::init_pit();
    arch::pic::unmask(0);
    serial::enable_rx_irq();
    arch::pic::unmask(4);
    let (free, total) = mm::frame::stats();
    kprintln!("memory: {} MiB free of {} MiB", free / 256, total / 256);
    arch::apic::init_cpu(true, cmdline.split(' ').any(|a| a == "nox2apic"));
    let boot = BootInfo {
        cmdline,
        initrd: mods.first().map(|m| (m.paddr, m.size)),
        rsdp: si.rsdp_paddr,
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

/// `root=/dev/vdX [ro]`: use an ext2/3/4 volume as the root filesystem
/// (replacing the initramfs, which is then only a fallback).
fn mount_disk_root(cmdline: &str) {
    let Some(dev) = cmdline.split(' ').find_map(|a| a.strip_prefix("root=")) else {
        return;
    };
    let ro = cmdline.split(' ').any(|a| a == "ro");
    let Some(disk) = blk::all()
        .into_iter()
        .find(|d| dev == alloc::format!("/dev/{}", d.name))
    else {
        kprintln!("root: {} not found", dev);
        return;
    };
    let rdev = disk.rdev;
    match fs::ext2::Fs::mount(disk, rdev, ro) {
        Ok(f) => {
            fs::ext2::register(&f);
            let ro = f.read_only();
            fs::path::set_root(f.root());
            fs::path::set_root_info(fs::path::MountInfo {
                root: "/".into(),
                source: dev.into(),
                target: "/".into(),
                fstype: f.auto_type().into(),
                ro,
                attrs: 0,
                dev: rdev,
            });
            fs::path::set_sb_ro(rdev, ro);
            kprintln!("root: {} ({})", dev, if ro { "ro" } else { "rw" });
        }
        Err(e) => kprintln!("root: mounting {} failed: {:?}", dev, e),
    }
}

/// Called on every timer interrupt: the BSP's PIT (`bsp`), or an AP's
/// LAPIC timer.
pub fn timer_tick(tf: &mut arch::TrapFrame, bsp: bool) {
    let ticks = arch::time::TICKS.load(core::sync::atomic::Ordering::Relaxed);
    if !bsp {
        if task::has_current() {
            task::tick(false);
            task::acct::tick(tf.from_user(), None);
            perf::tick(tf);
        }
        return;
    }
    if task::has_current() {
        task::tick(true);
        task::acct::tick(tf.from_user(), Some(ticks));
        perf::tick(tf);
        task::itimer::tick(arch::time::monotonic_ns());
        timerfd::tick(arch::time::monotonic_ns());
        ntp::tick();
        net::tick();
    }
}

/// Called for each byte received on COM1.
pub fn serial_rx(b: u8) {
    if !task::has_current() {
        return;
    }
    tty::serial_input(b);
}

/// Deliver signals and honor preemption before returning to user mode.
pub fn return_to_user(tf: &mut arch::TrapFrame) {
    oom::check_pending();
    loop {
        if task::need_resched() {
            task::schedule();
        }
        if task::current()
            .rseq_notify
            .swap(false, core::sync::atomic::Ordering::AcqRel)
        {
            syscall::rseq::notify_resume(tf);
        }
        // io_uring task work, before signals (Linux get_signal).
        io_uring::task_work();
        aio::kick();
        task::signal::handle_signals(tf);
        if !task::need_resched()
            && !task::current()
                .rseq_notify
                .load(core::sync::atomic::Ordering::Acquire)
        {
            break;
        }
    }
}

/// User-mode exception; returns true if handled (possibly by queueing a signal).
/// The [vsyscall] page (vsyscall=xonly): calls to its three entries run
/// gettimeofday, time and getcpu and return to the caller; other accesses
/// fault (SIGSEGV).
pub const VSYSCALL_ADDR: u64 = 0xffff_ffff_ff60_0000;

fn vsyscall(tf: &mut arch::TrapFrame, addr: u64) -> bool {
    if addr & !0xfff != VSYSCALL_ADDR || tf.error & 0x10 == 0 || tf.rip != addr {
        return false;
    }
    // A bad entry or pointer: SIGSEGV from the kernel (SI_KERNEL, no address).
    // It isn't told as a page fault.
    let segv = |tf: &mut arch::TrapFrame| {
        (tf.vector, tf.error) = (0, 0);
        force_signal(&task::current_arc(), task::signal::SIGSEGV, 0x80, 0);
        true
    };
    let nr = match addr & 0xfff {
        0x000 => 96,
        0x400 => 201,
        0x800 => 309,
        _ => return segv(tf),
    };
    let Ok(ret) = uaccess::read::<u64>(tf.rsp) else {
        return segv(tf);
    };
    match syscall::vsyscall(tf, nr) {
        Err(errno::EFAULT) => return segv(tf),
        r => tf.rax = r.unwrap_or_else(|e| (-(e.0 as i64)) as u64),
    }
    tf.rip = ret;
    tf.rsp += 8;
    true
}

pub fn user_exception(tf: &mut arch::TrapFrame) -> bool {
    use task::signal::*;
    let t = task::current_arc();
    if tf.vector == 14 {
        let addr = arch::read_cr2();
        if vsyscall(tf, addr) {
            return true;
        }
        let write = tf.error & 2 != 0;
        let mm = t.mm();
        if tf.error & 1 == 0 {
            match userfaultfd::handle_fault(&mm, addr, write) {
                userfaultfd::FaultAction::Handled => return true,
                userfaultfd::FaultAction::Sigbus => {
                    force_signal(&t, SIGBUS, 2, addr);
                    return true;
                }
                userfaultfd::FaultAction::None => {}
            }
        }
        let blocks = t.ctr.c[task::acct::INBLOCK].load(core::sync::atomic::Ordering::Relaxed);
        let r = {
            let mut m = mm.inner.lock();
            // Instruction fetch from a mapping without PROT_EXEC.
            if tf.error & 0x10 != 0 && m.find(addr).is_some_and(|v| v.prot & 4 == 0) {
                Err(errno::EFAULT)
            } else {
                m.user_fault(addr, write)
            }
        };
        match r {
            Ok(()) => {
                let major = task::acct::fault_done(&t, blocks);
                perf::page_fault(tf, addr, major);
                return true;
            }
            // Free memory by killing a process; the fault then retries.
            Err(errno::ENOMEM) => {
                oom::global();
                return true;
            }
            Err(mm::vm::NO_PAGE) => {
                force_signal(&t, SIGBUS, 2, addr); // BUS_ADRERR
                return true;
            }
            Err(_) => {}
        }
        if syscall_trace_faults() {
            kprintln!(
                "[{}] SIGSEGV at {:#x} rip={:#x} err={:#x}",
                t.tid(),
                addr,
                tf.rip,
                tf.error
            );
        }
    }
    if tf.vector == 1 {
        task::ptrace::debug_trap(tf);
        return true;
    }
    if tf.vector == 13 && tf.error == 0 && t.inner.lock().io.iopl == 3 {
        // Linux emulates CLI/STI as no-ops for tasks with iopl(3) instead
        // of raising EFLAGS.IOPL.
        if let Ok(b) = uaccess::read::<u8>(tf.rip)
            && (b == 0xfa || b == 0xfb)
        {
            tf.rip = tf.rip.wrapping_add(1);
            return true;
        }
    }
    // si_code and si_addr as Linux reports them.
    const SI_KERNEL: i32 = 0x80;
    let (sig, code, addr) = match tf.vector {
        0 => (SIGFPE, 1, tf.rip), // FPE_INTDIV
        16 | 19 => (SIGFPE, 0, tf.rip),
        3 => (SIGTRAP, SI_KERNEL, 0),
        6 => (SIGILL, 2, tf.rip), // ILL_ILLOPN
        11 | 12 => (SIGBUS, SI_KERNEL, 0),
        17 => (SIGBUS, 1, 0), // BUS_ADRALN
        14 => {
            let addr = arch::read_cr2();
            if addr >= mm::vm::STACK_TOP {
                tf.error |= 1; // which kernel addresses are mapped isn't told
            }
            // A guard page is as if not mapped, if the access was allowed.
            let mapped = {
                let mm = t.mm();
                let m = mm.inner.lock();
                // access_error ignores an instruction fetch from a page
                // that isn't present, as a guarded one isn't.
                let bad = |v: &mm::vm::Vma| v.prot & if tf.error & 2 != 0 { 2 } else { 7 } == 0;
                m.find(addr).is_some_and(|v| bad(v) || !m.guarded(addr))
            };
            (SIGSEGV, if mapped { 2 } else { 1 }, addr) // SEGV_ACCERR / MAPERR
        }
        _ => (SIGSEGV, SI_KERNEL, 0),
    };
    force_signal(&t, sig, code, addr);
    true
}

fn syscall_trace_faults() -> bool {
    syscall::tracing()
}

/// Synchronous signal: cannot be blocked or ignored.
pub fn force_signal(t: &alloc::sync::Arc<task::Task>, sig: u32, code: i32, addr: u64) {
    force_signal_info(
        t,
        task::signal::Fault {
            sig,
            code,
            addr,
            seccomp: None,
        },
    )
}

/// Synchronous signal with full fault details.
pub fn force_signal_info(t: &alloc::sync::Arc<task::Task>, f: task::signal::Fault) {
    use task::signal::*;
    let sig = f.sig;
    {
        let mut s = t.process.sig.lock();
        let a = &mut s.actions[sig as usize];
        if a.handler == SIG_IGN {
            a.handler = SIG_DFL;
        }
    }
    let mut i = t.inner.lock();
    if i.sigmask & bit(sig) != 0 {
        i.sigmask &= !bit(sig);
        t.process.sig.lock().actions[sig as usize].handler = SIG_DFL;
    }
    i.fault = Some(f);
    task::signal::raise_thread(&mut i, sig);
}

/// Kernel-mode page fault (e.g. on user memory access); returns true if fixed up.
pub fn kernel_page_fault(tf: &mut arch::TrapFrame, addr: u64) -> bool {
    if addr >= mm::paging::USER_TOP || !task::has_current() {
        return false;
    }
    let t = task::current();
    let mm = t.mm();
    let Some(mut g) = mm.inner.lock_unless_held() else {
        return false;
    };
    let blocks = t.ctr.c[task::acct::INBLOCK].load(core::sync::atomic::Ordering::Relaxed);
    let ok = g.fault(addr, tf.error & 2 != 0).is_ok();
    if ok {
        let major = task::acct::fault_done(t, blocks);
        drop(g);
        perf::page_fault(tf, addr, major);
    }
    ok
}

fn main(boot: BootInfo) -> ! {
    syscall::init();
    arch::enable_interrupts();
    init_rootfs(&boot);
    for arg in boot.cmdline.split(' ') {
        if let Some(t) = arg.strip_prefix("test=") {
            ktest::run(t);
        }
        if arg == "strace" {
            syscall::set_trace(true);
        }
    }
    net::init();
    blk::init();
    mount_disk_root(boot.cmdline);
    tty::init(boot.cmdline);
    vt::init(boot.cmdline);
    kbd::init();
    task::init_idle();
    let max_cpus = boot
        .cmdline
        .split(' ')
        .find_map(|a| a.strip_prefix("nr_cpus="))
        .and_then(|v| v.parse().ok())
        .unwrap_or(smp::MAX_CPUS);
    if let Some(t) = boot
        .cmdline
        .split(' ')
        .find_map(|a| a.strip_prefix("taskdump="))
        .and_then(|v| v.parse().ok())
    {
        task::TASKDUMP_AT.store(t, core::sync::atomic::Ordering::Relaxed);
    }
    smp::start_aps(boot.rsdp, max_cpus);
    // After the APs: sysfs lists the CPUs online.
    init::setup_dev();
    init::start(boot.cmdline);
    task::idle_loop()
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    smp::stop_others();
    console::_print_nolock(format_args!("\nKERNEL PANIC: {}\n", info));
    qemu::exit(qemu::EXIT_FAILURE)
}
