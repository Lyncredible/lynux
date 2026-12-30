//! Per-CPU state, application processor startup and IPIs.
//!
//! Each CPU's GS base points at its `PerCpu` block in kernel mode. The BSP
//! keeps the 8259 PIC (PIT tick, serial); every CPU has a local APIC for
//! IPIs, and the APs take their scheduler tick from the LAPIC timer.
use crate::arch::gdt::{GDT_INIT, GDT_LEN, Tss};
use crate::arch::{apic, msr};
use crate::mm::paging;
use crate::task::Task;
use alloc::sync::Arc;
use core::cell::{Cell, UnsafeCell};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub const MAX_CPUS: usize = 64;

/// Scheduler state touched only by its own CPU (interrupts disabled).
pub struct CpuSched {
    pub idle: Option<Arc<Task>>,
    /// The task switched away from, finished on the next task's stack.
    pub prev: Option<Arc<Task>>,
    /// `prev` was preempted while runnable: put it back on the run queue.
    pub requeue: bool,
    /// Keep the previous task ahead of equal-priority peers.
    pub requeue_front: bool,
    pub rt_budget: crate::task::rt::Budget,
}

pub const EV_MINFLT: usize = 0;
pub const EV_MAJFLT: usize = 1;
pub const EV_CSW: usize = 2;
pub const EV_MIGRATIONS: usize = 3;

#[repr(C)]
pub struct PerCpu {
    /// Scratch for the user rsp at syscall entry (`%gs:0`).
    pub user_rsp: Cell<u64>,
    /// Kernel stack top of the current task (`%gs:8`).
    pub kstack_top: Cell<u64>,
    /// Address of this block (`%gs:16`).
    self_ptr: Cell<u64>,
    pub id: u32,
    pub apic_id: AtomicU32,
    pub online: AtomicBool,
    pub need_resched: AtomicBool,
    /// Running its idle task.
    pub idle_now: AtomicBool,
    /// Dispatch priority, 0 for a fair or idle task.
    pub rt_priority: AtomicU32,
    pub rt_throttled: AtomicBool,
    /// Ticks of this CPU's scheduler timer.
    pub ticks: AtomicU64,
    /// Ticks spent in user, system and idle (for /proc/stat).
    pub stat: [AtomicU64; 3],
    /// When the tick last charged to a thread was due.
    pub charged_at: AtomicU64,
    /// Software event counts on this CPU (perf CPU-wide events): EV_*.
    pub ev: [AtomicU64; 4],
    /// TLB shootdown: requests posted and handled (generations).
    pub tlb_req: AtomicU64,
    pub tlb_done: AtomicU64,
    pub current: Cell<*const Task>,
    /// The address space in CR3.
    pub mm: Cell<*const crate::mm::vm::Mm>,
    pub sched: UnsafeCell<CpuSched>,
    pub tss: UnsafeCell<Tss>,
    /// The I/O bitmap in the TSS (gdt::set_io_bitmap).
    pub io_bitmap: UnsafeCell<Option<alloc::sync::Arc<crate::arch::gdt::IoBitmap>>>,
    pub gdt: UnsafeCell<[u64; GDT_LEN]>,
    /// Base of the LDT in LDTR (gdt::load_ldt), 0 for none.
    pub ldt: Cell<u64>,
    /// Interrupts taken here (/proc/interrupts): legacy IRQ lines 0-15,
    /// then IRQ_LOC, IRQ_SPU, IRQ_RES, IRQ_TLB.
    pub irqs: [AtomicU64; IRQ_SLOTS],
}

/// Local APIC timer, spurious, rescheduling and TLB shootdown interrupts.
pub const IRQ_LOC: usize = 16;
pub const IRQ_SPU: usize = 17;
pub const IRQ_RES: usize = 18;
pub const IRQ_TLB: usize = 19;
pub const IRQ_SLOTS: usize = 20;

/// Count interrupt `slot` on this CPU.
pub fn count_irq(slot: usize) {
    this_cpu().irqs[slot].fetch_add(1, Ordering::Relaxed);
}

unsafe impl Sync for PerCpu {}

impl PerCpu {
    const fn new(id: u32) -> PerCpu {
        PerCpu {
            user_rsp: Cell::new(0),
            kstack_top: Cell::new(0),
            self_ptr: Cell::new(0),
            id,
            apic_id: AtomicU32::new(0),
            online: AtomicBool::new(false),
            need_resched: AtomicBool::new(false),
            idle_now: AtomicBool::new(false),
            rt_priority: AtomicU32::new(0),
            rt_throttled: AtomicBool::new(false),
            ticks: AtomicU64::new(0),
            stat: [const { AtomicU64::new(0) }; 3],
            charged_at: AtomicU64::new(0),
            ev: [const { AtomicU64::new(0) }; 4],
            tlb_req: AtomicU64::new(0),
            tlb_done: AtomicU64::new(0),
            current: Cell::new(core::ptr::null()),
            mm: Cell::new(core::ptr::null()),
            sched: UnsafeCell::new(CpuSched {
                idle: None,
                prev: None,
                requeue: false,
                requeue_front: false,
                rt_budget: crate::task::rt::Budget::new(),
            }),
            tss: UnsafeCell::new(Tss::new()),
            io_bitmap: UnsafeCell::new(None),
            gdt: UnsafeCell::new(GDT_INIT),
            ldt: Cell::new(0),
            irqs: [const { AtomicU64::new(0) }; IRQ_SLOTS],
        }
    }

    #[allow(clippy::mut_from_ref)]
    pub fn sched(&self) -> &mut CpuSched {
        unsafe { &mut *self.sched.get() }
    }
}

static PERCPU: [PerCpu; MAX_CPUS] = {
    let mut a = [const { PerCpu::new(0) }; MAX_CPUS];
    let mut i = 0;
    while i < MAX_CPUS {
        a[i].id = i as u32;
        i += 1;
    }
    a
};

/// CPUs started (the BSP is CPU 0).
static NCPUS: AtomicU32 = AtomicU32::new(1);
/// Set once GS points at a PerCpu block on the BSP.
static READY: AtomicBool = AtomicBool::new(false);

pub fn cpu(i: usize) -> &'static PerCpu {
    &PERCPU[i]
}

/// This CPU's block.
#[inline]
pub fn this_cpu() -> &'static PerCpu {
    let p: u64;
    unsafe {
        core::arch::asm!("mov {}, gs:[16]", out(reg) p, options(nostack, readonly, preserves_flags))
    };
    unsafe { &*(p as *const PerCpu) }
}

pub fn cpu_id() -> u32 {
    if READY.load(Ordering::Relaxed) {
        this_cpu().id
    } else {
        0
    }
}

/// Number of CPUs online.
pub fn ncpus() -> usize {
    NCPUS.load(Ordering::Relaxed) as usize
}

/// CPUs running something other than their idle task.
pub fn busy_cpus() -> usize {
    (0..ncpus())
        .filter(|&i| !PERCPU[i].idle_now.load(Ordering::Relaxed))
        .count()
}

/// "0" or "0-N" (sysfs CPU lists).
pub fn cpu_list() -> alloc::string::String {
    match ncpus() {
        1 => "0".into(),
        n => alloc::format!("0-{}", n - 1),
    }
}

/// Bit mask of online CPUs.
pub fn online_mask() -> u64 {
    let n = ncpus();
    if n >= 64 { u64::MAX } else { (1u64 << n) - 1 }
}

fn set_gs(c: &'static PerCpu) {
    let p = c as *const PerCpu as u64;
    c.self_ptr.set(p);
    msr::wrmsr(msr::GS_BASE, p);
    msr::wrmsr(msr::KERNEL_GS_BASE, 0);
}

/// Point GS at CPU 0's block (first thing at boot).
pub fn init_bsp_early() {
    set_gs(&PERCPU[0]);
    READY.store(true, Ordering::Relaxed);
}

#[repr(C, align(16))]
struct IstStack([u8; 16384]);
static mut BSP_DF_STACK: IstStack = IstStack([0; 16384]);

/// Load CPU `c`'s GDT and TSS.
fn load_gdt(c: &'static PerCpu, df_top: u64) {
    unsafe {
        crate::arch::gdt::set_cpunode(c.gdt.get(), c.id);
        crate::arch::gdt::init(c.gdt.get(), c.tss.get(), df_top);
    }
}

pub fn init_bsp_gdt() {
    let df = (&raw const BSP_DF_STACK) as u64 + core::mem::size_of::<IstStack>() as u64;
    load_gdt(&PERCPU[0], df);
}

// ------------------------------------------------------------------ IPIs

/// Ask an idle CPU of `cpus` to look at the run queue (a task that may run
/// on those became runnable).
pub fn kick_idle(cpus: u64) {
    let me = cpu_id() as usize;
    for i in 0..ncpus() {
        let c = &PERCPU[i];
        if i != me
            && cpus & 1 << i != 0
            && c.idle_now.load(Ordering::SeqCst)
            && c.online.load(Ordering::Relaxed)
        {
            apic::send_ipi(c.apic_id.load(Ordering::Relaxed), apic::VEC_RESCHED);
            return;
        }
    }
}

/// Reschedule IPI to CPU `c`.
pub fn send_resched(c: u32) {
    let p = &PERCPU[c as usize];
    if p.online.load(Ordering::Relaxed) {
        apic::send_ipi(p.apic_id.load(Ordering::Relaxed), apic::VEC_RESCHED);
    }
}

/// Handle pending TLB flush requests to this CPU (IPI handler, and while
/// spinning, so that a CPU waiting with interrupts disabled still answers).
#[inline]
pub fn handle_tlb() {
    if !READY.load(Ordering::Relaxed) {
        return;
    }
    let c = this_cpu();
    let r = c.tlb_req.load(Ordering::Acquire);
    if c.tlb_done.load(Ordering::Relaxed) < r {
        paging::flush_all();
        // install_ldt piggybacks on the flush to reach CPUs running the mm.
        let mm = c.mm.get();
        if !mm.is_null() {
            crate::mm::vm::load_ldt(unsafe { &*mm });
        }
        c.tlb_done.fetch_max(r, Ordering::Release);
    }
}

/// Flush the TLBs of the CPUs in `mask` (other than this one) and wait
/// until they have.
pub fn flush_tlb_others(mask: u64) {
    let me = cpu_id() as usize;
    let mut gens = [0u64; MAX_CPUS];
    let mut sent = 0u64;
    for i in 0..ncpus() {
        if i == me || mask & (1 << i) == 0 || !PERCPU[i].online.load(Ordering::Relaxed) {
            continue;
        }
        let c = &PERCPU[i];
        gens[i] = c.tlb_req.fetch_add(1, Ordering::AcqRel) + 1;
        sent |= 1 << i;
        apic::send_ipi(c.apic_id.load(Ordering::Relaxed), apic::VEC_TLB);
    }
    for i in 0..ncpus() {
        if sent & (1 << i) == 0 {
            continue;
        }
        while PERCPU[i].tlb_done.load(Ordering::Acquire) < gens[i] {
            handle_tlb();
            core::hint::spin_loop();
        }
    }
}

/// Stop the other CPUs (panic).
pub fn stop_others() {
    if READY.load(Ordering::Relaxed) && ncpus() > 1 {
        apic::send_ipi_others(apic::VEC_STOP);
    }
}

// ------------------------------------------------------------- AP startup

/// Physical page the AP trampoline is copied to, followed by its PML4
/// (both reserved at boot: CR3 must be below 4 GiB in 32-bit mode).
pub const TRAMPOLINE: u64 = 0x8000;
const TRAMPOLINE_PML4: u64 = 0x9000;

core::arch::global_asm!(
    r#"
.section .rodata.ap_trampoline, "a"
.global ap_tramp_start
.global ap_tramp_end
.global ap_tramp_cr3
.global ap_tramp_stack
.global ap_tramp_entry
.global ap_tramp_cpu
.code16
ap_tramp_start:
    cli
    cld
    xor %ax, %ax
    mov %ax, %ds
    lgdtl 0x8000 + (ap_tramp_gdtr - ap_tramp_start)
    mov %cr0, %eax
    or $1, %eax
    mov %eax, %cr0
    ljmpl $0x08, $(0x8000 + (ap_tramp_pm - ap_tramp_start))
.code32
ap_tramp_pm:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    mov %cr4, %eax
    or $0xa0, %eax
    mov %eax, %cr4
    mov 0x8000 + (ap_tramp_cr3 - ap_tramp_start), %eax
    mov %eax, %cr3
    mov $0xc0000080, %ecx
    rdmsr
    or $0x901, %eax
    wrmsr
    mov %cr0, %eax
    or $0x80010001, %eax
    mov %eax, %cr0
    ljmp $0x18, $(0x8000 + (ap_tramp_lm - ap_tramp_start))
.code64
ap_tramp_lm:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    xor %ax, %ax
    mov %ax, %fs
    mov %ax, %gs
    mov 0x8000 + (ap_tramp_stack - ap_tramp_start), %rsp
    mov 0x8000 + (ap_tramp_cpu - ap_tramp_start), %edi
    mov 0x8000 + (ap_tramp_entry - ap_tramp_start), %rax
    xor %ebp, %ebp
    call *%rax
1:  hlt
    jmp 1b
.balign 8
ap_tramp_gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
    .quad 0x00af9a000000ffff
ap_tramp_gdtr:
    .word 31
    .long 0x8000 + (ap_tramp_gdt - ap_tramp_start)
.balign 8
ap_tramp_cr3:   .quad 0
ap_tramp_stack: .quad 0
ap_tramp_entry: .quad 0
ap_tramp_cpu:   .quad 0
ap_tramp_end:
.text
"#,
    options(att_syntax)
);

unsafe extern "C" {
    static ap_tramp_start: u8;
    static ap_tramp_end: u8;
    static ap_tramp_cr3: u8;
    static ap_tramp_stack: u8;
    static ap_tramp_entry: u8;
    static ap_tramp_cpu: u8;
}

const AP_STACK: usize = 64 * 1024;
static AP_STARTED: AtomicBool = AtomicBool::new(false);

/// Start the application processors listed in the MADT (`rsdp`: physical
/// address of the ACPI RSDP). `max`: CPU limit (`nr_cpus=`).
pub fn start_aps(rsdp: u64, max: usize) {
    let me = apic::id();
    PERCPU[0].apic_id.store(me, Ordering::Relaxed);
    PERCPU[0].online.store(true, Ordering::Relaxed);
    let ids = crate::arch::acpi::cpu_apic_ids(rsdp);
    if ids.len() <= 1 || max <= 1 {
        return;
    }
    if !apic::is_x2apic() && ids.iter().any(|&i| i > 254) {
        crate::kprintln!("smp: APIC ids above 254 need x2APIC");
    }
    apic::calibrate_timer();
    // Trampoline page tables: the kernel's, plus an identity map of the
    // low 4 GiB (the HHDM's PDPT) for the switch to long mode.
    let pml4 = TRAMPOLINE_PML4;
    let kroot = paging::kernel_root();
    unsafe {
        let src = crate::phys_to_virt(kroot) as *const u64;
        let dst = crate::phys_to_virt(pml4) as *mut u64;
        core::ptr::write_bytes(dst, 0, 512);
        core::ptr::copy_nonoverlapping(src.add(256), dst.add(256), 256);
        *dst = *src.add(256);
    }
    let base = unsafe { &ap_tramp_start as *const u8 };
    let len = unsafe { &ap_tramp_end as *const u8 as usize } - base as usize;
    let off = |s: &u8| (s as *const u8 as usize) - base as usize;
    let tramp = crate::phys_to_virt(TRAMPOLINE);
    unsafe { core::ptr::copy_nonoverlapping(base, tramp, len) };
    let field = |s: &u8| unsafe { &*(tramp.add(off(s)) as *const AtomicU64) };
    let (f_cr3, f_stack, f_entry, f_cpu) = unsafe {
        (
            field(&ap_tramp_cr3),
            field(&ap_tramp_stack),
            field(&ap_tramp_entry),
            field(&ap_tramp_cpu),
        )
    };
    f_cr3.store(pml4, Ordering::SeqCst);
    f_entry.store(ap_entry as *const () as u64, Ordering::SeqCst);
    let mut n = 1usize;
    for &id in ids.iter().filter(|&&i| i != me) {
        if n >= max.min(MAX_CPUS) {
            break;
        }
        let stack = unsafe {
            alloc::alloc::alloc(core::alloc::Layout::from_size_align(AP_STACK, 4096).unwrap())
        };
        if stack.is_null() {
            break;
        }
        PERCPU[n].apic_id.store(id, Ordering::Relaxed);
        f_stack.store(stack as u64 + AP_STACK as u64, Ordering::SeqCst);
        f_cpu.store(n as u64, Ordering::SeqCst);
        AP_STARTED.store(false, Ordering::SeqCst);
        apic::send_init(id);
        apic::send_sipi(id, (TRAMPOLINE >> 12) as u8);
        if !wait_started(10) {
            apic::send_sipi(id, (TRAMPOLINE >> 12) as u8);
        }
        if !wait_started(1000) {
            crate::kprintln!("smp: CPU with APIC id {} did not start", id);
            continue;
        }
        n += 1;
        NCPUS.store(n as u32, Ordering::SeqCst);
    }
    crate::kprintln!("smp: {} CPUs online", n);
}

fn wait_started(ms: u64) -> bool {
    let t0 = crate::arch::time::monotonic_ns();
    while crate::arch::time::monotonic_ns() - t0 < ms * 1_000_000 {
        if AP_STARTED.load(Ordering::SeqCst) {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

extern "C" fn ap_entry(cpu: u32) -> ! {
    let c = &PERCPU[cpu as usize];
    paging::write_cr3(paging::kernel_root());
    set_gs(c);
    // The double-fault stack: the top of a fresh allocation.
    let df =
        unsafe { alloc::alloc::alloc(core::alloc::Layout::from_size_align(16384, 16).unwrap()) };
    load_gdt(c, df as u64 + 16384);
    crate::arch::idt::load();
    crate::arch::init_fpu();
    crate::syscall::init();
    apic::init_cpu(false, false);
    crate::task::init_idle_ap();
    apic::start_timer();
    c.online.store(true, Ordering::SeqCst);
    AP_STARTED.store(true, Ordering::SeqCst);
    crate::task::idle_loop()
}
