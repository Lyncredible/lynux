//! Minimal x86-64 vDSO ELF shared object (`linux-vdso.so.1`), mapped at exec
//! below `[vvar]`/`[vvar_vclock]` and advertised via `AT_SYSINFO_EHDR`.
//!
//! Exports `__vdso_clock_gettime`, `__vdso_gettimeofday`, `__vdso_time`,
//! `__vdso_getcpu`, `__vdso_clock_getres` (and their weak aliases) under
//! version `LINUX_2.6`. As on Linux they run in user mode: clocks from the
//! TSC and the [vvar] data page (shared by every process; its sequence
//! count guards wall-clock updates), time-namespace offsets from the
//! second [vvar] page (the process's own), the CPU from the CPUNODE GDT
//! entry (selector 0x7b), the timezone from [vvar]. Other clocks make
//! the syscall.
use alloc::vec::Vec;

// The entry points, copied into the image at TEXT_OFF. [vvar] starts
// VVAR_DIST bytes before the copy's first byte.
core::arch::global_asm!(
    ".section .text.lynux_vdso,\"ax\"",
    ".globl lynux_vdso_start, lynux_vdso_end",
    ".globl lynux_vdso_clock_gettime, lynux_vdso_gettimeofday, lynux_vdso_time",
    ".globl lynux_vdso_getcpu, lynux_vdso_clock_getres",
    ".p2align 4",
    "lynux_vdso_start:",
    // ns of clock kind edi (0 realtime, 1 monotonic, 2 boottime, 3
    // monotonic raw, 4 TAI) in rax, at least 0. Clobbers rcx, rdx, r8, r9, r10.
    // The raw clock runs at the calibrated rate from boot; the others at
    // the adjusted rate from its base (signed: another CPU's TSC may be
    // just behind the base).
    "lynux_vdso_ns:",
    "lea r8, [rip + lynux_vdso_start - {dist}]",
    "2:",
    "mov r9d, dword ptr [r8]",
    "test r9d, 1",
    "jnz 3f",
    "lfence",
    "rdtsc",
    "shl rdx, 32",
    "or rax, rdx",
    "cmp edi, 3",
    "je 10f",
    "sub rax, qword ptr [r8 + {tbase}]",
    "imul qword ptr [r8 + {madj}]",
    "shrd rax, rdx, 32",
    "add rax, qword ptr [r8 + {nbase}]",
    "jmp 11f",
    "10:",
    "sub rax, qword ptr [r8 + {boot}]",
    "mul qword ptr [r8 + {mult}]",
    "shrd rax, rdx, 32",
    "11:",
    "mov r10, qword ptr [r8 + {rt}]",
    "cmp edi, 4",
    "jne 13f",
    "add r10, qword ptr [r8 + {tai}]",
    "13:",
    "cmp r9d, dword ptr [r8]",
    "jne 2b",
    "test edi, edi",
    "jz 14f",
    "cmp edi, 4",
    "jne 4f",
    "14:",
    "add rax, r10",
    "jmp 5f",
    "4:",
    "cmp edi, 2",
    "je 6f",
    "add rax, qword ptr [r8 + 4096 + 8]",
    "jmp 5f",
    "6:",
    "add rax, qword ptr [r8 + 4096 + 16]",
    "5:",
    "test rax, rax",
    "jns 7f",
    "xor eax, eax",
    "7:",
    "ret",
    "3:",
    "pause",
    "jmp 2b",
    // The vDSO clocks: REALTIME, MONOTONIC, MONOTONIC_RAW,
    // REALTIME_COARSE, MONOTONIC_COARSE, BOOTTIME, TAI (bits of 0x8f3).
    ".p2align 4",
    "lynux_vdso_clock_gettime:",
    "cmp edi, 11",
    "ja 9f",
    "mov eax, 0x8f3",
    "bt eax, edi",
    "jnc 9f",
    "mov ecx, edi",
    "xor edi, edi",
    "mov eax, 0x42", // MONOTONIC, _COARSE
    "bt eax, ecx",
    "jnc 1f",
    "mov edi, 1",
    "1:",
    "cmp ecx, 4", // MONOTONIC_RAW
    "jne 12f",
    "mov edi, 3",
    "12:",
    "cmp ecx, 7",
    "jne 2f",
    "mov edi, 2",
    "2:",
    "cmp ecx, 11",
    "jne 15f",
    "mov edi, 4",
    "15:",
    "call lynux_vdso_ns",
    "xor edx, edx",
    "mov ecx, 1000000000",
    "div rcx",
    "mov qword ptr [rsi], rax",
    "mov qword ptr [rsi + 8], rdx",
    "xor eax, eax",
    "ret",
    "9:",
    "mov eax, 228",
    "syscall",
    "ret",
    ".p2align 4",
    "lynux_vdso_gettimeofday:",
    "test rsi, rsi",
    "jz 1f",
    "lea r8, [rip + lynux_vdso_start - {dist}]",
    "mov rax, qword ptr [r8 + {tz}]",
    "mov qword ptr [rsi], rax",
    "1:",
    "test rdi, rdi",
    "jz 8f",
    "mov r11, rdi",
    "xor edi, edi",
    "call lynux_vdso_ns",
    "xor edx, edx",
    "mov ecx, 1000000000",
    "div rcx",
    "mov qword ptr [r11], rax",
    "mov rax, rdx",
    "xor edx, edx",
    "mov ecx, 1000",
    "div rcx",
    "mov qword ptr [r11 + 8], rax",
    "8:",
    "xor eax, eax",
    "ret",
    ".p2align 4",
    "lynux_vdso_time:",
    "mov r11, rdi",
    "xor edi, edi",
    "call lynux_vdso_ns",
    "xor edx, edx",
    "mov ecx, 1000000000",
    "div rcx",
    "test r11, r11",
    "jz 1f",
    "mov qword ptr [r11], rax",
    "1:",
    "ret",
    ".p2align 4",
    "lynux_vdso_getcpu:",
    "mov eax, 0x7b",
    "lsl eax, eax",
    "test rdi, rdi",
    "jz 1f",
    "mov ecx, eax",
    "and ecx, 0xfff",
    "mov dword ptr [rdi], ecx",
    "1:",
    "test rsi, rsi",
    "jz 2f",
    "shr eax, 12",
    "mov dword ptr [rsi], eax",
    "2:",
    "xor eax, eax",
    "ret",
    ".p2align 4",
    "lynux_vdso_clock_getres:",
    "cmp edi, 11",
    "ja 9f",
    "mov eax, 0x8f3",
    "bt eax, edi",
    "jnc 9f",
    "test rsi, rsi",
    "jz 1f",
    "mov qword ptr [rsi], 0",
    "mov eax, 1",
    "mov ecx, 1000000", // _COARSE: TICK_NSEC
    "cmp edi, 5",
    "cmove eax, ecx",
    "cmp edi, 6",
    "cmove eax, ecx",
    "mov qword ptr [rsi + 8], rax",
    "1:",
    "xor eax, eax",
    "ret",
    "9:",
    "mov eax, 229",
    "syscall",
    "ret",
    "lynux_vdso_end:",
    ".text",
    dist = const VVAR_DIST,
    boot = const crate::arch::time::VVAR_TSC_BOOT,
    mult = const crate::arch::time::VVAR_MULT,
    tbase = const crate::arch::time::VVAR_TSC_BASE,
    nbase = const crate::arch::time::VVAR_NS_BASE,
    madj = const crate::arch::time::VVAR_MULT_ADJ,
    tai = const crate::arch::time::VVAR_TAI,
    rt = const crate::arch::time::VVAR_RT_BASE,
    tz = const crate::arch::time::VVAR_TZ,
);

unsafe extern "C" {
    static lynux_vdso_start: u8;
    static lynux_vdso_end: u8;
    static lynux_vdso_clock_gettime: u8;
    static lynux_vdso_gettimeofday: u8;
    static lynux_vdso_time: u8;
    static lynux_vdso_getcpu: u8;
    static lynux_vdso_clock_getres: u8;
}

/// Where the entry points start in the image.
const TEXT_OFF: usize = 0x800;
/// [vvar] (4 pages) and [vvar_vclock] (2) lie below [vdso].
pub const VVAR_PAGES: u64 = 6;
const VVAR_DIST: usize = VVAR_PAGES as usize * 4096 + TEXT_OFF;

/// The vvar data page shared by every process (allocated on first use).
pub fn vvar_frame() -> u64 {
    static PAGE: spin_once::Once = spin_once::Once::new();
    PAGE.get(|| {
        let p = crate::mm::frame::alloc().expect("vvar page");
        crate::arch::time::vvar_init(p);
        p
    })
}

mod spin_once {
    use core::sync::atomic::{AtomicU64, Ordering};
    pub struct Once(AtomicU64, crate::sync::SpinLock<()>);
    impl Once {
        pub const fn new() -> Once {
            Once(AtomicU64::new(0), crate::sync::SpinLock::new(()))
        }
        pub fn get(&self, f: impl FnOnce() -> u64) -> u64 {
            let v = self.0.load(Ordering::Acquire);
            if v != 0 {
                return v;
            }
            let _g = self.1.lock();
            let v = self.0.load(Ordering::Acquire);
            if v != 0 {
                return v;
            }
            let v = f();
            self.0.store(v, Ordering::Release);
            v
        }
    }
}

/// Point `mm`'s [vvar] at time namespace `t`'s offsets.
pub fn sync_timens(mm: &crate::mm::vm::Mm, t: &crate::ns::TimeNs) {
    use core::sync::atomic::Ordering::Relaxed;
    let (mono, boot) = (t.monotonic.load(Relaxed), t.boottime.load(Relaxed));
    set_timens(&mut mm.inner.lock(), mono, boot);
}

/// Write the time-namespace offsets (monotonic, boottime) into the
/// process's own second [vvar] page (left as the zero page while both
/// are 0).
pub fn set_timens(m: &mut crate::mm::vm::MmInner, mono: i64, boot: i64) {
    let Some(vvar) = m
        .vmas
        .values()
        .find(|v| v.name == "[vvar]")
        .map(|v| v.start)
    else {
        return;
    };
    let page = vvar + 4096;
    if mono == 0 && boot == 0 && crate::mm::paging::get_pte(m.root, page).is_none() {
        return;
    }
    if let Ok(f) = m.force_page(page, true) {
        unsafe {
            let p = crate::phys_to_virt(f);
            core::ptr::write_volatile(p.add(8) as *mut i64, mono);
            core::ptr::write_volatile(p.add(16) as *mut i64, boot);
        }
    }
}

fn elf_hash(s: &[u8]) -> u32 {
    let mut h = 0u32;
    for &b in s {
        h = (h << 4).wrapping_add(b as u32);
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

/// Build the 4096-byte `linux-vdso.so.1` ELF64 DSO image.
pub fn image() -> [u8; 4096] {
    let mut img = [0u8; 4096];

    let put16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let put64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());

    const PH_OFF: usize = 0x40;
    const DYN_OFF: usize = 0x100;
    const HASH_OFF: usize = 0x200;
    const SYM_OFF: usize = 0x280;
    const VERSYM_OFF: usize = 0x400;
    const VERDEF_OFF: usize = 0x420;
    const STR_OFF: usize = 0x480;

    // 1. Build .dynstr and record offsets.
    let mut strtab: Vec<u8> = alloc::vec![0];
    let mut add_str = |s: &[u8]| -> u32 {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(s);
        strtab.push(0);
        off
    };
    let soname_off = add_str(b"linux-vdso.so.1");
    let ver_off = add_str(b"LINUX_2.6");

    // The code, and the 5 functions: (global name, weak alias, entry).
    let at = |s: &u8| s as *const u8 as usize;
    let (start, end) = unsafe { (at(&lynux_vdso_start), at(&lynux_vdso_end)) };
    assert!(end - start <= 4096 - TEXT_OFF);
    unsafe {
        core::ptr::copy_nonoverlapping(
            start as *const u8,
            img[TEXT_OFF..].as_mut_ptr(),
            end - start,
        );
    }
    let funcs: [(&[u8], &[u8], usize); 5] = unsafe {
        [
            (
                b"__vdso_clock_gettime",
                b"clock_gettime",
                at(&lynux_vdso_clock_gettime),
            ),
            (
                b"__vdso_gettimeofday",
                b"gettimeofday",
                at(&lynux_vdso_gettimeofday),
            ),
            (b"__vdso_time", b"time", at(&lynux_vdso_time)),
            (b"__vdso_getcpu", b"getcpu", at(&lynux_vdso_getcpu)),
            (
                b"__vdso_clock_getres",
                b"clock_getres",
                at(&lynux_vdso_clock_getres),
            ),
        ]
    };

    // Symbol table entries: (name_off, name_bytes, info, shndx, value, size).
    let mut syms: Vec<(u32, &[u8], u8, u16, u64, u64)> = Vec::new();
    // 0: STN_UNDEF
    syms.push((0, b"", 0, 0, 0, 0));
    // 1: LINUX_2.6 version symbol (SHN_ABS, STB_GLOBAL | STT_OBJECT)
    syms.push((ver_off, b"LINUX_2.6", (1 << 4) | 1, 0xfff1, 0, 0));

    // Each function runs to the next one (or the end).
    let mut entries: Vec<usize> = funcs.iter().map(|f| f.2).collect();
    entries.push(end);
    entries.sort();
    for &(gname, wname, entry) in funcs.iter() {
        let fn_off = TEXT_OFF + entry - start;
        let next = entries.iter().find(|&&e| e > entry).copied().unwrap_or(end);
        let size = (next - entry) as u64;
        let goff = add_str(gname);
        let woff = add_str(wname);
        // STB_GLOBAL (1) | STT_FUNC (2)
        syms.push((goff, gname, (1 << 4) | 2, 1, fn_off as u64, size));
        // STB_WEAK (2) | STT_FUNC (2)
        syms.push((woff, wname, (2 << 4) | 2, 1, fn_off as u64, size));
    }

    img[STR_OFF..STR_OFF + strtab.len()].copy_from_slice(&strtab);

    // 2. Write .dynsym (Elf64_Sym: 24 bytes each).
    for (i, &(name_off, _, info, shndx, val, sz)) in syms.iter().enumerate() {
        let o = SYM_OFF + i * 24;
        put32(&mut img, o, name_off);
        img[o + 4] = info;
        img[o + 5] = 0; // STV_DEFAULT
        put16(&mut img, o + 6, shndx);
        put64(&mut img, o + 8, val);
        put64(&mut img, o + 16, sz);
    }

    // 3. Write SysV .hash (nbucket = 16, nchain = syms.len()).
    const NBUCKET: usize = 16;
    let nchain = syms.len();
    let mut buckets = [0u32; NBUCKET];
    let mut chains = alloc::vec![0u32; nchain];
    for (i, &(_, name, _, _, _, _)) in syms.iter().enumerate().skip(1) {
        let b = (elf_hash(name) as usize) % NBUCKET;
        chains[i] = buckets[b];
        buckets[b] = i as u32;
    }
    put32(&mut img, HASH_OFF, NBUCKET as u32);
    put32(&mut img, HASH_OFF + 4, nchain as u32);
    for (i, &v) in buckets.iter().enumerate() {
        put32(&mut img, HASH_OFF + 8 + i * 4, v);
    }
    for (i, &v) in chains.iter().enumerate() {
        put32(&mut img, HASH_OFF + 8 + NBUCKET * 4 + i * 4, v);
    }

    // 4. Write .gnu.version (u16 per symbol: 0 for UND, 2 = LINUX_2.6 for rest).
    for i in 1..syms.len() {
        put16(&mut img, VERSYM_OFF + i * 2, 2);
    }

    // 5. Write .gnu.version_d (2 Elf64_Verdef + Elf64_Verdaux entries, 28 bytes each).
    // Entry 0 (BASE, index 1): linux-vdso.so.1
    put16(&mut img, VERDEF_OFF, 1); // vd_version
    put16(&mut img, VERDEF_OFF + 2, 1); // VER_FLG_BASE
    put16(&mut img, VERDEF_OFF + 4, 1); // vd_ndx
    put16(&mut img, VERDEF_OFF + 6, 1); // vd_cnt
    put32(&mut img, VERDEF_OFF + 8, elf_hash(b"linux-vdso.so.1"));
    put32(&mut img, VERDEF_OFF + 12, 20); // vd_aux
    put32(&mut img, VERDEF_OFF + 16, 28); // vd_next
    put32(&mut img, VERDEF_OFF + 20, soname_off);
    put32(&mut img, VERDEF_OFF + 24, 0);
    // Entry 1 (index 2): LINUX_2.6
    let v2 = VERDEF_OFF + 28;
    put16(&mut img, v2, 1); // vd_version
    put16(&mut img, v2 + 2, 0); // vd_flags
    put16(&mut img, v2 + 4, 2); // vd_ndx
    put16(&mut img, v2 + 6, 1); // vd_cnt
    put32(&mut img, v2 + 8, elf_hash(b"LINUX_2.6"));
    put32(&mut img, v2 + 12, 20); // vd_aux
    put32(&mut img, v2 + 16, 0); // vd_next
    put32(&mut img, v2 + 20, ver_off);
    put32(&mut img, v2 + 24, 0);

    // 6. Write .dynamic (Elf64_Dyn: 16 bytes each).
    let dyns: [(u64, u64); 11] = [
        (14, soname_off as u64),          // DT_SONAME
        (4, HASH_OFF as u64),             // DT_HASH
        (5, STR_OFF as u64),              // DT_STRTAB
        (6, SYM_OFF as u64),              // DT_SYMTAB
        (10, strtab.len() as u64),        // DT_STRSZ
        (11, 24),                         // DT_SYMENT
        (0x6fff_fff0, VERSYM_OFF as u64), // DT_VERSYM
        (0x6fff_fffc, VERDEF_OFF as u64), // DT_VERDEF
        (0x6fff_fffd, 2),                 // DT_VERDEFNUM
        (30, 2),                          // DT_FLAGS = DF_SYMBOLIC
        (0, 0),                           // DT_NULL
    ];
    for (i, &(tag, val)) in dyns.iter().enumerate() {
        put64(&mut img, DYN_OFF + i * 16, tag);
        put64(&mut img, DYN_OFF + i * 16 + 8, val);
    }

    // 7. Write ELF64 header (64 bytes).
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    put16(&mut img, 16, 3); // ET_DYN
    put16(&mut img, 18, 62); // EM_X86_64
    put32(&mut img, 20, 1); // EV_CURRENT
    put64(&mut img, 32, PH_OFF as u64); // e_phoff
    put16(&mut img, 52, 64); // e_ehsize
    put16(&mut img, 54, 56); // e_phentsize
    put16(&mut img, 56, 2); // e_phnum

    // 8. Write 2 program headers (PT_LOAD RX + PT_DYNAMIC R).
    put32(&mut img, PH_OFF, 1); // PT_LOAD
    put32(&mut img, PH_OFF + 4, 5); // PF_R | PF_X
    put64(&mut img, PH_OFF + 8, 0);
    put64(&mut img, PH_OFF + 16, 0);
    put64(&mut img, PH_OFF + 24, 0);
    put64(&mut img, PH_OFF + 32, 4096);
    put64(&mut img, PH_OFF + 40, 4096);
    put64(&mut img, PH_OFF + 48, 4096);

    let p1 = PH_OFF + 56;
    put32(&mut img, p1, 2); // PT_DYNAMIC
    put32(&mut img, p1 + 4, 4); // PF_R
    put64(&mut img, p1 + 8, DYN_OFF as u64);
    put64(&mut img, p1 + 16, DYN_OFF as u64);
    put64(&mut img, p1 + 24, DYN_OFF as u64);
    put64(&mut img, p1 + 32, (dyns.len() * 16) as u64);
    put64(&mut img, p1 + 40, (dyns.len() * 16) as u64);
    put64(&mut img, p1 + 48, 8);

    img
}
