//! Minimal x86-64 vDSO ELF shared object (`linux-vdso.so.1`) mapped at
//! `VDSO_ADDR` and advertised via `AT_SYSINFO_EHDR`.
//!
//! Exports `__vdso_clock_gettime`, `__vdso_gettimeofday`, `__vdso_time`,
//! `__vdso_getcpu`, `__vdso_clock_getres` (and their weak aliases) under
//! version `LINUX_2.6`. Each entry executes the corresponding Linux syscall
//! so time namespaces, seccomp and ptrace automatically apply.
use alloc::vec::Vec;

/// User virtual address of the 4 KiB `[vdso]` mapping (between MMAP_TOP and stack).
pub const VDSO_ADDR: u64 = 0x7fff_fe00_0000;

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
    const TEXT_OFF: usize = 0x800;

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

    // 5 vDSO functions: (global name, weak alias, x86_64 syscall nr).
    const FUNCS: [(&[u8], &[u8], u32); 5] = [
        (b"__vdso_clock_gettime", b"clock_gettime", 228),
        (b"__vdso_gettimeofday", b"gettimeofday", 96),
        (b"__vdso_time", b"time", 201),
        (b"__vdso_getcpu", b"getcpu", 309),
        (b"__vdso_clock_getres", b"clock_getres", 229),
    ];

    // Symbol table entries: (name_off, name_bytes, info, shndx, value, size).
    let mut syms: Vec<(u32, &[u8], u8, u16, u64, u64)> = Vec::new();
    // 0: STN_UNDEF
    syms.push((0, b"", 0, 0, 0, 0));
    // 1: LINUX_2.6 version symbol (SHN_ABS, STB_GLOBAL | STT_OBJECT)
    syms.push((ver_off, b"LINUX_2.6", (1 << 4) | 1, 0xfff1, 0, 0));

    for (i, &(gname, wname, nr)) in FUNCS.iter().enumerate() {
        let fn_off = TEXT_OFF + i * 16;
        // mov eax, <nr>; syscall; ret
        img[fn_off] = 0xb8;
        put32(&mut img, fn_off + 1, nr);
        img[fn_off + 5] = 0x0f;
        img[fn_off + 6] = 0x05;
        img[fn_off + 7] = 0xc3;

        let goff = add_str(gname);
        let woff = add_str(wname);
        // STB_GLOBAL (1) | STT_FUNC (2)
        syms.push((goff, gname, (1 << 4) | 2, 1, fn_off as u64, 8));
        // STB_WEAK (2) | STT_FUNC (2)
        syms.push((woff, wname, (2 << 4) | 2, 1, fn_off as u64, 8));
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
