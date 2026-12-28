//! execve: ELF loading (static, PIE, PT_INTERP) and initial stack setup.
use crate::errno::*;
use crate::fs::{Kind, Node};
use crate::mm::vm::*;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PT_GNU_STACK: u32 = 0x6474_e551;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

const PIE_BASE: u64 = 0x5555_5555_4000;
/// personality(2) flag: no address-space randomization.
const ADDR_NO_RANDOMIZE: u32 = 0x0040000;
/// personality(2) flag: what can be read can be executed.
pub const READ_IMPLIES_EXEC: u32 = 0x0400000;
/// With ADDR_COMPAT_LAYOUT and MMAP_PAGE_ZERO: a program that gains
/// privileges doesn't keep them.
pub const PER_CLEAR_ON_SETID: u32 = READ_IMPLIES_EXEC | ADDR_NO_RANDOMIZE | 0x0200000 | 0x0100000;

#[derive(Clone, Copy)]
struct Phdr {
    ty: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

struct Elf {
    ty: u16,
    entry: u64,
    phoff: u64,
    phnum: u16,
    phdrs: Vec<Phdr>,
}

fn read_full(node: &Arc<dyn Node>, off: u64, len: usize) -> KResult<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let n = node.read_at(off, &mut buf, false)?;
    if n < len {
        return Err(ENOEXEC);
    }
    Ok(buf)
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn parse(node: &Arc<dyn Node>) -> KResult<Elf> {
    let h = read_full(node, 0, 64)?;
    // The class and the byte order aren't looked at, as on Linux.
    if &h[0..4] != b"\x7fELF" || u16_at(&h, 18) != 62 {
        return Err(ENOEXEC);
    }
    let ty = u16_at(&h, 16);
    let phoff = u64_at(&h, 32);
    let phentsize = u16_at(&h, 54) as usize;
    let phnum = u16_at(&h, 56);
    if phentsize != 56 || phnum == 0 || phnum as usize * 56 > 65536 {
        return Err(ENOEXEC);
    }
    let ph = read_full(node, phoff, phentsize * phnum as usize)?;
    let phdrs = (0..phnum as usize)
        .map(|i| {
            let o = i * 56;
            Phdr {
                ty: u32_at(&ph, o),
                flags: u32_at(&ph, o + 4),
                offset: u64_at(&ph, o + 8),
                vaddr: u64_at(&ph, o + 16),
                filesz: u64_at(&ph, o + 32),
                memsz: u64_at(&ph, o + 40),
                align: u64_at(&ph, o + 48),
            }
        })
        .collect();
    Ok(Elf {
        ty,
        entry: u64_at(&h, 24),
        phoff,
        phnum,
        phdrs,
    })
}

/// Whether the program's segments can all be in user memory, at `bias`.
fn check_segments(elf: &Elf, bias: u64) -> KResult<()> {
    for p in elf.phdrs.iter().filter(|p| p.ty == PT_LOAD) {
        let fits = |at: u64| at < STACK_TOP && p.memsz <= STACK_TOP - at;
        if p.filesz > p.memsz || !fits(p.vaddr) || !fits(bias.wrapping_add(p.vaddr)) {
            return Err(EINVAL);
        }
        let end = p.offset.checked_add(p.filesz);
        let apart = p.offset.wrapping_sub(p.vaddr) & (PAGE - 1) != 0;
        if p.filesz > 0 && (apart || end.is_none_or(|e| e > i64::MAX as u64)) {
            return Err(EINVAL);
        }
    }
    Ok(())
}

/// Map all PT_LOAD segments at `bias`. Returns the highest mapped address.
fn load_segments(
    m: &mut MmInner,
    node: &Arc<dyn Node>,
    elf: &Elf,
    bias: u64,
    name: &str,
) -> KResult<u64> {
    check_segments(elf, bias)?;
    let mut top = 0;
    for ph in elf.phdrs.iter().filter(|p| p.ty == PT_LOAD) {
        let mut prot = 0;
        if ph.flags & 4 != 0 {
            prot |= PROT_READ;
        }
        if ph.flags & 2 != 0 {
            prot |= PROT_WRITE;
        }
        if ph.flags & 1 != 0 {
            prot |= PROT_EXEC;
        }
        let start = bias + ph.vaddr;
        let map_start = page_down(start);
        let file_end = start + ph.filesz;
        let mem_end = start + ph.memsz;
        if ph.filesz > 0 {
            m.mmap(
                map_start,
                page_up(file_end) - map_start,
                prot,
                MAP_PRIVATE | MAP_FIXED,
                Some(node.clone()),
                page_down(ph.offset),
                name.to_string(),
            )?;
        }
        // Zero the tail of the last file page that belongs to bss.
        if ph.filesz > 0 && ph.memsz > ph.filesz && file_end & (PAGE - 1) != 0 {
            let len = page_up(file_end) - file_end;
            let was = prot;
            if was & PROT_WRITE == 0 {
                m.mprotect(page_down(file_end), page_up(file_end), was | PROT_WRITE)?;
            }
            m.prefault(file_end, len, true)?;
            let pa = crate::mm::paging::translate(m.root, file_end).ok_or(EFAULT)?;
            unsafe { core::ptr::write_bytes(crate::phys_to_virt(pa), 0, len as usize) };
            if was & PROT_WRITE == 0 {
                m.mprotect(page_down(file_end), page_up(file_end), was)?;
            }
        }
        let bss_start = if ph.filesz > 0 {
            page_up(file_end)
        } else {
            map_start
        };
        if page_up(mem_end) > bss_start {
            m.mmap(
                bss_start,
                page_up(mem_end) - bss_start,
                prot,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                None,
                0,
                String::new(),
            )?;
        }
        top = top.max(page_up(mem_end));
    }
    Ok(top)
}

/// The pages from its lowest segment to the end of its highest; (0, 0) with none.
fn load_bias_span(elf: &Elf) -> (u64, u64) {
    let lo = elf
        .phdrs
        .iter()
        .filter(|p| p.ty == PT_LOAD)
        .map(|p| page_down(p.vaddr))
        .min()
        .unwrap_or(0);
    let hi = elf
        .phdrs
        .iter()
        .filter(|p| p.ty == PT_LOAD)
        .map(|p| page_up(p.vaddr.saturating_add(p.memsz).min(STACK_TOP)))
        .max()
        .unwrap_or(0);
    (lo, hi)
}

struct Interp {
    node: Arc<dyn Node>,
    path: String,
    elf: Elf,
}

/// The interpreter `elf` names, opened and its headers read.
fn open_interp(node: &Arc<dyn Node>, elf: &Elf) -> KResult<Option<Interp>> {
    let Some(ip) = elf.phdrs.iter().find(|p| p.ty == PT_INTERP) else {
        return Ok(None);
    };
    if !(2..=4096).contains(&ip.filesz) {
        return Err(ENOEXEC);
    }
    if ip
        .offset
        .checked_add(ip.filesz)
        .is_none_or(|e| e > i64::MAX as u64)
    {
        return Err(EINVAL);
    }
    let short = |e| if e == ENOEXEC { EIO } else { e };
    let raw = read_full(node, ip.offset, ip.filesz as usize).map_err(short)?;
    if raw.last() != Some(&0) {
        return Err(ENOEXEC);
    }
    let name = raw.split(|&b| b == 0).next().unwrap_or(&[]);
    let path = core::str::from_utf8(name).map_err(|_| ENOEXEC)?.to_string();
    let fsx = crate::task::current().fs().lock().clone();
    let r = crate::fs::path::resolve(&fsx.root, &fsx.cwd, &path, true)?;
    crate::fs::perm::may_exec(&*r.node, r.mnt.get())?;
    crate::fs::touch_atime(&*r.node, || r.mnt.get());
    let elf = parse(&r.node).map_err(|e| if e == ENOEXEC { ELIBBAD } else { e })?;
    let node = r.node;
    Ok(Some(Interp { node, path, elf }))
}

pub struct Image {
    pub mm: Arc<Mm>,
    pub entry: u64,
    pub sp: u64,
    /// AT_EXECFD's value: its stack address and its auxv index, for exec to
    /// fill in once it has the descriptor.
    pub execfd_at: Option<(u64, usize)>,
    /// Its ELF interpreter.
    pub interp: Option<Arc<dyn Node>>,
}

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_PLATFORM: u64 = 15;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_EXECFD: u64 = 2;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_HWCAP2: u64 = 26;
const AT_RSEQ_FEATURE_SIZE: u64 = 27;
const AT_RSEQ_ALIGN: u64 = 28;
const AT_EXECFN: u64 = 31;
const AT_SYSINFO_EHDR: u64 = 33;
const AT_MINSIGSTKSZ: u64 = 51;

fn cpuid_edx1() -> u64 {
    let edx: u32;
    unsafe {
        core::arch::asm!("push rbx", "cpuid", "pop rbx", inout("eax") 1u32 => _, out("ecx") _, out("edx") edx);
    }
    edx as u64
}

/// Build a new address space for `node` (already resolved; `path` for AT_EXECFN;
/// proposed credentials are private until the old threads have exited).
/// `begun` tells whether an error came past the point of no return, where Linux
/// can only kill the process.
pub fn load(
    node: &Arc<dyn Node>,
    path: &str,
    argv: &[Vec<u8>],
    envp: &[Vec<u8>],
    cred: &crate::task::cred::Cred,
    secure: bool,
    execfd: bool,
    personality: u32,
    begun: &mut bool,
) -> KResult<Image> {
    if node.kind() != Kind::File {
        return Err(EACCES);
    }
    let elf = parse(node)?;
    if elf.ty != ET_EXEC && elf.ty != ET_DYN {
        return Err(ENOEXEC);
    }
    let interp = open_interp(node, &elf)?;
    let mm = Mm::new()?;
    *begun = true;
    let mut m = mm.inner.lock();
    // setup_new_exec: the mmap area ends below the stack's rlimit.
    let stack_rlimit = crate::task::current().process.rlimits.lock()[3].0;
    // PF_RANDOMIZE: randomize_va_space on and no ADDR_NO_RANDOMIZE.
    let rva = crate::mm::vm::RANDOMIZE_VA_SPACE.load(core::sync::atomic::Ordering::Relaxed) as i32;
    let random = rva != 0 && personality & ADDR_NO_RANDOMIZE == 0;
    let rnd_if = |r: u64| if random { r } else { 0 };
    m.layout.mmap_base =
        crate::mm::vm::mmap_base(stack_rlimit, random, rnd_if(crate::mm::vm::mmap_rnd()));
    // randomize_stack_top.
    let stack_top =
        STACK_TOP - rnd_if(crate::dev::random_u64() << 12 & crate::mm::vm::STACK_RND_MAX);
    // load_elf_binary: an ET_DYN with an interpreter (or segments aligned
    // above a page) goes at ELF_ET_DYN_BASE; one without (a static PIE,
    // ld.so run directly) where mmap would put it.
    let has_interp = elf.phdrs.iter().any(|p| p.ty == PT_INTERP);
    let align = elf
        .phdrs
        .iter()
        .filter(|p| p.ty == PT_LOAD && p.align.is_power_of_two())
        .map(|p| p.align)
        .max()
        .unwrap_or(PAGE)
        .max(PAGE);
    let static_pie = elf.ty == ET_DYN && !has_interp && align <= PAGE;
    let bias = if elf.ty != ET_DYN {
        0
    } else if static_pie {
        let (lo, hi) = load_bias_span(&elf);
        let gap = m.find_gap(hi.saturating_sub(lo)).ok_or(ENOMEM)?;
        gap.wrapping_sub(lo)
    } else {
        // Where its first segment goes.
        let first = elf.phdrs.iter().find(|p| p.ty == PT_LOAD);
        let at = (PIE_BASE + rnd_if(crate::mm::vm::mmap_rnd())) & !(align - 1);
        at.wrapping_sub(first.map_or(0, |p| page_down(p.vaddr)))
    };
    let denies = crate::syscall::prctl::mdwe_inherited();
    // One with nothing from the file is made as the heap is, which isn't asked.
    let both = |e: &Elf| {
        let mut all = e.phdrs.iter();
        all.any(|p| p.ty == PT_LOAD && p.flags & 3 == 3 && p.filesz > 0)
    };
    if denies && both(&elf) {
        return Err(EACCES);
    }
    let top = load_segments(&mut m, node, &elf, bias, path)?;
    m.set_live_node(node, &crate::fs::live::LivePath::new(path.into()));
    {
        let (mut sc, mut ec, mut sd, mut ed) = (u64::MAX, 0, 0, 0);
        for p in elf.phdrs.iter().filter(|p| p.ty == PT_LOAD) {
            let exec = p.flags & 1 != 0;
            if exec {
                sc = sc.min(p.vaddr);
                ec = ec.max(p.vaddr + p.filesz);
            }
            sd = sd.max(p.vaddr);
            ed = ed.max(p.vaddr + p.filesz);
        }
        m.layout = crate::mm::vm::Layout {
            start_code: sc.wrapping_add(bias),
            end_code: ec + bias,
            start_data: sd + bias,
            end_data: ed + bias,
            start_stack: 0,
            mmap_base: m.layout.mmap_base,
        };
    }
    // A static PIE's brk starts a page above ELF_ET_DYN_BASE.
    let top = if static_pie { PIE_BASE + PAGE } else { top };
    // arch_randomize_brk: a page's gap, then up to 1 GiB higher.
    let top = if random && rva > 1 {
        let start = page_up(top) + if static_pie { 0 } else { PAGE };
        start + (crate::dev::random_u64() % ((1 << 30) / PAGE)) * PAGE
    } else {
        top
    };
    m.brk_start = top;
    m.brk = top;
    m.exe = Some(path.to_string());
    let (lo, _) = load_bias_span(&elf);
    let phdr = elf
        .phdrs
        .iter()
        .find(|p| p.ty == PT_PHDR)
        .map(|p| bias + p.vaddr)
        .unwrap_or(bias + lo + elf.phoff);
    let mut entry = bias.wrapping_add(elf.entry);
    let mut interp_base = 0;
    if let Some(ip) = &interp {
        let ielf = &ip.elf;
        if ielf.ty != ET_EXEC && ielf.ty != ET_DYN || denies && both(ielf) {
            return Err(ENOEXEC);
        }
        let (ilo, ihi) = load_bias_span(ielf);
        if ielf.ty == ET_DYN {
            let gap = m.find_gap(ihi.saturating_sub(ilo)).ok_or(ENOMEM)?;
            interp_base = gap.wrapping_sub(ilo);
        }
        load_segments(&mut m, &ip.node, ielf, interp_base, &ip.path)?;
        let path = crate::fs::live::LivePath::new(ip.path.clone());
        m.set_live_node(&ip.node, &path);
        entry = interp_base.wrapping_add(ielf.entry);
    }
    if entry >= STACK_TOP {
        return Err(EINVAL);
    }
    let interp = interp.map(|i| i.node);
    // map_vdso: [vvar] (4 pages), [vvar_vclock] (2), then the 2-page
    // [vdso] holding the linux-vdso.so.1 image, top-down after the
    // interpreter.
    let vvar = m.find_gap(8 * PAGE).ok_or(ENOMEM)?;
    let vdso = vvar + 6 * PAGE;
    for (at, len, prot, name) in [
        (vvar, 4 * PAGE, PROT_READ, "[vvar]"),
        (vvar + 4 * PAGE, 2 * PAGE, PROT_READ, "[vvar_vclock]"),
        (vdso, 2 * PAGE, PROT_READ | PROT_EXEC, "[vdso]"),
    ] {
        m.mmap(
            at,
            len,
            prot,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            None,
            0,
            name.into(),
        )?;
    }
    m.install_page(vdso, &crate::vdso::image())?;
    m.map_frame(vvar, crate::vdso::vvar_frame())?;
    {
        // The namespace execve is about to enter.
        let t = crate::ns::current_time_children();
        let (mono, boot) = (
            t.monotonic.load(core::sync::atomic::Ordering::Relaxed),
            t.boottime.load(core::sync::atomic::Ordering::Relaxed),
        );
        crate::vdso::set_timens(&mut m, mono, boot);
    }
    // Stack: executable if the program says so.
    let exec = (elf.phdrs.iter().rfind(|p| p.ty == PT_GNU_STACK)).is_some_and(|p| p.flags & 1 != 0);
    m.mmap(
        stack_top - STACK_SIZE,
        STACK_SIZE,
        PROT_READ | PROT_WRITE | if exec { PROT_EXEC } else { 0 },
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_GROWSDOWN,
        None,
        0,
        "[stack]".into(),
    )?;
    // Build the initial stack image in a buffer, then copy it.
    let mut strings: Vec<u8> = Vec::new();
    let mut add_str = |s: &[u8]| -> u64 {
        let off = strings.len() as u64;
        strings.extend_from_slice(s);
        strings.push(0);
        off
    };
    let execfn_off = add_str(path.as_bytes());
    let argv_offs: Vec<u64> = argv.iter().map(|a| add_str(a)).collect();
    let envp_offs: Vec<u64> = envp.iter().map(|e| add_str(e)).collect();
    let plat_off = add_str(b"x86_64");
    let mut rnd = [0u8; 16];
    crate::dev::fill_random(&mut rnd);
    let rand_off = strings.len() as u64;
    strings.extend_from_slice(&rnd);
    // arch_align_stack: up to 8 KiB lower when randomizing.
    let str_base =
        (stack_top - 16 - strings.len() as u64 - rnd_if(crate::dev::random_u64() % 8192)) & !15;
    // In Linux's order (create_elf_tables, with x86's ARCH_DLINFO first).
    let auxv: Vec<(u64, u64)> = vec![
        (AT_SYSINFO_EHDR, vdso),
        (AT_MINSIGSTKSZ, crate::task::signal::frame_max()),
        (AT_HWCAP, cpuid_edx1()),
        (AT_PAGESZ, PAGE),
        (AT_CLKTCK, 100),
        (AT_PHDR, phdr),
        (AT_PHENT, 56),
        (AT_PHNUM, elf.phnum as u64),
        (AT_BASE, interp_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, bias + elf.entry),
        (AT_UID, crate::userns::munge(cred.uid, false) as u64),
        (AT_EUID, crate::userns::munge(cred.euid, false) as u64),
        (AT_GID, crate::userns::munge(cred.gid, true) as u64),
        (AT_EGID, crate::userns::munge(cred.egid, true) as u64),
        (AT_SECURE, secure as u64),
        (AT_RANDOM, str_base + rand_off),
        // HWCAP2_FSGSBASE.
        (AT_HWCAP2, if crate::arch::fsgsbase() { 2 } else { 0 }),
        (AT_EXECFN, str_base + execfn_off),
        (AT_PLATFORM, str_base + plat_off),
        (AT_EXECFD, 0),
        (AT_RSEQ_FEATURE_SIZE, 28),
        (AT_RSEQ_ALIGN, 32),
        (AT_NULL, 0),
    ];
    let auxv: Vec<(u64, u64)> = auxv
        .into_iter()
        .filter(|&(k, _)| k != AT_EXECFD || execfd)
        .collect();
    let words = 1 + argv.len() + 1 + envp.len() + 1 + auxv.len() * 2;
    let sp = (str_base - words as u64 * 8) & !15;
    let execfd_at = auxv.iter().position(|&(k, _)| k == AT_EXECFD).map(|i| {
        let words = 1 + argv.len() + 1 + envp.len() + 1 + 2 * i + 1;
        (sp + words as u64 * 8, i)
    });
    let mut w: Vec<u64> = Vec::with_capacity(words);
    w.push(argv.len() as u64);
    w.extend(argv_offs.iter().map(|o| str_base + o));
    w.push(0);
    w.extend(envp_offs.iter().map(|o| str_base + o));
    w.push(0);
    for &(k, v) in &auxv {
        w.push(k);
        w.push(v);
    }
    m.auxv = auxv
        .iter()
        .flat_map(|&(k, v)| k.to_le_bytes().into_iter().chain(v.to_le_bytes()))
        .collect();
    // Linux keeps AT_VECTOR_SIZE words.
    m.auxv.resize(crate::syscall::prctl::SAVED_AUXV, 0);
    m.layout.start_stack = sp;
    m.arg_start = str_base + argv_offs.first().copied().unwrap_or(0);
    m.arg_end = str_base + envp_offs.first().copied().unwrap_or(plat_off);
    m.env_start = m.arg_end;
    m.env_end = str_base + plat_off;
    let total = (stack_top - sp) as usize;
    // The exec argument budget excludes auxv, alignment and random gaps.
    // Check only that the completed stack fits the reserved mapping here.
    if total > STACK_SIZE as usize {
        *begun = false; // counted before that on Linux
        return Err(E2BIG);
    }
    // As Linux's setup_arg_pages: the stack starts as the pages the
    // execfn, argument and environment strings take (below an 8-byte end
    // marker) plus 128 KiB, and grows on faults below
    // (MmInner::grow_stack). The random offset, platform string and auxv
    // come later (create_elf_tables), within that margin.
    let args_low = page_down(stack_top - 8 - plat_off);
    m.set_start(
        stack_top - STACK_SIZE,
        args_low
            .saturating_sub(128 << 10)
            .min(page_down(sp))
            .max(stack_top - STACK_SIZE),
    );
    m.prefault(sp, total as u64, true)?;
    let root = m.root;
    let copy_out = |addr: u64, data: &[u8]| -> KResult<()> {
        let mut done = 0;
        while done < data.len() {
            let a = addr + done as u64;
            let pa = crate::mm::paging::translate(root, a).ok_or(EFAULT)?;
            let n = ((PAGE - (a & (PAGE - 1))) as usize).min(data.len() - done);
            unsafe {
                core::ptr::copy_nonoverlapping(data[done..].as_ptr(), crate::phys_to_virt(pa), n)
            };
            done += n;
        }
        Ok(())
    };
    copy_out(str_base, &strings)?;
    let wb: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
    copy_out(sp, &wb)?;
    drop(m);
    Ok(Image {
        mm,
        entry,
        sp,
        execfd_at,
        interp,
    })
}

/// What resolve_script found.
pub struct Script {
    /// The program to load and the path it was named by.
    pub node: Arc<dyn Node>,
    pub path: String,
    pub argv: Vec<Vec<u8>>,
    /// For an interpreter, its canonical path (/proc/self/exe; None: the
    /// file itself).
    pub exe: Option<String>,
    /// A binfmt_misc F entry's interpreter: its name since registration.
    pub exe_live: Option<Arc<crate::fs::live::LivePath>>,
    /// A binfmt_misc O entry's binary and its path, for AT_EXECFD.
    pub execfd: Option<(Arc<dyn Node>, String)>,
    /// A C entry's binary and its mount's flags: the set-ID credentials come from it.
    pub creds: Option<(Arc<dyn Node>, u64)>,
    /// The flags of the program's mount.
    pub mnt: u64,
}

/// Resolve binfmt_misc entries and `#!` interpreters (Linux's
/// search_binary_handler order: binfmt_misc, script, ELF). `canon`: the
/// file's own canonical path.
pub fn resolve_script(
    mut node: Arc<dyn Node>,
    mut path: String,
    canon: String,
    mut mnt: u64,
    mut argv: Vec<Vec<u8>>,
) -> KResult<Script> {
    let mut exe = None;
    let mut exe_live = None;
    let mut execfd: Option<(Arc<dyn Node>, String)> = None;
    let mut creds = None;
    let mut cur = canon;
    // exec_binprm: depths 0 to 5 may rewrite (opening the next
    // interpreter), and a sixth rewrite is ELOOP.
    for _ in 0..6 {
        let mut head = [0u8; crate::fs::binfmt_misc::BUF];
        let n = node.read_at(0, &mut head, false)?;
        crate::fs::touch_atime(&*node, || mnt);
        let misc = crate::fs::binfmt_misc::find(&head, &path);
        if misc.is_none() && (n < 2 || &head[..2] != b"#!") {
            return Ok(Script {
                node,
                path,
                argv,
                exe,
                exe_live,
                execfd,
                creds,
                mnt,
            });
        }
        // After an O entry, the interpreter must be the program itself
        // (exec_binprm, once the next interpreter is open).
        let after_open = execfd.is_some();
        let interp: String;
        let mut fixed = None;
        if let Some(h) = misc {
            // load_misc_binary: argv[0] dropped unless P, then the file's
            // path and the interpreter.
            let rest = if h.preserve_argv0 { 0 } else { 1 };
            let mut nargv = vec![h.interp.as_bytes().to_vec(), path.into_bytes()];
            nargv.extend(argv.into_iter().skip(rest));
            argv = nargv;
            if h.open_binary {
                execfd = Some((node.clone(), cur.clone()));
            }
            if h.credentials {
                creds = Some((node.clone(), mnt));
            }
            fixed = h.file;
            interp = h.interp;
        } else {
            let line_end = head[..n].iter().position(|&b| b == b'\n').unwrap_or(n);
            let line = core::str::from_utf8(&head[2..line_end])
                .map_err(|_| ENOEXEC)?
                .trim();
            let (i, arg) = match line.find([' ', '\t']) {
                Some(i) => (&line[..i], Some(line[i..].trim())),
                None => (line, None),
            };
            if i.is_empty() {
                return Err(ENOEXEC);
            }
            let mut nargv = vec![i.as_bytes().to_vec()];
            if let Some(a) = arg.filter(|a| !a.is_empty()) {
                nargv.push(a.as_bytes().to_vec());
            }
            nargv.push(path.into_bytes());
            nargv.extend(argv.into_iter().skip(1));
            argv = nargv;
            interp = i.to_string();
        }
        exe_live = None;
        let (inode, ipath, imnt) = match fixed {
            // F: the interpreter opened at registration.
            Some((n, live)) => {
                let p = live.get();
                let f = live.mnt().get();
                exe_live = Some(live);
                (n, p, f)
            }
            None => {
                let t = crate::task::current();
                let fsx = t.fs().lock().clone();
                let r = crate::fs::path::resolve(&fsx.root, &fsx.cwd, &interp, true)?;
                (r.node, r.path, r.mnt.get())
            }
        };
        node = inode;
        mnt = imnt;
        crate::fs::perm::may_exec(&*node, mnt)?;
        crate::landlock::check_path(
            &ipath,
            Some(&node),
            crate::landlock::FS_EXECUTE | crate::landlock::FS_READ_FILE,
        )?;
        if after_open {
            return Err(ENOEXEC);
        }
        exe = Some(ipath.clone());
        cur = ipath;
        path = interp;
    }
    Err(ELOOP)
}
