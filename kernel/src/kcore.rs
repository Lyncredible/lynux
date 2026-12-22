//! /proc/kcore: the kernel's memory as an ELF core file (Linux's
//! fs/proc/kcore.c). A note segment (PRSTATUS, PRPSINFO, TASKSTRUCT,
//! VMCOREINFO), then a PT_LOAD for the kernel image and for each RAM
//! range in the direct map. A segment's file offset is its address less
//! the direct map's base, plus the header's page-rounded size; reads
//! outside every segment give zeros.
use alloc::vec::Vec;

const PAGE: u64 = 4096;
/// Linux's kc_vaddr_to_offset base (PAGE_OFFSET's lowest value).
const BASE: u64 = 0xffff_8000_0000_0000;

unsafe extern "C" {
    static __text_start: u8;
    static __kernel_end: u8;
}

/// A loadable segment: (virtual address, physical address, size).
type Seg = (u64, u64, u64);

fn segments() -> Vec<Seg> {
    let text = unsafe { &__text_start as *const u8 as u64 };
    let end = unsafe { &__kernel_end as *const u8 as u64 };
    let mut v = alloc::vec![(text, text - crate::KERNEL_VMA, end - text)];
    let top = crate::mm::frame::max_pfn() as u64 * PAGE;
    for (s, e, t) in crate::mm::frame::e820() {
        let (s, e) = (s.next_multiple_of(PAGE), (e + 1).min(top) & !(PAGE - 1));
        if t == 1 && s < e {
            v.push((crate::HHDM + s, s, e - s));
        }
    }
    v
}

fn note(out: &mut Vec<u8>, name: &str, ty: u32, desc: &[u8]) {
    let n = name.len() + 1;
    out.extend_from_slice(&(n as u32).to_le_bytes());
    out.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.resize(out.len() + 1, 0);
    out.resize(out.len().next_multiple_of(4), 0);
    out.extend_from_slice(desc);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn notes() -> Vec<u8> {
    let mut v = Vec::new();
    // struct elf_prstatus: zeros (no task's registers).
    note(&mut v, "CORE", 1, &[0; 336]);
    // struct elf_prpsinfo: pr_fname at 40, pr_psargs at 56.
    let mut ps = [0u8; 136];
    ps[40..47].copy_from_slice(b"vmlinux");
    ps[56..61].copy_from_slice(b"lynux");
    note(&mut v, "CORE", 3, &ps);
    // NT_TASKSTRUCT: Linux copies the reader's task_struct; Lynux's
    // tasks have no such layout.
    note(&mut v, "CORE", 4, &[]);
    let text = unsafe { &__text_start as *const u8 as u64 };
    let info = alloc::format!(
        "OSRELEASE=6.8.0-lynux\nPAGESIZE={PAGE}\nSYMBOL(_stext)={text:x}\nKERNELOFFSET=0\n"
    );
    note(&mut v, "VMCOREINFO", 0, info.as_bytes());
    v
}

/// The ELF header, program headers and notes, padded to the data offset.
fn header() -> (Vec<u8>, Vec<Seg>, u64) {
    let segs = segments();
    let notes = notes();
    let phnum = 1 + segs.len() as u64;
    let note_off = 64 + phnum * 56;
    let data_off = (note_off + notes.len() as u64).next_multiple_of(PAGE);
    let mut h = Vec::with_capacity(data_off as usize);
    h.extend_from_slice(b"\x7fELF\x02\x01\x01\x00");
    h.resize(16, 0);
    h.extend_from_slice(&4u16.to_le_bytes()); // ET_CORE
    h.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    h.extend_from_slice(&1u32.to_le_bytes());
    h.extend_from_slice(&0u64.to_le_bytes()); // entry
    h.extend_from_slice(&64u64.to_le_bytes()); // phoff
    h.extend_from_slice(&0u64.to_le_bytes()); // shoff
    h.extend_from_slice(&0u32.to_le_bytes());
    for v in [64u16, 56, phnum as u16, 0, 0, 0] {
        h.extend_from_slice(&v.to_le_bytes());
    }
    let ph = |h: &mut Vec<u8>, ty: u32, fl: u32, off: u64, va: u64, pa: u64, sz: u64, al: u64| {
        h.extend_from_slice(&ty.to_le_bytes());
        h.extend_from_slice(&fl.to_le_bytes());
        for v in [off, va, pa, sz, sz, al] {
            h.extend_from_slice(&v.to_le_bytes());
        }
    };
    // PT_NOTE: memsz 0, as Linux's.
    h.extend_from_slice(&4u32.to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes());
    for v in [note_off, 0, 0, notes.len() as u64, 0, 0] {
        h.extend_from_slice(&v.to_le_bytes());
    }
    for &(va, pa, sz) in &segs {
        ph(&mut h, 1, 7, va - BASE + data_off, va, pa, sz, PAGE);
    }
    h.extend_from_slice(&notes);
    h.resize(data_off as usize, 0);
    (h, segs, data_off)
}

/// st_size: the end of the furthest segment.
pub fn size() -> u64 {
    let (_, segs, data_off) = header();
    segs.iter()
        .map(|&(va, _, sz)| va + sz - BASE + data_off)
        .max()
        .unwrap_or(data_off)
}

/// Copy `n` bytes of live kernel memory at `src` to `dst`. They may
/// overlap: `dst` is a kernel buffer, and the heap is in the direct map
/// kcore exposes. So it goes byte by byte, with volatile accesses, in the
/// direction memmove takes (overlapping bytes are read before they are
/// written). Memory other CPUs change meanwhile reads as whatever bytes
/// were there at each moment: a snapshot, as Linux's kcore gives.
///
/// # Safety
/// Both ranges must be mapped; `dst` writable and not otherwise borrowed.
pub unsafe fn copy_live(src: *const u8, dst: *mut u8, n: usize) {
    unsafe {
        if (dst as usize) <= (src as usize) {
            for i in 0..n {
                dst.add(i).write_volatile(src.add(i).read_volatile());
            }
        } else {
            for i in (0..n).rev() {
                dst.add(i).write_volatile(src.add(i).read_volatile());
            }
        }
    }
}

pub fn read(off: u64, buf: &mut [u8]) -> usize {
    let (h, segs, data_off) = header();
    let len = buf.len();
    // Written only through this pointer: the memory read may be `buf`.
    let dst = buf.as_mut_ptr();
    let mut done = 0;
    while done < len {
        let o = off + done as u64;
        let left = len - done;
        let d = unsafe { dst.add(done) };
        if o < data_off {
            let n = left.min((data_off - o) as usize);
            unsafe { core::ptr::copy_nonoverlapping(h.as_ptr().add(o as usize), d, n) };
            done += n;
            continue;
        }
        let va = (o - data_off).wrapping_add(BASE);
        let seg = segs.iter().find(|&&(s, _, sz)| s <= va && va < s + sz);
        // Up to the page's end, so each copy stays in one segment page.
        let n = left.min((PAGE - va % PAGE) as usize);
        match seg {
            Some(_) => unsafe { copy_live(va as *const u8, d, n) },
            None => unsafe { core::ptr::write_bytes(d, 0, n) },
        }
        done += n;
    }
    done
}

/// Self test (`test=kcore`): reads whose source overlaps the destination
/// buffer, both ways, give the bytes as they were (memmove's result).
pub fn ktest() {
    let mut v: Vec<u8> = (0..8192u32).map(|i| (i * 7 + 3) as u8).collect();
    let orig = v.clone();
    let (_, _, data_off) = header();
    // The file offset of a direct-map address.
    let off = |p: *const u8| p as u64 - BASE + data_off;
    // Source 100 bytes past the destination: a forward overlap.
    let src = unsafe { v.as_ptr().add(100) };
    let o = off(src);
    let n = read(o, &mut v[..4000]);
    assert_eq!(n, 4000);
    assert_eq!(&v[..4000], &orig[100..4100], "forward overlap");
    // Source 100 bytes before the destination: a backward overlap.
    v.copy_from_slice(&orig);
    let o = off(v.as_ptr());
    let n = read(o, &mut v[100..4100]);
    assert_eq!(n, 4000);
    assert_eq!(&v[100..4100], &orig[..4000], "backward overlap");
    crate::kprintln!("kcore overlap ok");
}
