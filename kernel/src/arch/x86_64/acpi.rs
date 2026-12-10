//! Minimal ACPI: the MADT's list of processors (local APIC ids).
use crate::phys_to_virt;
use alloc::vec::Vec;

unsafe fn rd<T: Copy>(pa: u64) -> T {
    unsafe { core::ptr::read_unaligned(phys_to_virt(pa) as *const T) }
}

fn sig(pa: u64) -> [u8; 4] {
    unsafe { rd(pa) }
}

/// APIC ids of the enabled processors, from the MADT reachable from the
/// RSDP at `rsdp` (physical). Empty if there is none.
pub fn cpu_apic_ids(rsdp: u64) -> Vec<u32> {
    let mut ids = Vec::new();
    if rsdp == 0 || unsafe { rd::<[u8; 8]>(rsdp) } != *b"RSD PTR " {
        return ids;
    }
    let rev: u8 = unsafe { rd(rsdp + 15) };
    let (root, entry) = if rev >= 2 && unsafe { rd::<u64>(rsdp + 24) } != 0 {
        (unsafe { rd::<u64>(rsdp + 24) }, 8)
    } else {
        (unsafe { rd::<u32>(rsdp + 16) } as u64, 4)
    };
    let len: u32 = unsafe { rd(root + 4) };
    let n = (len as u64).saturating_sub(36) / entry;
    for i in 0..n {
        let t = if entry == 8 {
            unsafe { rd::<u64>(root + 36 + i * 8) }
        } else {
            unsafe { rd::<u32>(root + 36 + i * 4) as u64 }
        };
        if sig(t) != *b"APIC" {
            continue;
        }
        let tlen: u32 = unsafe { rd(t + 4) };
        let mut p = t + 44;
        while p + 2 <= t + tlen as u64 {
            let ty: u8 = unsafe { rd(p) };
            let l: u8 = unsafe { rd(p + 1) };
            if l < 2 {
                break;
            }
            match ty {
                // Processor local APIC: uid, apic id, flags (enabled | online-capable).
                0 => {
                    let id: u8 = unsafe { rd(p + 3) };
                    let fl: u32 = unsafe { rd(p + 4) };
                    if fl & 1 != 0 {
                        ids.push(id as u32);
                    }
                }
                // Processor local x2APIC.
                9 => {
                    let id: u32 = unsafe { rd(p + 4) };
                    let fl: u32 = unsafe { rd(p + 8) };
                    if fl & 1 != 0 && !ids.contains(&id) {
                        ids.push(id);
                    }
                }
                _ => {}
            }
            p += l as u64;
        }
    }
    ids
}
