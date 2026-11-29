//! In-kernel self tests, selected with `test=NAME` on the command line.
use crate::mm::{frame, paging};
use crate::{kprintln, qemu};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

pub fn run(name: &str) -> ! {
    match name {
        "boot" => {}
        "mm" => mm(),
        "irq" => irq(),
        _ => {
            kprintln!("unknown test {}", name);
            qemu::exit(qemu::EXIT_FAILURE);
        }
    }
    kprintln!("TEST PASS {}", name);
    qemu::exit(qemu::EXIT_SUCCESS)
}

fn mm() {
    let (free0, _) = frame::stats();
    {
        let mut v: Vec<u64> = (0..100_000).collect();
        v.retain(|x| x % 3 == 0);
        assert_eq!(
            v.iter().sum::<u64>(),
            (0..100_000u64).filter(|x| x % 3 == 0).sum()
        );
        let mut m = BTreeMap::new();
        for i in 0..10_000u32 {
            m.insert(i.wrapping_mul(2654435761), i);
        }
        assert_eq!(m.len(), 10_000);
        let big = alloc::vec![7u8; 8 << 20];
        assert_eq!(big[(8 << 20) - 1], 7);
        // Over-aligned layouts must honor their alignment.
        for align in [8192usize, 1 << 16, 1 << 21] {
            let l = core::alloc::Layout::from_size_align(100, align).unwrap();
            let p = unsafe { alloc::alloc::alloc(l) };
            assert!(
                !p.is_null() && (p as usize).is_multiple_of(align),
                "misaligned {:p} for {}",
                p,
                align
            );
            unsafe { alloc::alloc::dealloc(p, l) };
        }
    }
    // Page mapping in a fresh address space.
    let root = paging::new_root().unwrap();
    let f = frame::alloc().unwrap();
    unsafe { *(crate::phys_to_virt(f) as *mut u64) = 0xdead_beef };
    assert!(paging::map(root, 0x40_0000, f, paging::W | paging::U));
    assert_eq!(paging::translate(root, 0x40_0123), Some(f + 0x123));
    let old = paging::read_cr3();
    paging::write_cr3(root);
    let val = unsafe { *(0x40_0000 as *const u64) };
    paging::write_cr3(old);
    assert_eq!(val, 0xdead_beef);
    paging::unmap(root, 0x40_0000);
    frame::decref(f);
    paging::free_root(root);
    let (free1, _) = frame::stats();
    kprintln!("frames free before={} after={}", free0, free1);
    // Heap keeps its small-object pages; large ones must be returned.
    assert!(free0 - free1 < 512, "leaked {} frames", free0 - free1);
}

fn irq() {
    use crate::arch::time;
    use core::sync::atomic::Ordering;
    let t0 = time::TICKS.load(Ordering::Relaxed);
    let n0 = time::monotonic_ns();
    while time::TICKS.load(Ordering::Relaxed) < t0 + 100 {
        unsafe { core::arch::asm!("hlt") };
    }
    let dt = time::monotonic_ns() - n0;
    kprintln!(
        "100 ticks = {} us, tsc {} MHz",
        dt / 1000,
        time::tsc_hz() / 1_000_000
    );
    assert!((80_000_000..200_000_000).contains(&dt), "tick/tsc mismatch");
    let secs = time::realtime_ns() / 1_000_000_000;
    kprintln!("realtime {} s since epoch", secs);
    assert!(secs > 1_700_000_000, "RTC looks wrong");
    unsafe { core::arch::asm!("int3") };
    // RTC decoding: 2026-01-02, BCD, 12-hour mode (status B = 0).
    let day = time::days_from_civil(2026, 1, 2) as u64 * 86400;
    let midnight = time::rtc_to_epoch([0x00, 0x05, 0x12, 0x02, 0x01, 0x26], 0);
    assert_eq!(midnight, day + 5 * 60, "12:05 AM");
    let noon = time::rtc_to_epoch([0x00, 0x05, 0x92, 0x02, 0x01, 0x26], 0);
    assert_eq!(noon, day + 12 * 3600 + 5 * 60, "12:05 PM");
    let pm = time::rtc_to_epoch([0x30, 0x00, 0x81, 0x02, 0x01, 0x26], 0);
    assert_eq!(pm, day + 13 * 3600 + 30, "1 PM");
    // Binary, 24-hour mode.
    let bin = time::rtc_to_epoch([59, 59, 23, 2, 1, 26], 0x06);
    assert_eq!(bin, day + 86399);
}
