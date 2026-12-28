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
        "stack" => crate::mm::kstack::ktest(),
        "pieces" => crate::mm::pieces::ktest(),
        "vfs" => vfs(),
        "klog" => crate::console::ktest(),
        "reasm" => crate::net::virtio::ktest(),
        "martian" => crate::net::virtio::ktest_martian(),
        "pci" => pci(),
        "kcore" => crate::kcore::ktest(),
        "dad" => {
            crate::net::init();
            crate::net::addrconf::ktest()
        }
        "rng" => crate::rng::ktest(),
        "icmp" => {
            crate::net::init();
            crate::net::icmp::ktest()
        }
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

fn vfs() {
    use crate::fs::path::{self, Base};
    use crate::fs::{Kind, Node};
    use alloc::sync::Arc;
    let root = path::root();
    let base = Base::new(root.clone(), "/".into());
    let r = |p: &str, f: bool| path::resolve(&root, &base, p, f);
    // initramfs content (tests/data/vfs)
    let hello = r("/etc/hello.txt", true).expect("initramfs file");
    let mut buf = [0u8; 64];
    let n = hello.node.read_at(0, &mut buf, false).unwrap();
    assert_eq!(&buf[..n], b"hello from initramfs\n");
    let l = r("/etc/link", true).unwrap();
    assert_eq!(l.path, "/etc/hello.txt");
    let h2 = r("/etc/hard", true).unwrap();
    assert_eq!(h2.node.stat().ino, hello.node.stat().ino);
    assert_eq!(hello.node.stat().nlink, 2);
    // mutations
    let etc = r("/etc", true).unwrap().node;
    let d = etc.create("d", Kind::Dir, 0o755, 0).unwrap();
    let f = d.create("f", Kind::File, 0o644, 0).unwrap();
    f.write_at(5000, b"xyz", false).unwrap();
    assert_eq!(f.stat().size, 5003);
    let mut b2 = [1u8; 8];
    f.read_at(4998, &mut b2, false).unwrap();
    assert_eq!(&b2[..5], b"\0\0xyz");
    assert_eq!(r("/etc/d/../d/./f", true).unwrap().path, "/etc/d/f");
    etc.symlink("dl", "d").unwrap();
    assert_eq!(r("/etc/dl/f", true).unwrap().path, "/etc/d/f");
    assert_eq!(r("/etc/dl", false).unwrap().node.kind(), Kind::Symlink);
    let etc2: Arc<dyn Node> = etc.clone();
    d.rename("f", &etc2, "g").unwrap();
    assert!(r("/etc/d/f", true).is_err());
    assert_eq!(r("/etc/g", true).unwrap().node.stat().size, 5003);
    assert_eq!(etc.unlink("d", true), Ok(()));
    let (dir, dp, last) = path::resolve_parent(&root, &base, "/etc/new").unwrap();
    assert_eq!((dp.as_str(), last.as_str()), ("/etc", "new"));
    assert_eq!(dir.stat().ino, etc.stat().ino);
    assert!(r("/etc/hello.txt/x", true).is_err());
    // Renaming into a non-directory must fail and leave the source intact.
    let file_node = r("/etc/g", true).unwrap().node;
    assert_eq!(etc.rename("g", &file_node, "x"), Err(crate::errno::ENOTDIR));
    assert!(r("/etc/g", true).is_ok());
    // Truncated archives are rejected, not a panic.
    let mut bad = alloc::vec::Vec::new();
    bad.extend_from_slice(b"070701");
    bad.extend_from_slice(&[b'0'; 104]);
    bad[6 + 6 * 8..6 + 7 * 8].copy_from_slice(b"00100000"); // filesize 1 MiB
    bad[6 + 11 * 8..6 + 12 * 8].copy_from_slice(b"00000002"); // namesize
    bad.extend_from_slice(b"a\0\0\0xx");
    assert_eq!(
        crate::fs::cpio::unpack(&bad, &root),
        Err(crate::errno::EINVAL)
    );
    assert_eq!(
        crate::fs::cpio::unpack(&bad[..50], &root),
        Err(crate::errno::EINVAL)
    );
    assert_eq!(crate::fs::cpio::unpack(&[0u8; 64], &root), Ok(0));
    // Concatenated archives (zero padding between) are all unpacked.
    fn entry(out: &mut alloc::vec::Vec<u8>, name: &str, mode: u32, body: &[u8]) {
        out.extend_from_slice(b"070701");
        let fields = [
            1,
            mode,
            0,
            0,
            1,
            0,
            body.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            0,
        ];
        for v in fields {
            out.extend_from_slice(alloc::format!("{:08x}", v).as_bytes());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(body);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    let mut two = alloc::vec::Vec::new();
    for (name, body) in [("cat1", b"1"), ("cat2", b"2")] {
        entry(&mut two, name, 0o100644, body);
        entry(&mut two, "TRAILER!!!", 0, b"");
        two.resize(two.len().next_multiple_of(512), 0);
    }
    assert_eq!(crate::fs::cpio::unpack(&two, &root), Ok(2));
    // Names must be NUL-terminated; extra NULs are allowed and stripped.
    let mut bad = alloc::vec::Vec::new();
    entry(&mut bad, "unterminated", 0o100644, b"");
    let nul = 110 + "unterminated".len();
    bad[nul] = b'x';
    assert_eq!(
        crate::fs::cpio::unpack(&bad, &root),
        Err(crate::errno::EINVAL)
    );
    assert!(root.lookup("unterminatedx").is_err());
    let mut padded = alloc::vec::Vec::new();
    entry(&mut padded, "pad\0\0", 0o100644, b"p");
    assert_eq!(crate::fs::cpio::unpack(&padded, &root), Ok(1));
    assert!(root.lookup("pad").is_ok());
    assert!(root.lookup("cat1").is_ok() && root.lookup("cat2").is_ok());
    // A later archive replaces earlier entries: a file's contents, or
    // another kind of node.
    let mut again = alloc::vec::Vec::new();
    entry(&mut again, "cat1", 0o100644, b"new");
    entry(&mut again, "TRAILER!!!", 0, b"");
    entry(&mut again, "cat2", 0o120777, b"cat1");
    entry(&mut again, "TRAILER!!!", 0, b"");
    assert_eq!(crate::fs::cpio::unpack(&again, &root), Ok(2));
    let mut buf = [0u8; 8];
    let c1 = root.lookup("cat1").unwrap();
    assert_eq!(c1.read_at(0, &mut buf, false), Ok(3));
    assert_eq!(&buf[..3], b"new");
    assert_eq!(
        root.lookup("cat2").unwrap().kind(),
        crate::fs::Kind::Symlink
    );
    let names: alloc::vec::Vec<_> = etc.readdir().unwrap().into_iter().map(|e| e.name).collect();
    kprintln!("/etc: {:?}", names);
}

/// PCI configuration writes, against a mock whose status register
/// (0x06) clears the bits written as one: each request becomes the
/// transactions Linux makes, so updating the command register leaves
/// status set.
fn pci() {
    use crate::pci::{Config, read_bytes, split, write_bytes};
    use core::cell::RefCell;
    struct Mock {
        space: RefCell<[u8; 256]>,
        log: RefCell<Vec<(usize, usize)>>,
    }
    impl Config for Mock {
        fn read(&self, off: usize, width: usize) -> u32 {
            assert!(off.is_multiple_of(width), "unaligned read {off} {width}");
            let s = self.space.borrow();
            let mut b = [0u8; 4];
            b[..width].copy_from_slice(&s[off..off + width]);
            u32::from_le_bytes(b)
        }
        fn write(&self, off: usize, width: usize, v: u32) {
            assert!(off.is_multiple_of(width), "unaligned write {off} {width}");
            self.log.borrow_mut().push((off, width));
            let mut s = self.space.borrow_mut();
            for (i, b) in v.to_le_bytes()[..width].iter().enumerate() {
                let o = off + i;
                if (6..8).contains(&o) {
                    s[o] &= !b; // write one to clear
                } else {
                    s[o] = *b;
                }
            }
        }
    }
    let m = Mock {
        space: RefCell::new([0; 256]),
        log: RefCell::new(Vec::new()),
    };
    m.space.borrow_mut()[6..8].copy_from_slice(&0xf900u16.to_le_bytes());
    // The command register, as a word and as a byte.
    write_bytes(&m, 4, &[0x07, 0x00]);
    write_bytes(&m, 4, &[0x03]);
    let mut st = [0u8; 2];
    read_bytes(&m, 6, &mut st);
    assert_eq!(u16::from_le_bytes(st), 0xf900, "status cleared");
    assert_eq!(*m.log.borrow(), [(4, 2), (4, 1)]);
    // Clearing status bits explicitly does clear them.
    write_bytes(&m, 6, &0x8000u16.to_le_bytes());
    read_bytes(&m, 6, &mut st);
    assert_eq!(u16::from_le_bytes(st), 0x7900);
    // Linux's split: byte to 2-alignment, word to 4, dwords, word, byte.
    assert_eq!(split(1, 10), [(1, 1), (2, 2), (4, 4), (8, 2), (10, 1)]);
    assert_eq!(split(0, 8), [(0, 4), (4, 4)]);
    assert_eq!(split(3, 1), [(3, 1)]);
    assert_eq!(split(2, 2), [(2, 2)]);
    assert_eq!(split(1, 2), [(1, 1), (2, 1)]);
    // Round trip of an unaligned span.
    let data = [1u8, 2, 3, 4, 5, 6, 7, 8, 9];
    write_bytes(&m, 0x41, &data);
    let mut back = [0u8; 9];
    read_bytes(&m, 0x41, &mut back);
    assert_eq!(back, data);
    kprintln!("pci config transactions ok");
}
