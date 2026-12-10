//! A minimal sysfs: a read-only snapshot, built when mounted, of CPU and
//! NUMA topology (one CPU, node 0) and the block devices, laid out as
//! Linux's (devices/, plus the block/, class/block/, dev/block/ and
//! bus/cpu/ links). Enough for lscpu, lsblk and nproc-style readers. The
//! tmpfs instance is sealed once built: see `tmpfs::seal`.
use super::{Kind, Node};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

/// Directory `path` under `root`, created with its parents.
fn dir(root: &Arc<dyn Node>, path: &str) -> Arc<dyn Node> {
    let mut d = root.clone();
    for c in path.split('/').filter(|c| !c.is_empty()) {
        d = d
            .lookup(c)
            .or_else(|_| d.create(c, Kind::Dir, 0o755, 0))
            .expect("sysfs dir");
    }
    d
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn file(root: &Arc<dyn Node>, path: &str, content: &str) {
    let (d, name) = split(path);
    let f = dir(root, d)
        .create(name, Kind::File, 0o444, 0)
        .expect("sysfs file");
    let _ = f.write_at(0, content.as_bytes(), false);
}

/// A writable attribute (mode 0644): `store` gets what is written.
fn attr_rw(root: &Arc<dyn Node>, path: &str, content: &str, store: super::tmpfs::Store) {
    let (d, name) = split(path);
    let f = dir(root, d)
        .create(name, Kind::File, 0o644, 0)
        .expect("sysfs file");
    let _ = f.write_at(0, content.as_bytes(), false);
    if let Some(t) = f.as_any().downcast_ref::<super::tmpfs::TmpNode>() {
        *t.store.lock() = Some(store);
    }
}

fn link(root: &Arc<dyn Node>, path: &str, target: &str) {
    let (d, name) = split(path);
    let _ = dir(root, d).symlink(name, target);
}

/// Block devices: devices/virtual/block/<disk> with its partitions, and the
/// block/, class/block/ and dev/block/ links.
fn block(r: &Arc<dyn Node>) {
    dir(r, "class/block");
    dir(r, "dev/char");
    for d in crate::blk::disks().iter() {
        let (maj, min) = (crate::blk::MAJOR, d.rdev & 0xff);
        let p = format!("devices/virtual/block/{}", d.name);
        let attrs: [(&str, String); 13] = [
            ("dev", format!("{maj}:{min}")),
            ("size", format!("{}", d.sectors)),
            ("ro", format!("{}", d.read_only as u8)),
            ("removable", "0".into()),
            ("hidden", "0".into()),
            ("range", "16".into()),
            ("ext_range", "16".into()),
            ("capability", "0".into()),
            ("alignment_offset", "0".into()),
            ("discard_alignment", "0".into()),
            ("events", "".into()),
            ("stat", "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0".into()),
            (
                "uevent",
                format!("MAJOR={maj}\nMINOR={min}\nDEVNAME={}\nDEVTYPE=disk", d.name),
            ),
        ];
        for (f, v) in attrs {
            file(r, &format!("{p}/{f}"), &format!("{v}\n"));
        }
        // Test hook (Lynux): successful writes before one write fails with
        // EIO (a transient error); -1 (the default) is off.
        let disk = d.clone();
        attr_rw(
            r,
            &format!("{p}/lynux_fail_after"),
            "-1\n",
            Arc::new(move |b: &[u8]| {
                let s = core::str::from_utf8(b).map_err(|_| crate::errno::EINVAL)?;
                let n: i64 = s.trim().parse().map_err(|_| crate::errno::EINVAL)?;
                disk.fail_after
                    .store(n.max(-1), core::sync::atomic::Ordering::Relaxed);
                Ok(())
            }),
        );
        for (f, v) in [
            ("logical_block_size", "512"),
            ("physical_block_size", "512"),
            ("hw_sector_size", "512"),
            ("minimum_io_size", "512"),
            ("optimal_io_size", "0"),
            ("rotational", "0"),
            ("read_ahead_kb", "128"),
            ("discard_granularity", "0"),
            ("discard_max_bytes", "0"),
            ("nr_requests", "256"),
            ("scheduler", "[none]"),
            ("zoned", "none"),
            ("dax", "0"),
        ] {
            file(r, &format!("{p}/queue/{f}"), &format!("{v}\n"));
        }
        dir(r, &format!("{p}/holders"));
        dir(r, &format!("{p}/slaves"));
        link(r, &format!("{p}/subsystem"), "../../../../class/block");
        let up = format!("devices/virtual/block/{}", d.name);
        link(r, &format!("block/{}", d.name), &format!("../{up}"));
        link(
            r,
            &format!("class/block/{}", d.name),
            &format!("../../{up}"),
        );
        link(r, &format!("dev/block/{maj}:{min}"), &format!("../../{up}"));
        partitions(r, d);
    }
}

/// A disk's partitions: devices/virtual/block/<disk>/<part>, with
/// class/block/<part> and dev/block/MAJ:MIN links.
fn partitions(r: &Arc<dyn Node>, d: &crate::blk::Disk) {
    let maj = crate::blk::MAJOR;
    for p in crate::blk::all()
        .iter()
        .filter(|p| p.part.is_some() && p.rdev & !15 == d.rdev)
    {
        let (_, start, n) = p.part.as_ref().unwrap();
        let min = p.rdev & 0xff;
        let up = format!("devices/virtual/block/{}/{}", d.name, p.name);
        let attrs: [(&str, String); 9] = [
            ("dev", format!("{maj}:{min}")),
            ("size", format!("{}", p.sectors)),
            ("start", format!("{start}")),
            ("partition", format!("{n}")),
            ("ro", format!("{}", p.read_only as u8)),
            ("alignment_offset", "0".into()),
            ("discard_alignment", "0".into()),
            ("stat", "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0".into()),
            (
                "uevent",
                format!(
                    "MAJOR={maj}\nMINOR={min}\nDEVNAME={}\nDEVTYPE=partition\nPARTN={n}",
                    p.name
                ),
            ),
        ];
        for (f, v) in attrs {
            file(r, &format!("{up}/{f}"), &format!("{v}\n"));
        }
        dir(r, &format!("{up}/holders"));
        link(r, &format!("{up}/subsystem"), "../../../../../class/block");
        link(
            r,
            &format!("class/block/{}", p.name),
            &format!("../../{up}"),
        );
        link(r, &format!("dev/block/{maj}:{min}"), &format!("../../{up}"));
    }
}

/// Remove `name` under `dir`, with everything below it.
fn remove_tree(dir: &Arc<dyn Node>, name: &str) {
    let Ok(n) = dir.lookup(name) else {
        return;
    };
    if n.kind() == Kind::Dir {
        for e in n.readdir().unwrap_or_default() {
            if e.name != "." && e.name != ".." {
                remove_tree(&n, &e.name);
            }
        }
        let _ = dir.unlink(name, true);
    } else {
        let _ = dir.unlink(name, false);
    }
}

/// Every mounted sysfs (to update its partitions after BLKRRPART).
static ROOTS: crate::sync::SpinLock<alloc::vec::Vec<alloc::sync::Weak<dyn Node>>> =
    crate::sync::SpinLock::new(alloc::vec::Vec::new());

/// Bring every sysfs's partition entries up to date with the block layer.
pub fn sync_block() {
    let roots: alloc::vec::Vec<Arc<dyn Node>> = {
        let mut v = ROOTS.lock();
        v.retain(|w| w.strong_count() > 0);
        v.iter().filter_map(|w| w.upgrade()).collect()
    };
    for r in &roots {
        let dev = r.stat().dev;
        let Some(fs) = super::tmpfs::unseal(dev) else {
            continue;
        };
        for d in crate::blk::disks() {
            let base = format!("devices/virtual/block/{}", d.name);
            let ddir = dir(r, &base);
            let cls = dir(r, "class/block");
            let devb = dir(r, "dev/block");
            for n in 1..16u64 {
                let name = format!("{}{}", d.name, n);
                remove_tree(&ddir, &name);
                let _ = cls.unlink(&name, false);
                let _ = devb.unlink(
                    &format!("{}:{}", crate::blk::MAJOR, (d.rdev & 0xff) + n),
                    false,
                );
            }
            partitions(r, &d);
        }
        super::tmpfs::seal(dev, fs);
    }
}

/// A new sysfs tree.
pub fn build() -> Arc<dyn Node> {
    let root: Arc<dyn Node> = super::tmpfs::TmpNode::new_root();
    let r = &root;
    for d in [
        "kernel",
        "fs/cgroup",
        "firmware",
        "module",
        "power",
        "class/net",
    ] {
        dir(r, d);
    }
    // CPUs: cores of one package, in node 0.
    let cpu = "devices/system/cpu";
    let n = crate::smp::ncpus();
    let list = crate::smp::cpu_list();
    let mask = format!("{:x}", crate::smp::online_mask());
    for f in ["possible", "present", "online"] {
        file(r, &format!("{cpu}/{f}"), &format!("{list}\n"));
    }
    file(r, &format!("{cpu}/offline"), "\n");
    file(
        r,
        &format!("{cpu}/kernel_max"),
        &format!("{}\n", crate::smp::MAX_CPUS - 1),
    );
    for c in 0..n {
        let me = format!("{c}");
        let bit = format!("{:x}", 1u64 << c);
        for (f, v) in [
            ("core_id", me.as_str()),
            ("physical_package_id", "0"),
            ("die_id", "0"),
            ("cluster_id", "0"),
            ("core_cpus_list", me.as_str()),
            ("thread_siblings_list", me.as_str()),
            ("core_siblings_list", list.as_str()),
            ("package_cpus_list", list.as_str()),
            ("die_cpus_list", list.as_str()),
            ("cluster_cpus_list", me.as_str()),
            ("core_cpus", bit.as_str()),
            ("thread_siblings", bit.as_str()),
            ("core_siblings", mask.as_str()),
            ("package_cpus", mask.as_str()),
            ("die_cpus", mask.as_str()),
            ("cluster_cpus", bit.as_str()),
        ] {
            file(r, &format!("{cpu}/cpu{c}/topology/{f}"), &format!("{v}\n"));
        }
        if c > 0 {
            file(r, &format!("{cpu}/cpu{c}/online"), "1\n");
        }
        link(r, &format!("{cpu}/cpu{c}/node0"), "../../node/node0");
        link(
            r,
            &format!("bus/cpu/devices/cpu{c}"),
            &format!("../../../devices/system/cpu/cpu{c}"),
        );
    }
    let node = "devices/system/node";
    for f in [
        "possible",
        "online",
        "has_cpu",
        "has_memory",
        "has_normal_memory",
    ] {
        file(r, &format!("{node}/{f}"), "0\n");
    }
    file(r, &format!("{node}/node0/cpulist"), &format!("{list}\n"));
    file(r, &format!("{node}/node0/cpumap"), &format!("{mask}\n"));
    link(r, &format!("{node}/node0/cpu0"), "../../cpu/cpu0");
    block(r);
    let _ = root.set_mode(0o555);
    ROOTS.lock().push(Arc::downgrade(&root));
    super::tmpfs::seal(
        root.stat().dev,
        super::StatFs {
            magic: 0x6265_6572, // SYSFS_MAGIC
            bsize: 4096,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 0,
            ffree: 0,
            namelen: 255,
            flags: 0,
        },
    );
    root
}

/// Mount a fresh sysfs on /sys at boot.
pub fn mount_sys() {
    let r = super::path::root();
    if let Ok(dir) = r.lookup("sys") {
        super::path::mount(
            dir,
            build(),
            super::path::MountInfo {
                source: "sysfs".into(),
                target: "/sys".into(),
                fstype: "sysfs".into(),
                ro: false,
                dev: 0,
            },
        );
    }
}
