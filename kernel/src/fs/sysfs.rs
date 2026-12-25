//! A minimal sysfs: a read-only snapshot, built when mounted, of CPU and
//! NUMA topology (one CPU, node 0), the block devices and the network
//! interfaces (live state and counters), laid out as Linux's (devices/,
//! plus the block/, class/block/, class/net/, dev/block/ and bus/cpu/
//! links). Enough for lscpu, lsblk and nproc-style readers. The
//! tmpfs instance is sealed once built: see `tmpfs::seal`.
use super::{Kind, Node};
use crate::sync::SpinLock;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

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

/// A live attribute (0444): each read shows what `show` makes.
fn attr_live(root: &Arc<dyn Node>, path: &str, show: super::tmpfs::Show) {
    let (d, name) = split(path);
    let f = dir(root, d)
        .create(name, Kind::File, 0o444, 0)
        .expect("sysfs file");
    let _ = f.write_at(0, &[b'\n'; 4096], false); // st_size 4096, as sysfs
    if let Some(t) = f.as_any().downcast_ref::<super::tmpfs::TmpNode>() {
        *t.show.lock() = Some(show);
    }
}

/// Network interfaces of the mounting process's namespace: as Linux,
/// `devices/virtual/net/<if>` (lo) or under the PCI device (others), with
/// `class/net/<if>` links; flags, operstate and statistics are live.
fn net(r: &Arc<dyn Node>) {
    use crate::net::{IFF_LOOPBACK, IFF_RUNNING, IFF_UP};
    let ns = crate::net::current();
    let links = ns.links.lock().clone();
    for l in links {
        let lo = l.flags & IFF_LOOPBACK != 0;
        let p = if lo {
            format!("devices/virtual/net/{}", l.name)
        } else {
            let d = crate::pci::scan()
                .into_iter()
                .find(|d| d.vendor == 0x1af4 && d.device == 0x1000);
            let (b, sl, f) = d.map_or((0, 2, 0), |d| (d.bus, d.slot, d.func));
            format!(
                "devices/pci0000:00/0000:{b:02x}:{sl:02x}.{f}/virtio0/net/{}",
                l.name
            )
        };
        let fixed: [(&str, String); 11] = [
            ("addr_len", "6".into()),
            (
                "broadcast",
                if lo {
                    "00:00:00:00:00:00"
                } else {
                    "ff:ff:ff:ff:ff:ff"
                }
                .into(),
            ),
            ("ifindex", format!("{}", l.index)),
            ("iflink", format!("{}", l.index)),
            ("type", if lo { "772" } else { "1" }.into()),
            ("tx_queue_len", "1000".into()),
            ("dev_id", "0x0".into()),
            ("dev_port", "0".into()),
            ("addr_assign_type", "0".into()),
            ("name_assign_type", "4".into()),
            (
                "uevent",
                format!("INTERFACE={}\nIFINDEX={}", l.name, l.index),
            ),
        ];
        for (f, v) in fixed {
            file(r, &format!("{p}/{f}"), &format!("{v}\n"));
        }
        // Live: the link's current state in its namespace.
        let state = |f: fn(&crate::net::Link) -> String| -> super::tmpfs::Show {
            let (w, idx) = (Arc::downgrade(&ns), l.index);
            Arc::new(move || {
                w.upgrade()
                    .and_then(|ns| ns.links.lock().iter().find(|x| x.index == idx).map(f))
                    .unwrap_or_default()
            })
        };
        attr_live(
            r,
            &format!("{p}/address"),
            state(|l| {
                let mac = l.mac.map(|b| format!("{b:02x}"));
                format!("{}\n", mac.join(":"))
            }),
        );
        attr_live(r, &format!("{p}/mtu"), state(|l| format!("{}\n", l.mtu)));
        attr_live(
            r,
            &format!("{p}/flags"),
            state(|l| format!("{:#x}\n", l.raw_flags())),
        );
        attr_live(
            r,
            &format!("{p}/operstate"),
            state(|l| {
                if l.flags & IFF_LOOPBACK != 0 {
                    "unknown\n".into()
                } else if l.flags & IFF_UP != 0 {
                    "up\n".into()
                } else {
                    "down\n".into()
                }
            }),
        );
        attr_live(
            r,
            &format!("{p}/carrier"),
            state(|l| format!("{}\n", (l.flags & (IFF_UP | IFF_RUNNING) != 0) as u8)),
        );
        let stats: [(&str, fn(&crate::net::LinkStats) -> u64); 5] = [
            ("rx_bytes", |s| {
                s.rx_bytes.load(core::sync::atomic::Ordering::Relaxed)
            }),
            ("rx_packets", |s| {
                s.rx_packets.load(core::sync::atomic::Ordering::Relaxed)
            }),
            ("tx_bytes", |s| {
                s.tx_bytes.load(core::sync::atomic::Ordering::Relaxed)
            }),
            ("tx_packets", |s| {
                s.tx_packets.load(core::sync::atomic::Ordering::Relaxed)
            }),
            ("tx_dropped", |s| {
                s.tx_dropped.load(core::sync::atomic::Ordering::Relaxed)
            }),
        ];
        for (f, get) in stats {
            let (w, link) = (Arc::downgrade(&ns), l.clone());
            attr_live(
                r,
                &format!("{p}/statistics/{f}"),
                Arc::new(move || {
                    w.upgrade()
                        .map(|ns| format!("{}\n", get(ns.link_stats(&link))))
                        .unwrap_or_default()
                }),
            );
        }
        for f in [
            "rx_errors",
            "tx_errors",
            "rx_dropped",
            "multicast",
            "collisions",
            "rx_crc_errors",
            "rx_frame_errors",
            "rx_fifo_errors",
            "rx_missed_errors",
            "tx_aborted_errors",
            "tx_carrier_errors",
            "tx_fifo_errors",
        ] {
            file(r, &format!("{p}/statistics/{f}"), "0\n");
        }
        link(
            r,
            &format!("{p}/subsystem"),
            if lo {
                "../../../../class/net"
            } else {
                "../../../../../../class/net"
            },
        );
        link(r, &format!("class/net/{}", l.name), &format!("../../{p}"));
    }
}

fn link(root: &Arc<dyn Node>, path: &str, target: &str) {
    let (d, name) = split(path);
    let _ = dir(root, d).symlink(name, target);
}

/// A disk's or partition's live `stat`, as Linux's part_stat_show.
fn stat_attr(r: &Arc<dyn Node>, path: &str, d: &Arc<crate::blk::Disk>) {
    let d = d.clone();
    attr_live(
        r,
        path,
        Arc::new(move || {
            let mut s: String = d.stat_fields().iter().map(|v| format!("{v:>8} ")).collect();
            s.pop();
            s + "\n"
        }),
    );
}

/// Block devices: devices/virtual/block/<disk> with its partitions, and the
/// block/, class/block/ and dev/block/ links.
fn block(r: &Arc<dyn Node>) {
    dir(r, "class/block");
    dir(r, "dev/char");
    for d in crate::blk::disks().iter() {
        let (maj, min) = (crate::blk::MAJOR, d.rdev & 0xff);
        let p = format!("devices/virtual/block/{}", d.name);
        let attrs: [(&str, String); 12] = [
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
            (
                "uevent",
                format!("MAJOR={maj}\nMINOR={min}\nDEVNAME={}\nDEVTYPE=disk", d.name),
            ),
        ];
        for (f, v) in attrs {
            file(r, &format!("{p}/{f}"), &format!("{v}\n"));
        }
        stat_attr(r, &format!("{p}/stat"), d);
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
        let attrs: [(&str, String); 8] = [
            ("dev", format!("{maj}:{min}")),
            ("size", format!("{}", p.sectors)),
            ("start", format!("{start}")),
            ("partition", format!("{n}")),
            ("ro", format!("{}", p.read_only as u8)),
            ("alignment_offset", "0".into()),
            ("discard_alignment", "0".into()),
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
        stat_attr(r, &format!("{up}/stat"), p);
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
fn build() -> Arc<dyn Node> {
    let root: Arc<dyn Node> = super::tmpfs::TmpNode::new_sysfs_root();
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
    for (f, v) in super::procfs::cpu_vulnerabilities() {
        file(r, &format!("{cpu}/vulnerabilities/{f}"), &v);
    }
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
    for c in 0..n {
        link(
            r,
            &format!("{node}/node0/cpu{c}"),
            &format!("../../cpu/cpu{c}"),
        );
    }
    net(r);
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

/// The sysfs of the caller's network namespace: its mounts are all of one
/// filesystem, while there are any.
pub fn instance() -> Arc<dyn Node> {
    static ALL: SpinLock<Vec<(u64, Weak<dyn Node>)>> = SpinLock::new(Vec::new());
    let ns = crate::net::current().id;
    let find = |all: &mut Vec<(u64, Weak<dyn Node>)>| {
        all.retain(|(_, w)| w.strong_count() > 0);
        all.iter()
            .find(|(n, _)| *n == ns)
            .and_then(|(_, w)| w.upgrade())
    };
    if let Some(r) = find(&mut ALL.lock()) {
        return r;
    }
    let new = build();
    let mut all = ALL.lock();
    find(&mut all).unwrap_or_else(|| {
        all.push((ns, Arc::downgrade(&new)));
        new
    })
}

/// Mount sysfs on /sys at boot.
pub fn mount_sys() {
    let r = super::path::root();
    if let Ok(dir) = r.lookup("sys") {
        let fs = instance();
        let dev = fs.stat().dev;
        super::path::mount(
            dir,
            fs,
            super::path::MountInfo {
                root: "/".into(),
                source: "sysfs".into(),
                target: "/sys".into(),
                fstype: "sysfs".into(),
                ro: false,
                attrs: 0,
                dev,
            },
        );
    }
}
