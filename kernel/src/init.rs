//! Boot-time userspace setup: /dev nodes and the init process.
use crate::fd::{FdTable, File, O_RDWR};
use crate::fs::path::{self, Base};
use crate::fs::{Kind, Node};
use crate::kprintln;
use crate::sync::SpinLock;
use crate::task::switch::FpuState;
use crate::task::*;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;

fn ensure_dir(parent: &Arc<dyn Node>, name: &str, mode: u32) -> Option<Arc<dyn Node>> {
    parent
        .lookup(name)
        .or_else(|_| parent.create(name, Kind::Dir, mode, 0))
        .ok()
}

fn mount_tmpfs(at: &Arc<dyn Node>, target: &str, mode: u32) -> Arc<dyn Node> {
    let t: Arc<dyn Node> = crate::fs::tmpfs::TmpNode::new_root();
    let _ = t.set_mode(mode);
    let dev = t.stat().dev;
    path::mount(
        at.clone(),
        t.clone(),
        path::MountInfo {
            root: "/".into(),
            source: "tmpfs".into(),
            target: target.into(),
            fstype: if target == "/dev" {
                "devtmpfs".into()
            } else {
                "tmpfs".into()
            },
            ro: false,
            attrs: 0,
            dev,
        },
    );
    t
}

/// The /dev directory made at boot (for block nodes after BLKRRPART).
static DEV: crate::sync::SpinLock<Option<Arc<dyn Node>>> = crate::sync::SpinLock::new(None);

/// Block device nodes in /dev: one per disk and partition; nodes of
/// partitions that are gone are removed.
pub fn sync_block_nodes() {
    let Some(dev) = DEV.lock().clone() else {
        return;
    };
    let all = crate::blk::all();
    for d in &all {
        if dev.lookup(&d.name).is_err() {
            let _ = dev.create(&d.name, Kind::BlockDev, 0o660, d.rdev);
        }
    }
    for disk in crate::blk::disks() {
        for n in 1..16 {
            let name = alloc::format!("{}{}", disk.name, n);
            if !all.iter().any(|d| d.name == name) && dev.lookup(&name).is_ok() {
                let _ = dev.unlink(&name, false);
            }
        }
    }
}

/// The device directory made at boot (what devtmpfs mounts show).
pub fn dev_dir() -> Option<Arc<dyn Node>> {
    DEV.lock().clone()
}

pub fn setup_dev() {
    let root = path::root();
    let disk_root = path::root_info().is_some();
    let Some(mut dev) = ensure_dir(&root, "dev", 0o755) else {
        crate::kprintln!("init: no /dev");
        return;
    };
    if disk_root {
        // Device nodes and runtime state live in memory, as with devtmpfs.
        dev = mount_tmpfs(&dev, "/dev", 0o755);
        if let Some(run) = ensure_dir(&root, "run", 0o755) {
            mount_tmpfs(&run, "/run", 0o755);
        }
    }
    for (name, rdev, mode) in [
        ("null", 0x103, 0o666),
        ("zero", 0x105, 0o666),
        ("full", 0x107, 0o666),
        ("random", 0x108, 0o666),
        ("urandom", 0x109, 0o666),
        ("kmsg", 0x10b, 0o644),
        ("tty", 0x500, 0o666),
        ("console", 0x501, 0o600),
        ("ptmx", 0x502, 0o666),
        ("ttyS0", 0x440, 0o660),
        ("tty0", 0x400, 0o620),
        ("tty1", 0x401, 0o620),
        ("tty2", 0x402, 0o620),
        ("tty3", 0x403, 0o620),
        ("tty4", 0x404, 0o620),
        ("tty5", 0x405, 0o620),
        ("tty6", 0x406, 0o620),
        ("vcs", 0x700, 0o660),
        ("vcs1", 0x701, 0o660),
        ("vcs2", 0x702, 0o660),
        ("vcs3", 0x703, 0o660),
        ("vcs4", 0x704, 0o660),
        ("vcs5", 0x705, 0o660),
        ("vcs6", 0x706, 0o660),
        ("vcsa", 0x780, 0o660),
        ("vcsa1", 0x781, 0o660),
        ("vcsa2", 0x782, 0o660),
        ("vcsa3", 0x783, 0o660),
        ("vcsa4", 0x784, 0o660),
        ("vcsa5", 0x785, 0o660),
        ("vcsa6", 0x786, 0o660),
        ("rtc0", crate::rtc::RDEV, 0o600),
    ] {
        if dev.lookup(name).is_err() {
            dev.create(name, Kind::CharDev, mode, rdev).unwrap();
        }
    }
    *DEV.lock() = Some(dev.clone());
    sync_block_nodes();
    let _ = dev.symlink("fd", "/proc/self/fd");
    let _ = dev.symlink("rtc", "rtc0");
    let _ = dev.symlink("stdin", "/proc/self/fd/0");
    let _ = dev.symlink("stdout", "/proc/self/fd/1");
    let _ = dev.symlink("stderr", "/proc/self/fd/2");
    ensure_dir(&dev, "pts", 0o755);
    ensure_dir(&dev, "shm", 0o1777);
    ensure_dir(&root, "tmp", 0o1777);
    ensure_dir(&root, "proc", 0o555);
    ensure_dir(&root, "sys", 0o555);
    ensure_dir(&root, "root", 0o700);
    crate::fs::procfs::mount_proc();
    crate::fs::sysfs::mount_sys();
    crate::pty::mount_devpts();
}

/// Start PID 1 from `init=PATH` (default /sbin/init), with extra args after `--`.
pub fn start(cmdline: &str) {
    let mut init = "/sbin/init".to_string();
    let mut args: Vec<String> = Vec::new();
    let mut env: Vec<String> = vec![
        "HOME=/root".into(),
        "TERM=linux".into(),
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
    ];
    let mut after = false;
    for a in cmdline.split(' ').filter(|a| !a.is_empty()) {
        if after {
            args.push(a.replace("\\x20", " "));
        } else if a == "--" {
            after = true;
        } else if let Some(p) = a.strip_prefix("init=") {
            init = p.to_string();
        } else if let Some(e) = a.strip_prefix("env.") {
            env.push(e.to_string());
        }
    }
    let mut argv = vec![init.as_bytes().to_vec()];
    argv.extend(args.into_iter().map(String::into_bytes));
    let env: Vec<_> = env.into_iter().map(String::into_bytes).collect();
    let root = path::root();
    let base = Base::new(root.clone(), "/".into());
    let (node, canon) = match path::resolve(&root, &base, &init, true) {
        Ok(r) => (r.node, r.path),
        Err(e) => {
            kprintln!("init {} not found ({:?})", init, e);
            crate::qemu::exit(crate::qemu::EXIT_FAILURE);
        }
    };
    let console =
        path::resolve(&root, &base, "/dev/console", true).and_then(|r| r.node.open(O_RDWR));
    let mut fds = FdTable::default();
    match console {
        Ok(c) => {
            let f = File::new(c, O_RDWR, "/dev/console".into());
            for fd in 0..3 {
                fds.set(fd, f.clone(), false);
            }
        }
        // As Linux; a root without /dev, mounted read-only.
        Err(_) => kprintln!("Warning: unable to open an initial console."),
    }
    // As on Linux, init starts in the kernel's session and process group
    // 0, with no controlling terminal.
    let p = Process::new(1, Weak::new(), 0, 0);
    register_process(&p);
    let tid = alloc_tid();
    assert_eq!(tid, 1);
    let crate::exec::Script {
        node,
        path: ipath,
        argv,
        exe,
        ..
    } = crate::exec::resolve_script(node, init.clone(), init.clone(), 0, argv)
        .expect("init script");
    // PID 1 is spawned with the kernel's (root) credentials; set-id bits on
    // the init binary are not honored, so no secure exec.
    let cred = *crate::task::current().process.cred.lock();
    let img = match crate::exec::load(
        &node, &ipath, &argv, &env, &cred, false, false, 0, &mut false,
    ) {
        Ok(i) => i,
        Err(e) => {
            kprintln!("failed to load init {}: {:?}", init, e);
            crate::qemu::exit(crate::qemu::EXIT_FAILURE);
        }
    };
    *p.exe.lock() = exe.unwrap_or(canon);
    let inner = TaskInner {
        mm: img.mm,
        files: Arc::new(SpinLock::new(fds)),
        fs: Arc::new(SpinLock::new(FsCtx {
            root: root.clone(),
            root_path: "/".into(),
            root_mnt: path::flags_abs("/"),
            cwd: Base::new(root, "/".into()),
            umask: 0o022,
        })),
        sigmask: 0,
        pending: 0,
        plain: 0,
        notes: alloc::vec::Vec::new(),
        saved_mask: None,
        real_blocked: 0,
        clear_child_tid: 0,
        robust_list: 0,
        fs_base: 0,
        segs: Default::default(),
        gs_base: 0,
        altstack: Default::default(),
        comm: {
            let mut c: String = init.rsplit('/').next().unwrap_or("init").into();
            c.truncate(15);
            c
        },
        fault: None,
        seccomp: Default::default(),
        io: Default::default(),
        restart: None,
        mempolicy: Default::default(),
        rseq: None,
        thread_keyring: None,
        arch: Default::default(),
    };
    let tf = crate::arch::TrapFrame {
        rip: img.entry,
        rsp: img.sp,
        rflags: 0x202,
        cs: crate::arch::gdt::USER_CS as u64,
        ss: crate::arch::gdt::USER_DS as u64,
        ..Default::default()
    };
    let stack = crate::mm::kstack::Stack::new().expect("no memory for init");
    let t = new_task(stack, tid, p.clone(), inner, &tf, FpuState::new());
    // Loaded as if exec'ed: not PF_FORKNOEXEC.
    t.forked.store(false, core::sync::atomic::Ordering::Relaxed);
    p.threads.lock().push(t.clone());
    spawn(t);
}
