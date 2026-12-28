//! Process syscalls: clone, execve, exit, wait, process groups.
use super::fs::{AT_EMPTY_PATH, AT_FDCWD, file, lookup_at};
use crate::arch::TrapFrame;
use crate::errno::*;
use crate::fd::FdTable;
use crate::sync::SpinLock;
use crate::task::cred::Unsafe;
use crate::task::exit::{GROUP_EXEC_WAIT, VFORK_WAIT, exit_group, exit_status, release_vfork};
use crate::task::signal::{SIGCHLD, SigAction};
use crate::task::wait::{WaitError, wait_event};
use crate::task::*;
use crate::uaccess;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub const CLONE_VM: u64 = 0x100;
pub const CLONE_FS: u64 = 0x200;
pub const CLONE_FILES: u64 = 0x400;
pub const CLONE_SIGHAND: u64 = 0x800;
pub const CLONE_PIDFD: u64 = 0x1000;
pub const CLONE_VFORK: u64 = 0x4000;
pub const CLONE_PARENT: u64 = 0x8000;
pub const CLONE_THREAD: u64 = 0x10000;
pub const CLONE_SETTLS: u64 = 0x80000;
pub const CLONE_PARENT_SETTID: u64 = 0x100000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x200000;
const CLONE_DETACHED: u64 = 0x400000;
const CLONE_IO: u64 = 0x8000_0000;
pub const CLONE_CHILD_SETTID: u64 = 0x1000000;
// clone3 only:
const CLONE_CLEAR_SIGHAND: u64 = 1 << 32;
const CLONE_INTO_CGROUP: u64 = 1 << 33;

/// Write a u32 into another address space.
fn write_u32_in(mm: &crate::mm::vm::Mm, addr: u64, v: u32) -> KResult<()> {
    let mut m = mm.inner.lock();
    m.prefault(addr, 4, true)?;
    let pa = crate::mm::paging::translate(m.root, addr).ok_or(EFAULT)?;
    if (pa & 0xfff) > 0xffc {
        return Err(EINVAL);
    }
    unsafe { core::ptr::write_unaligned(crate::phys_to_virt(pa) as *mut u32, v) };
    Ok(())
}

pub fn sys_clone(
    tf: &mut TrapFrame,
    flags: u64,
    stack: u64,
    ptid: u64,
    ctid: u64,
    tls: u64,
) -> KResult<u64> {
    let a = CloneArgs {
        // The upper half isn't clone's: clone3's flags are there.
        flags: (flags as u32 & !0xff) as u64,
        sig: flags as u32 & 0xff, // CSIGNAL
        stack,
        ptid,
        ctid,
        tls,
        pidfd: ptid,
        ..Default::default()
    };
    if flags & CLONE_PIDFD != 0 && flags & CLONE_DETACHED != 0 {
        return Err(EINVAL);
    }
    do_clone(tf, a)
}

/// clone3(2): what copy_clone_args_from_user and clone3_args_valid check.
pub fn sys_clone3(tf: &mut TrapFrame, args: u64, size: u64) -> KResult<u64> {
    const KNOWN: usize = 88;
    if size > 4096 {
        return Err(E2BIG);
    }
    if size < 64 {
        return Err(EINVAL);
    }
    let mut b = alloc::vec![0u8; (size as usize).max(KNOWN)];
    uaccess::read_bytes(args, &mut b[..size as usize])?;
    if b[KNOWN..].iter().any(|&x| x != 0) {
        return Err(E2BIG);
    }
    let w = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    let (flags, sig, stack, stack_size) = (w(0), w(4), w(5), w(6));
    let (tids, ntids, cgroup) = (w(8), w(9), w(10));
    if ntids > crate::pidns::MAX_LEVEL as u64 || (tids == 0) != (ntids == 0) || sig > 64 {
        return Err(EINVAL);
    }
    let into = flags & CLONE_INTO_CGROUP != 0;
    if into && (cgroup > i32::MAX as u64 || size < KNOWN as u64) {
        return Err(EINVAL);
    }
    let mut set_tid = alloc::vec![0u8; ntids as usize * 4];
    uaccess::read_bytes(tids, &mut set_tid)?;
    // CSIGNAL but for CLONE_NEWTIME.
    let known = 0xffff_ffff | CLONE_CLEAR_SIGHAND | CLONE_INTO_CGROUP;
    if flags & !known != 0 || flags & (CLONE_DETACHED | 0x7f) != 0 {
        return Err(EINVAL);
    }
    let both = CLONE_SIGHAND | CLONE_CLEAR_SIGHAND;
    if flags & both == both || flags & (CLONE_THREAD | CLONE_PARENT) != 0 && sig != 0 {
        return Err(EINVAL);
    }
    let end = stack.checked_add(stack_size);
    if (stack == 0) != (stack_size == 0) || end.is_none_or(|e| e > crate::mm::vm::STACK_TOP) {
        return Err(EINVAL);
    }
    let a = CloneArgs {
        flags,
        sig: sig as u32,
        stack: stack + stack_size,
        ptid: w(3),
        ctid: w(2),
        tls: w(7),
        pidfd: w(1),
        set_tid: set_tid
            .chunks(4)
            .map(|c| i32::from_le_bytes(c.try_into().unwrap()))
            .collect(),
        cgroup: into.then_some(cgroup as i32),
    };
    do_clone(tf, a)
}

/// What clone and clone3 ask for (kernel_clone_args).
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    /// The signal the parent gets when the child ends.
    sig: u32,
    /// Its top (0: the caller's).
    stack: u64,
    ptid: u64,
    ctid: u64,
    tls: u64,
    /// Where CLONE_PIDFD's descriptor goes.
    pidfd: u64,
    /// The child's numbers, from its own PID namespace up.
    set_tid: Vec<i32>,
    /// CLONE_INTO_CGROUP's descriptor.
    cgroup: Option<i32>,
}

/// A descriptor reserved for CLONE_PIDFD, given back if the clone fails.
struct NewPidfd {
    fd: i32,
    files: Arc<SpinLock<FdTable>>,
}

impl NewPidfd {
    fn new(at: u64) -> KResult<NewPidfd> {
        let files = current().files();
        let limit = current().process.rlimits.lock()[7].0 as usize;
        let fd = files.lock().reserve(limit)?;
        let new = NewPidfd { fd, files };
        uaccess::write::<i32>(at, fd)?;
        Ok(new)
    }

    fn install(mut self, of: crate::pidfd::PidRef) {
        let f = of.file(0);
        self.files.lock().install(self.fd, f, true);
        self.fd = -1;
    }
}

impl Drop for NewPidfd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            self.files.lock().unreserve(self.fd);
        }
    }
}

fn do_clone(tf: &mut TrapFrame, args: CloneArgs) -> KResult<u64> {
    let CloneArgs {
        flags,
        sig,
        stack,
        ptid,
        ctid,
        tls,
        ..
    } = args;
    if flags & CLONE_PIDFD != 0 && flags & CLONE_PARENT_SETTID != 0 && args.pidfd == ptid {
        return Err(EINVAL);
    }
    let me = current();
    if flags & CLONE_THREAD != 0 && flags & (CLONE_VM | CLONE_SIGHAND) != (CLONE_VM | CLONE_SIGHAND)
    {
        return Err(EINVAL);
    }
    // Shared handlers need a shared address space (Linux).
    if flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0 {
        return Err(EINVAL);
    }
    // Namespaces are per process: none can be created for a thread.
    if flags & CLONE_THREAD != 0 && flags & crate::ns::ALL != 0 {
        return Err(EINVAL);
    }
    // The new task has none of the caller's signals: they come first.
    if crate::task::current().signal_pending() {
        return Err(ERESTARTNOINTR);
    }
    // kernel.threads-max: for everyone, root included (copy_process).
    if crate::task::nr_threads() >= crate::task::threads_max() as usize {
        return Err(EAGAIN);
    }
    // Not waited for with one pending.
    let kstack =
        crate::mm::kstack::Stack::new_or_kill().ok_or_else(|| {
            match crate::task::current().signal_pending() {
                true => ERESTARTNOINTR,
                false => ENOMEM,
            }
        })?;
    let (mut child_ns, new_user) = crate::ns::for_clone(flags)?;
    let pidns = if flags & CLONE_THREAD != 0 {
        // A thread joins its process: no switch of PID namespace.
        let ns = me.process.ns.lock().clone();
        if !Arc::ptr_eq(&ns.pid, &ns.pid_children) {
            return Err(EINVAL);
        }
        ns.pid
    } else {
        // The init of a PID namespace can't create siblings.
        if flags & CLONE_PARENT != 0 && is_ns_init(&me.process) {
            return Err(EINVAL);
        }
        child_ns.pid = child_ns.pid_children.clone();
        child_ns.pid.clone()
    };
    let new_tid = crate::pidns::choose(&pidns, &args.set_tid)?;
    let tid = new_tid.id;
    crate::task::sync_bases();
    let (mm, files, fs, sigmask, fs_base, gs_base, comm) = {
        // Keep CLONE_FS from acquiring a new external reference between
        // exec's last shared-context check and its thread-group teardown.
        let _guard = me.process.exec_guard.lock();
        if me.process.exec_task.load(Ordering::Acquire) != 0 {
            return Err(EAGAIN);
        }
        let i = me.inner.lock();
        (
            i.mm.clone(),
            i.files.clone(),
            i.fs.clone(),
            i.sigmask,
            i.fs_base,
            i.gs_base,
            i.comm.clone(),
        )
    };
    let mm = if flags & CLONE_VM != 0 {
        mm
    } else {
        let m = mm.fork()?;
        // timens_on_fork: the child's [vvar] follows its time namespace.
        crate::vdso::sync_timens(&m, &child_ns.time);
        m
    };
    let files = if flags & CLONE_FILES != 0 {
        files
    } else {
        let t: FdTable = files.lock().clone();
        Arc::new(SpinLock::new(t))
    };
    let fs = if flags & CLONE_FS != 0 {
        fs
    } else {
        let mut c = fs.lock().clone();
        if flags & crate::ns::CLONE_NEWNS != 0 {
            child_ns.mnt.enter(&mut c);
        }
        Arc::new(SpinLock::new(c))
    };
    let cgroup = match args.cgroup {
        Some(fd) => {
            let cg = crate::cgroup::to_enter(fd)?;
            // Threads stay with their process.
            if flags & CLONE_THREAD != 0 && !Arc::ptr_eq(&cg, &me.process.cgroup.lock()) {
                return Err(EOPNOTSUPP);
            }
            cg
        }
        None => me.process.cgroup.lock().clone(),
    };
    crate::cgroup::charge_fork(&cgroup)?;
    let pidfd = match flags & CLONE_PIDFD {
        0 => None,
        _ => Some(NewPidfd::new(args.pidfd)?),
    };
    // PID-namespace numbers are taken only once nothing else can fail, so
    // every number given out (above all a namespace's 1) names a task.
    let process = if flags & CLONE_THREAD != 0 {
        crate::pidns::attach(&pidns, tid, &args.set_tid)?;
        me.process.clone()
    } else {
        let parent = if flags & CLONE_PARENT != 0 {
            me.process.parent().ok_or(EINVAL)?
        } else {
            me.process.clone()
        };
        crate::pidns::attach(&pidns, tid, &args.set_tid)?;
        let p = Process::new(
            tid,
            Arc::downgrade(&parent),
            me.process.pgid(),
            me.process.sid(),
        );
        p.parent_tid.store(me.tid(), Ordering::Relaxed);
        let from = &me.process;
        let (sig, id) = match flags & CLONE_PARENT {
            0 => (sig, &from.exec_id),
            _ => (
                from.exit_signal.load(Ordering::Relaxed),
                &from.parent_exec_id,
            ),
        };
        p.exit_signal.store(sig, Ordering::Relaxed);
        p.parent_exec_id
            .store(id.load(Ordering::Relaxed), Ordering::Relaxed);
        p.sig.lock().actions = me.process.sig.lock().actions;
        if flags & CLONE_CLEAR_SIGHAND != 0 {
            default_handlers(&p);
        }
        *p.cgroup.lock() = cgroup.clone();
        *p.rlimits.lock() = *me.process.rlimits.lock();
        *p.exe.lock() = me.process.exe.lock().clone();
        *p.exe_live.lock() = me.process.exe_live.lock().clone();
        *p.cred.lock() = *me.process.cred.lock();
        if new_user {
            crate::task::cred::enter_ns(&mut p.cred.lock());
        }
        *p.groups.lock() = me.process.groups.lock().clone();
        let attrs = me.process.mem_attrs();
        *p.mem_attrs.lock() = if flags & CLONE_VM != 0 {
            attrs
        } else {
            attrs.next(me.process.dumpable(), attrs.ns.clone())
        };
        *p.ns.lock() = child_ns;
        p.oom_score_adj.store(
            me.process.oom_score_adj.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        p.oom_score_adj_min.store(
            me.process.oom_score_adj_min.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        {
            let pk = *me.process.keys.lock();
            let mut ck = p.keys.lock();
            ck.session = pk.session;
            ck.jit = pk.jit;
        }
        p.personality.store(
            me.process.personality.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        parent.children.lock().push(p.clone());
        register_process(&p);
        crate::task::acct::FORKS.fetch_add(1, Ordering::Relaxed);
        crate::tty::process_forked(&me.process, &p);
        p
    };
    let (seccomp, io, mempolicy, rseq, arch) = {
        let i = me.inner.lock();
        (
            i.seccomp.clone(),
            i.io.clone(),
            i.mempolicy,
            if flags & CLONE_VM != 0 { None } else { i.rseq },
            i.arch,
        )
    };
    let inner = TaskInner {
        mm: mm.clone(),
        files,
        fs,
        sigmask,
        pending: 0,
        plain: 0,
        notes: alloc::vec::Vec::new(),
        saved_mask: None,
        real_blocked: 0,
        clear_child_tid: if flags & CLONE_CHILD_CLEARTID != 0 {
            ctid
        } else {
            0
        },
        robust_list: 0,
        fs_base: if flags & CLONE_SETTLS != 0 {
            tls
        } else {
            fs_base
        },
        gs_base,
        // copy_thread: the live selectors; CLONE_SETTLS nulls fs.
        segs: {
            let mut s = crate::arch::gdt::save_segs();
            if flags & CLONE_SETTLS != 0 {
                s.fs = 0;
            }
            s
        },
        altstack: if flags & CLONE_VM != 0 && flags & CLONE_VFORK == 0 {
            Default::default()
        } else {
            me.inner.lock().altstack
        },
        comm,
        fault: None,
        seccomp,
        io,
        restart: None,
        mempolicy,
        rseq,
        thread_keyring: None,
        arch,
    };
    let mut ctf = *tf;
    ctf.rax = 0;
    ctf.vector = 0;
    if stack != 0 {
        ctf.rsp = stack;
    }
    let mut fpu = switch::FpuState::new();
    fpu.save();
    let child = new_task(kstack, tid, process.clone(), inner, &ctf, fpu);
    let own = flags & CLONE_VFORK == 0;
    child.vfork_done.store(own, Ordering::Relaxed);
    child.attrs.inherit(&me.attrs);
    // SCHED_RESET_ON_FORK: the child starts with non-negative nice.
    let reset = me.sched.lock().0 & 0x4000_0000 != 0;
    let nice = me.nice.load(Ordering::Relaxed);
    let nice = if reset { nice.max(0) } else { nice };
    child.nice.store(nice, Ordering::Relaxed);
    // An I/O context is there to share once a priority was set.
    let io = me.ioprio.lock().clone();
    let prio = io.load(Ordering::Relaxed);
    *child.ioprio.lock() = if flags & CLONE_IO != 0 && prio != 0 {
        io
    } else {
        Arc::new(AtomicU32::new(prio))
    };
    child
        .affinity
        .store(me.affinity.load(Ordering::Relaxed), Ordering::Relaxed);
    // The new thread inherits the creator's policy unless RESET_ON_FORK.
    let sched = *me.sched.lock();
    if sched.0 & 0x4000_0000 == 0 {
        *child.sched.lock() = sched;
    }
    {
        let mut threads = process.threads.lock();
        // Its end is settled: who does that looks at the list after saying so.
        let ending = flags & CLONE_THREAD != 0 && process.ending();
        if ending || process.exec_task.load(Ordering::Acquire) != 0 {
            drop(threads);
            crate::task::unregister_task(&child);
            return Err(EAGAIN);
        }
        // Born into a stop that began (begin_stop marks those in the list).
        if flags & CLONE_THREAD != 0 && me.stop.load(Ordering::SeqCst) {
            child.stop.store(true, Ordering::SeqCst);
        }
        threads.push(child.clone());
    }
    if flags & CLONE_THREAD == 0 {
        match args.cgroup {
            Some(_) => {
                cgroup.update_populated();
                // Moved already, before it counted?
                let now = process.cgroup.lock().clone();
                now.update_populated();
            }
            None => crate::cgroup::forked(&me.process, &process, &cgroup),
        }
    }
    if flags & (CLONE_VM | CLONE_THREAD | CLONE_VFORK) == CLONE_VM {
        // It may have been set for all that share the memory since the copy,
        // which this one is among from here on.
        let _one = crate::task::OOM_ADJ.lock();
        let of = |v: &core::sync::atomic::AtomicI32| v.load(Ordering::Relaxed);
        let (adj, min) = (
            of(&me.process.oom_score_adj),
            of(&me.process.oom_score_adj_min),
        );
        process.oom_score_adj.store(adj, Ordering::Relaxed);
        process.oom_score_adj_min.store(min, Ordering::Relaxed);
    }
    drop(new_tid); // named by the task now
    // The namespace's init died, and may have missed this one.
    if pidns.dying() {
        crate::task::signal::send_process(&process, crate::task::signal::SIGKILL);
    }
    if let Some(fd) = pidfd {
        fd.install(match flags & CLONE_THREAD {
            0 => crate::pidfd::PidRef::of(&process),
            _ => crate::pidfd::PidRef::of_thread(&child),
        });
    }
    // The parent sees the child's number in its namespace; the child its own.
    // The child exists now: a fault in these stores is ignored, as Linux.
    let vtid = crate::pidns::vnr(tid);
    if flags & CLONE_PARENT_SETTID != 0 {
        let _ = uaccess::write::<u32>(ptid, vtid);
    }
    if flags & CLONE_CHILD_SETTID != 0 {
        let _ = write_u32_in(&mm, ctid, pidns.nr(tid));
    }
    crate::perf::fork(current(), &child, flags & CLONE_THREAD != 0);
    *child.landlock.lock() = current().landlock.lock().clone();
    let ev = crate::task::ptrace::on_clone(&child, flags, sig);
    // Killed before that by a tracer that ended (PTRACE_O_EXITKILL): the
    // child, of no tracer now, goes too, as Linux makes none after a SIGKILL.
    if ev.is_none() && flags & CLONE_THREAD == 0 && crate::task::signal::fatal_pending(me) {
        crate::task::signal::send_process(&process, crate::task::signal::SIGKILL);
    }
    spawn(child.clone());
    if let Some(ev) = ev {
        crate::task::ptrace::event(tf, ev, vtid as u64);
    }
    if flags & CLONE_VFORK != 0 {
        // Killable, as Linux wait_for_vfork_done.
        let done = crate::task::wait::wait_killable(&[&VFORK_WAIT], || {
            if child.vfork_done.load(Ordering::Relaxed) {
                Some(())
            } else {
                None
            }
        });
        if done.is_ok() {
            crate::task::ptrace::vfork_done(tf, vtid);
        }
    }
    Ok(vtid as u64)
}

/// Every signal not ignored has its default action (flush_signal_handlers).
fn default_handlers(p: &Process) {
    for a in p.sig.lock().actions.iter_mut() {
        if a.handler != crate::task::signal::SIG_IGN {
            *a = SigAction::default();
        }
    }
}

/// Whether `p` is the init (number 1) of a PID namespace, including the
/// initial one.
pub fn is_ns_init(p: &crate::task::Process) -> bool {
    p.ns.lock().pid.nr(p.pid) == 1
}

pub fn sys_execve(
    tf: &mut TrapFrame,
    dirfd: i32,
    path: u64,
    argv: u64,
    envp: u64,
    flags: u32,
) -> KResult<u64> {
    let p = uaccess::read_cstr(path, 4096)?;
    let (node, canon, mnt) = if p.is_empty() && flags & AT_EMPTY_PATH != 0 {
        let f = file(dirfd)?;
        (f.node.clone(), f.cur_path(), f.mnt().get())
    } else {
        let r = lookup_at(dirfd, &p, true)?;
        (r.node, r.path, r.mnt.get())
    };
    crate::fs::perm::may_exec(&*node, mnt)?;
    crate::landlock::check_path(
        &canon,
        Some(&node),
        crate::landlock::FS_EXECUTE | crate::landlock::FS_READ_FILE,
    )?;
    let shown = if p.starts_with('/') || dirfd != AT_FDCWD {
        canon.clone()
    } else {
        p.clone()
    };
    // Native x86-64 Linux charges the filename, argv and envp against
    // 1/4 of the soft stack limit, with a 128 KiB floor and 6 MiB cap.
    let stack = current().process.rlimits.lock()[3].0;
    let mut budget = (stack / 4).clamp(128 << 10, 6 << 20) as usize - (p.len() + 1);
    let mut argv = uaccess::read_str_array(argv, &mut budget)?;
    if argv.is_empty() {
        budget = budget.checked_sub(8 + 1).ok_or(E2BIG)?;
        argv.push(Vec::new());
    }
    let envp = uaccess::read_str_array(envp, &mut budget)?;
    let crate::exec::Script {
        node,
        path: ipath,
        argv,
        exe,
        exe_live,
        execfd,
        creds,
        mnt,
    } = crate::exec::resolve_script(node, shown, canon.clone(), mnt, argv)?;
    // Only the final interpreter can confer set-ID credentials, or a
    // binfmt_misc C entry's binary (bprm_creds_from_file). Stage them
    // privately for the ELF auxv, including on load failure.
    let (cnode, cmnt) = match &creds {
        Some((n, m)) => (n.clone(), *m),
        None => (node.clone(), mnt),
    };
    let st = cnode.stat();
    let (mut next, ns) = crate::task::cred::current_cred();
    let old = next;
    // The personality(2) flags it doesn't keep (per_clear).
    let mut unsafe_flags = 0;
    let nosuid = cmnt & crate::fs::path::ATTR_NOSUID != 0;
    if !next.no_new_privs
        && st.mode & 0o6000 != 0
        && ns.up(st.uid, false).is_some()
        && ns.up(st.gid, true).is_some()
        && !nosuid
    {
        if st.mode & crate::fs::perm::S_ISUID != 0 {
            next.euid = st.uid;
            unsafe_flags = crate::exec::PER_CLEAR_ON_SETID;
        }
        if st.mode & (crate::fs::perm::S_ISGID | 0o010) == (crate::fs::perm::S_ISGID | 0o010) {
            next.egid = st.gid;
            unsafe_flags = crate::exec::PER_CLEAR_ON_SETID;
        }
    }
    // What it has already isn't a change, though its real ids are others.
    let member = |g| g == old.fsgid || current().process.groups.lock().contains(&g);
    let changed = next.euid != old.euid || !member(next.egid);
    let how = if !old.no_new_privs && !restricted_exec() {
        Unsafe::No
    } else if old.no_new_privs || !old.capable(crate::task::cred::CAP_SETUID) {
        Unsafe::Ids
    } else {
        Unsafe::Caps
    };
    // File capabilities (not on nosuid mounts), ambient, root's.
    let fcaps = if nosuid {
        None
    } else {
        crate::task::cred::file_caps(&*cnode, &ns)?
    };
    let (next, secure) =
        crate::task::cred::bprm_creds(&old, ns.root(), next.euid, next.egid, changed, fcaps, how)?;
    let binary = execfd.as_ref().map(|(n, _)| n.clone());
    // A binfmt_misc O entry: the binary, open for the interpreter in the
    // lowest descriptor free once close-on-exec ones are gone.
    let execfd = match execfd {
        Some((n, path)) => {
            let f = crate::fd::File::new(
                n.open(crate::fd::O_LARGEFILE)?,
                crate::fd::O_LARGEFILE,
                path,
            );
            let limit = current().process.rlimits.lock()[7].0 as usize;
            current().inner.lock().files.lock().free_after_exec(limit)?;
            Some(f)
        }
        None => None,
    };
    if next.prm & !old.prm != 0 {
        unsafe_flags = crate::exec::PER_CLEAR_ON_SETID;
    }
    let per = current().process.personality.load(Ordering::Relaxed)
        & !(unsafe_flags | crate::exec::READ_IMPLIES_EXEC);
    let mut begun = false;
    let img = crate::exec::load(
        &node,
        &ipath,
        &argv,
        &envp,
        &next,
        secure,
        execfd.is_some(),
        per,
        &mut begun,
    )
    .inspect_err(|_| {
        if begun {
            super::prctl::force_exit_sig(crate::task::signal::SIGSEGV);
        }
    })?;
    // Where a capability lets one look into it, when it isn't dumpable; None:
    // here, and every file of it can be read.
    let mut unread = None;
    for n in [Some(&node), binary.as_ref(), img.interp.as_ref()]
        .into_iter()
        .flatten()
    {
        if crate::fs::perm::check(&**n, crate::fs::perm::MAY_READ).is_err() {
            let s = n.stat();
            let ns = unread.unwrap_or_else(crate::userns::current);
            unread = Some(ns.having(s.uid, s.gid));
        }
    }
    // comm is the basename of the filename passed to execve (fexecve: fd number).
    let comm = if p.is_empty() {
        alloc::format!("{}", dirfd)
    } else {
        p.clone()
    };
    let exe = (exe.unwrap_or(canon), exe_live);
    exec_commit(
        tf,
        img,
        exe,
        &comm,
        (&next, secure, how),
        unread,
        &old,
        execfd,
    )?;
    current().process.personality.store(per, Ordering::Relaxed);
    crate::task::ptrace::on_exec(tf);
    Ok(0)
}

/// Whether an exec may gain nothing, but for no_new_privs.
fn restricted_exec() -> bool {
    let me = current();
    if crate::task::ptrace::restrict_exec(me) {
        return true;
    }
    // CLONE_FS is safe within this thread group: de_thread removes
    // siblings before the new credentials become visible.
    let fs = me.fs();
    let threads = me.process.threads.lock();
    let local = threads
        .iter()
        .filter(|t| Arc::ptr_eq(&t.inner.lock().fs, &fs))
        .count();
    // Conservative for transient references, e.g. a procfs cwd reader.
    Arc::strong_count(&fs) > local + 1
}

#[allow(clippy::too_many_arguments)]
fn exec_commit(
    tf: &mut TrapFrame,
    img: crate::exec::Image,
    (path, live): (String, Option<Arc<crate::fs::live::LivePath>>),
    name: &str,
    (next, secure, how): (&crate::task::cred::Cred, bool, Unsafe),
    unread: Option<Arc<crate::userns::UserNs>>,
    old: &crate::task::cred::Cred,
    execfd: Option<Arc<crate::fd::File>>,
) -> KResult<()> {
    let me = current();
    let others: alloc::vec::Vec<_> = {
        let _guard = me.process.exec_guard.lock();
        // A new tracer or fs sharer would invalidate the staged auxv.
        // Retry rather than installing a stack with the wrong IDs.
        // What was there when `next` was made is in it already.
        let changing = (old.euid, old.egid) != (next.euid, next.egid) || next.prm & !old.prm != 0;
        if (changing && how == Unsafe::No && restricted_exec()) || *me.process.cred.lock() != *old {
            return Err(EAGAIN);
        }
        let threads = me.process.threads.lock();
        me.process
            .exec_task
            .compare_exchange(0, me.tid(), Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| EAGAIN)?;
        threads
            .iter()
            .filter(|t| t.tid() != me.tid())
            .cloned()
            .collect()
    };
    let numbers: Vec<u32> = others.iter().map(|t| t.tid()).collect();
    if !others.is_empty() {
        // While the group exec is in progress, their SIGKILL is a
        // thread-only death (handle_signals checks exec_task).
        let p = me.process.clone();
        let tid = me.tid();
        for o in others {
            crate::task::signal::kill_thread(&o);
        }
        let _ = wait_event(&[&GROUP_EXEC_WAIT], None, false, || {
            {
                let th = p.threads.lock();
                if th.len() != 1 || th[0].tid() != tid {
                    return None;
                }
            }
            // They handed on their children, and the process's number is
            // free to take.
            numbers
                .iter()
                .chain([&p.pid])
                .all(|&n| n == tid || find_task(n).is_none_or(|t| !Arc::ptr_eq(&t.process, &p)))
                .then_some(())
        });
    }
    // A sibling may have been inside setresuid when we sent SIGKILL.
    // Now that all siblings are gone no writer can race this final check.
    if *me.process.cred.lock() != *old {
        me.process.exec_task.store(0, Ordering::Release);
        return Err(EAGAIN);
    }
    crate::io_uring::exec();
    let old_tid = me.tid();
    crate::task::take_over(&current_arc());
    super::futex::exit_pi(old_tid);
    // By its new number, as on Linux.
    super::futex::exit_robust_list();
    crate::mm::vm::activate(&img.mm);
    // Until its credentials are the new ones, nobody gets at the new memory.
    me.process.exec_update.store(true, Ordering::Release);
    let updated = || {
        me.process.exec_update.store(false, Ordering::Release);
        GROUP_EXEC_WAIT.wake_all();
    };
    let mut execfd_no = None;
    // Dropped without the lock: a file's end may need it.
    let mut old_mm = img.mm.clone();
    let old_files = {
        let mut i = me.inner.lock();
        core::mem::swap(&mut i.mm, &mut old_mm);
        i.fs_base = 0;
        i.gs_base = 0;
        i.segs = Default::default();
        i.altstack = Default::default();
        i.clear_child_tid = 0;
        i.robust_list = 0;
        i.rseq = None;
        i.thread_keyring = None;
        if i.arch.nocpuid {
            crate::arch::set_cpuid_fault(false);
        }
        i.arch = Default::default();
        me.forked.store(false, Ordering::Relaxed);
        i.comm = String::from(name.rsplit('/').next().unwrap_or(name));
        i.comm.truncate(15);
        let mut t: FdTable = i.files.lock().clone();
        let closed = t.close_on_exec();
        // AT_EXECFD: the lowest descriptor free in this private copy once
        // close-on-exec ones are gone (Linux's FD_ADD in begin_new_exec).
        // Past the point of no return, a failure is fatal there too.
        if let Some(f) = &execfd {
            let limit = me.process.rlimits.lock()[7].0 as usize;
            execfd_no = Some(t.alloc(f.clone(), false, 0, limit));
        }
        let old = core::mem::replace(&mut i.files, Arc::new(SpinLock::new(t)));
        (old, closed)
    };
    drop(old_files);
    crate::mm::vm::put(old_mm);
    if let (Some(r), Some((at, idx))) = (execfd_no, img.execfd_at) {
        let Ok(fd) = r else {
            crate::task::signal::send_process(&me.process, crate::task::signal::SIGKILL);
            // Its memory may be of a program that can't be read.
            let attrs = me.process.mem_attrs().next(false, crate::userns::init());
            *me.process.mem_attrs.lock() = attrs;
            updated();
            return Ok(());
        };
        // Into the new stack and the saved auxv.
        let _ = uaccess::write::<u64>(at, fd as u64);
        let off = idx * 16 + 8;
        img.mm.inner.lock().auxv[off..off + 8].copy_from_slice(&(fd as u64).to_le_bytes());
    }
    // start_thread: null user segments, zero bases.
    crate::arch::gdt::clear_segs(crate::arch::gdt::save_segs());
    crate::arch::msr::wrmsr(crate::arch::msr::FS_BASE, 0);
    crate::arch::msr::wrmsr(crate::arch::msr::KERNEL_GS_BASE, 0);
    let live = live.unwrap_or_else(|| crate::fs::live::LivePath::new(path.clone()));
    *me.process.exe.lock() = path;
    *me.process.exe_live.lock() = Some(live);
    crate::task::itimer::exec(&me.process);
    crate::perf::exec(me);
    // An execute-only image must not be exposed through a core dump.
    // Nor may who started it look into one that gains ids or capabilities.
    let gains = crate::task::cred::gains(old, next);
    let same = (next.euid, next.egid) == (next.uid, next.gid);
    let dumpable = unread.is_none() && same && !gains;
    let home = unread.unwrap_or_else(crate::userns::current);
    let attrs = me.process.mem_attrs().next(dumpable, home);
    *me.process.mem_attrs.lock() = attrs;
    me.process
        .exit_signal
        .store(crate::task::signal::SIGCHLD, Ordering::Relaxed);
    // Before it gains privileges: signals its children were given for it stop.
    me.process.exec_id.fetch_add(1, Ordering::Release);
    super::prctl::exec(me, secure || gains);
    crate::task::cred::exec(&me.process, *next);
    if !dumpable {
        // Others' events don't count a program they may not look into.
        crate::perf::leave(me);
    }
    updated();
    me.process.exec_task.store(0, Ordering::Release);
    default_handlers(&me.process);
    release_vfork(me);
    crate::ns::exec_enter_time();
    *tf = TrapFrame {
        rip: img.entry,
        rsp: img.sp,
        rflags: 0x202,
        cs: crate::arch::gdt::USER_CS as u64,
        ss: crate::arch::gdt::USER_DS as u64,
        ..Default::default()
    };
    let mut f = switch::FpuState::new();
    f.restore();
    let _ = &mut f;
    Ok(())
}

pub fn sys_exit(code: i32) -> KResult<u64> {
    let p = &current().process;
    // The last thread's code is the process's, unless a group exit (which
    // set its own code before its thread left the list) is under way.
    let th = p.threads.lock();
    if th.len() == 1 && !p.group_exiting.load(Ordering::SeqCst) {
        p.exit_code.store(exit_status(code), Ordering::Relaxed);
    }
    drop(th);
    crate::task::exit::do_exit_thread()
}

pub fn sys_exit_group(code: i32) -> KResult<u64> {
    exit_group(exit_status(code))
}

const WNOHANG: i32 = 1;
const WUNTRACED: i32 = 2;
const WCONTINUED: i32 = 8;

/// A wait4-style selector from the caller's PID namespace to global ids
/// (a pid or process group it can't see: ECHILD).
fn sel_global(pid: i32) -> KResult<i32> {
    Ok(match pid {
        -1 | 0 => pid,
        p if p > 0 => crate::pidns::current().global(p as u32).ok_or(ECHILD)? as i32,
        p => -(crate::pidns::current().global((-p) as u32).ok_or(ECHILD)? as i32),
    })
}

pub fn sys_wait4(pid: i32, status: u64, options: i32, rusage: u64) -> KResult<u64> {
    // __WNOTHREAD
    const VALID: i32 = WNOHANG | WUNTRACED | WCONTINUED | 0x2000_0000 | WALL | WCLONE;
    if options & !VALID != 0 {
        return Err(EINVAL);
    }
    if pid == i32::MIN {
        return Err(ESRCH);
    }
    let (cpid, st, ru, _) = wait_common(sel_global(pid)?, options, true, false)?;
    if status != 0 && cpid != 0 {
        uaccess::write::<i32>(status, st)?;
    }
    if rusage != 0 && cpid != 0 {
        uaccess::write_bytes(rusage, &ru)?;
    }
    Ok(cpid as u64)
}

const WEXITED: i32 = 4;
/// __WALL and __WCLONE
const WALL: i32 = 0x4000_0000;
const WCLONE: i32 = i32::MIN;
const WNOWAIT: i32 = 0x0100_0000;
const P_ALL: i32 = 0;
const P_PID: i32 = 1;
const P_PGID: i32 = 2;
const P_PIDFD: i32 = 3;

pub fn sys_waitid(idtype: i32, id: i32, infop: u64, options: i32, rusage: u64) -> KResult<u64> {
    // As Linux: rusage is written only when a child was found, and infop
    // is written whatever happened (zeroed on an error or no child), so a
    // bad infop gives EFAULT even after an error.
    let r = waitid(idtype, id, options);
    if let Ok((cpid, _, ru, _)) = &r {
        if *cpid != 0 && rusage != 0 {
            uaccess::write_bytes(rusage, ru)?;
        }
    }
    tell_waitid(&r, infop)?;
    r.map(|_| 0)
}

type Waited = (u32, i32, [u8; 144], u32);

/// waitid's siginfo: zeros but for a child.
pub fn tell_waitid(r: &KResult<Waited>, infop: u64) -> KResult<()> {
    if infop != 0 {
        let mut b = [0u8; 128];
        if let &Ok((cpid, st, _, uid)) = r {
            if cpid != 0 {
                let (code, status): (i32, i32) = if st == 0xffff {
                    (6, crate::task::signal::SIGCONT as i32) // CLD_CONTINUED
                } else if st & 0xff == 0x7f {
                    (5, (st >> 8) & 0xff) // CLD_STOPPED
                } else if st & 0x7f == 0 {
                    (1, (st >> 8) & 0xff) // CLD_EXITED
                } else if st & 0x80 != 0 {
                    (3, st & 0x7f) // CLD_DUMPED
                } else {
                    (2, st & 0x7f) // CLD_KILLED
                };
                b[0..4].copy_from_slice(&(crate::task::signal::SIGCHLD as i32).to_le_bytes());
                b[8..12].copy_from_slice(&code.to_le_bytes());
                b[16..20].copy_from_slice(&(cpid as i32).to_le_bytes());
                b[20..24].copy_from_slice(&uid.to_le_bytes());
                b[24..28].copy_from_slice(&status.to_le_bytes());
            }
        }
        uaccess::write_bytes(infop, &b[..32])?;
    }
    Ok(())
}

/// What io_uring waits for: a child of `parent` by `sel`, as `options` say.
pub struct ChildWait {
    parent: alloc::sync::Weak<Process>,
    sel: i32,
    options: i32,
}

impl ChildWait {
    pub fn start(idtype: i32, id: i32, options: i32) -> KResult<ChildWait> {
        let (sel, nb) = waitid_who(idtype, id, options)?;
        Ok(ChildWait {
            parent: Arc::downgrade(&current().process),
            sel,
            options: if nb { options | WNOHANG } else { options },
        })
    }

    /// Whether `take` has something to tell.
    pub fn ready(&self) -> bool {
        self.parent.upgrade().is_some_and(|p| {
            let o = self.options;
            look(&p, self.sel, o, o & WEXITED != 0, false).is_some()
        })
    }

    /// The result, if there is one. Only by the process itself.
    pub fn take(&self) -> Option<KResult<Waited>> {
        let o = self.options;
        let r = wait_common(self.sel, o | WNOHANG, o & WEXITED != 0, o & WNOWAIT != 0);
        match r {
            Ok((0, ..)) if o & WNOHANG == 0 => None,
            r => Some(r),
        }
    }
}

fn waitid(idtype: i32, id: i32, options: i32) -> KResult<Waited> {
    let (sel, nb) = waitid_who(idtype, id, options)?;
    let opts = if nb { options | WNOHANG } else { options };
    let r = wait_common(sel, opts, options & WEXITED != 0, options & WNOWAIT != 0)?;
    if nb && r.0 == 0 {
        return Err(EAGAIN);
    }
    Ok(r)
}

/// The children waitid's arguments name (as `wait_common` has them), and
/// whether a PIDFD_NONBLOCK pidfd says not to block: EAGAIN while it runs.
fn waitid_who(idtype: i32, id: i32, options: i32) -> KResult<(i32, bool)> {
    const VALID: i32 =
        WNOHANG | WUNTRACED | WEXITED | WCONTINUED | WNOWAIT | 0x2000_0000 | WALL | WCLONE;
    if options & !VALID != 0 || options & (WEXITED | WUNTRACED | WCONTINUED) == 0 {
        return Err(EINVAL);
    }
    let sel = match idtype {
        P_ALL => -1,
        P_PID if id > 0 => sel_global(id)?,
        P_PGID if id >= 0 => {
            if id == 0 {
                0
            } else {
                sel_global(-id)?
            }
        }
        P_PIDFD if id >= 0 => crate::pidfd::waitable(id)? as i32,
        _ => return Err(EINVAL),
    };
    let nb = idtype == P_PIDFD && options & WNOHANG == 0 && super::fs::file(id)?.nonblock();
    Ok((sel, nb))
}

pub fn sys_pidfd_open(pid: i32, flags: u32) -> KResult<u64> {
    // PIDFD_NONBLOCK (O_NONBLOCK), PIDFD_THREAD (O_EXCL).
    if flags & !(crate::fd::O_NONBLOCK | crate::fd::O_EXCL) != 0 || pid <= 0 {
        return Err(EINVAL);
    }
    let p = crate::pidns::find_process(pid as u32);
    let t = crate::pidns::find_task(pid as u32);
    let of = match (p, t) {
        (Some(p), _) if flags & crate::fd::O_EXCL != 0 => crate::pidfd::PidRef::first_of(&p),
        (Some(p), _) => crate::pidfd::PidRef::of(&p),
        (None, Some(t)) if flags & crate::fd::O_EXCL != 0 => crate::pidfd::PidRef::of_thread(&t),
        // A thread, not a process.
        (None, Some(_)) => return Err(ENOENT),
        (None, None) => return Err(ESRCH),
    };
    super::fs::install_fd(of.file(flags & crate::fd::O_NONBLOCK), true)
}

/// pidfd_send_signal(2), in Linux's order: the flags (at most one of
/// PIDFD_SIGNAL_THREAD, _THREAD_GROUP and _PROCESS_GROUP), the pidfd (or
/// PIDFD_SELF_THREAD, -10000, and PIDFD_SELF_THREAD_GROUP, -10001), the
/// siginfo, then the target and the signal.
pub fn sys_pidfd_send_signal(fd: i32, sig: i32, info: u64, flags: u32) -> KResult<u64> {
    use crate::task::signal::{
        SI_TKILL, Sender, init_drops, send_process_via, send_thread_info, sender,
    };
    const SIGNAL_THREAD: u32 = 1;
    const SIGNAL_PROCESS_GROUP: u32 = 4;
    if flags & !7 != 0 || flags.count_ones() > 1 {
        return Err(EINVAL);
    }
    let me = current_arc();
    // The process the pidfd names (None once it has exited), the number of
    // its thread meant, and whether it is for that alone (PIDFD_THREAD).
    let (target, id, one_thread) = match fd {
        -10000 => (Some(me.process.clone()), me.tid(), true),
        -10001 => (Some(me.process.clone()), me.process.pid, false),
        _ => {
            let f = crate::syscall::fs::io_file(fd)?;
            match crate::fs::procfs::signalled(&*f.node) {
                Some(Some((p, id))) => (Some(p), id, false),
                Some(None) => return Err(ESRCH),
                None => crate::pidfd::with(fd, |p| (p.live(), p.id(), p.by_thread()))?,
            }
        }
    };
    // From a PID namespace that doesn't have it (access_pidfd_pidns).
    if target.is_some() && crate::pidns::vnr(id) == 0 {
        return Err(EINVAL);
    }
    let thread = one_thread && flags == 0 || flags == SIGNAL_THREAD;
    let pgroup = flags == SIGNAL_PROCESS_GROUP;
    let given = if info != 0 {
        let b: [u8; 32] = uaccess::read(info)?;
        let w = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        if w(0) as i32 != sig {
            return Err(EINVAL);
        }
        let code = w(8) as i32;
        // Arbitrary siginfo only to oneself (the calling thread's pid).
        let to_self = target
            .as_ref()
            .is_some_and(|p| alloc::sync::Arc::ptr_eq(p, &me.process) && me.tid() == id)
            && !pgroup;
        if (code >= 0 || code == SI_TKILL) && !to_self {
            return Err(EPERM);
        }
        Some(Sender {
            code,
            pid: w(16),
            uid: w(20),
            value: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            poll: false,
            times: (0, 0),
        })
    } else {
        None
    };
    let p = target.ok_or(ESRCH)?;
    if !(0..=64).contains(&sig) {
        return Err(EINVAL);
    }
    let sig = sig as u32;
    if pgroup {
        // kill(-pgid) for the group the process leads.
        crate::task::signal::kill_group(id, sig)?;
        return Ok(0);
    }
    // The signal-0 probe is permission-checked too.
    if !crate::task::cred::may_signal(&me.process, &p, sig) {
        return Err(EPERM);
    }
    if sig == 0 || init_drops(&p, sig) {
        return Ok(0);
    }
    // As Linux's prepare_kill_siginfo: SI_TKILL to a thread, else SI_USER.
    let info = given.or_else(|| Some(sender(&p, if thread { SI_TKILL } else { 0 })));
    let t = p.threads.lock().iter().find(|t| t.tid() == id).cloned();
    match t {
        Some(t) if thread => send_thread_info(&t, sig, info)?,
        // The first thread ended before the others: nobody takes it.
        None if thread => {}
        t => send_process_via(&p, t.as_ref(), sig, info)?,
    }
    Ok(0)
}

pub fn sys_pidfd_getfd(fd: i32, target: i32, flags: u32) -> KResult<u64> {
    if flags != 0 {
        return Err(EINVAL);
    }
    // Both of one look: `fd` may be another's by the next.
    let (p, t) = crate::pidfd::with(fd, |p| p.target())?.ok_or(ESRCH)?;
    let files = || {
        let t = t.clone().or_else(|| p.threads.lock().first().cloned());
        t.map(|t| t.files())
    };
    let files = cred::access_to(&p, cred::may_access, files)?.ok_or(EPERM)?;
    let f = files.ok_or(ESRCH)?.lock().get(target)?;
    super::fs::install_fd(f, true)
}

/// A look at `me`'s children for `wait_common`; None: nothing yet. `take`:
/// a stop or continue told isn't told again.
fn look(
    me: &Process,
    pid: i32,
    options: i32,
    exited: bool,
    take: bool,
) -> Option<KResult<(u32, i32)>> {
    // Children it traces come in their turn, before other tracees.
    let traced = me.tracees.lock().clone();
    let matches = |c: &Process| -> bool {
        // eligible_child: those it traces, whatever their exit signal.
        let clone = c.exit_signal.load(Ordering::Relaxed) != SIGCHLD;
        if clone != (options & WCLONE != 0)
            && options & WALL == 0
            && !traced.iter().any(|t| t.tid() == c.pid)
        {
            return false;
        }
        match pid {
            -1 => true,
            0 => c.pgid() == me.pgid(),
            p if p > 0 => c.pid == p as u32,
            p => c.pgid() == (-p) as u32,
        }
    };
    let mut any = false;
    let children = me.children.lock();
    for c in children.iter() {
        if !matches(c) {
            continue;
        }
        // A zombie can only report exit. Counting it for a stop
        // or continue wait would sleep for an impossible event.
        if let Some(st) = *c.zombie.lock() {
            if c.held.load(Ordering::SeqCst) {
                // Its tracer's first, but it is there.
                any = true;
                continue;
            }
            if exited {
                return Some(Ok((c.pid, st)));
            }
            continue;
        }
        any = true;
        let first = traced.iter().find(|t| t.tid() == c.pid);
        if let Some(st) = first.and_then(|t| crate::task::ptrace::wait_stop(t, take)) {
            return Some(Ok((c.pid, st)));
        }
        let mut ev = c.event.lock();
        match *ev {
            // Killed: neither stopped nor continued any more.
            _ if c.ending() => {}
            ChildEvent::Stopped(sig) if options & WUNTRACED != 0 => {
                if take {
                    *ev = ChildEvent::None;
                }
                return Some(Ok((c.pid, (sig << 8) | 0x7f)));
            }
            ChildEvent::Continued if options & WCONTINUED != 0 => {
                if take {
                    *ev = ChildEvent::None;
                }
                return Some(Ok((c.pid, 0xffff)));
            }
            _ => {}
        }
    }
    drop(children);
    if let Some(v) = crate::task::ptrace::wait_tracees(me, pid, &mut any, take) {
        return Some(Ok(v));
    }
    if !any {
        return Some(Err(ECHILD));
    }
    if options & WNOHANG != 0 {
        return Some(Ok((0, 0)));
    }
    None
}

/// Wait for a child matching `pid` (wait4 encoding). `exited`: report
/// terminated children; `nowait`: leave the child waitable (WNOWAIT).
/// Returns (pid in the caller's PID namespace, wait status, rusage); pid 0
/// with WNOHANG and nothing ready.
fn wait_common(
    pid: i32,
    options: i32,
    exited: bool,
    nowait: bool,
) -> KResult<(u32, i32, [u8; 144], u32)> {
    let me = current().process.clone();
    let r = wait_event(&[&me.child_wait], None, true, || {
        look(&me, pid, options, exited, !nowait)
    });
    let (cpid, st) = match r {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return Err(e),
        Err(WaitError::Interrupted) => return Err(ERESTARTSYS),
        Err(_) => return Err(EINTR),
    };
    // Reap and account exactly once, then copy out (as Linux: a fault in the
    // copies returns EFAULT, but the child is gone either way).
    let mut ru = [0u8; 144];
    // The caller's number for the child, taken before reaping releases it.
    let vpid = crate::pidns::vnr(cpid);
    // The child's real uid, as the caller's user namespace sees it (waitid's
    // si_uid).
    let uid = if cpid == 0 {
        0
    } else {
        let c = me.children.lock().iter().find(|c| c.pid == cpid).cloned();
        let c = c.or_else(|| crate::pidns::find_process(cpid));
        c.map(|c| crate::userns::munge(c.cred.lock().uid, false))
            .unwrap_or(0)
    };
    if cpid != 0 && (st & 0x7f != 0x7f) && st != 0xffff {
        // Usage of the exited child (and its reaped children), reported even
        // with WNOWAIT; reaping and accounting happen only without it.
        let child = me.children.lock().iter().find(|c| c.pid == cpid).cloned();
        // Or a tracee.
        let ended = child.or_else(|| crate::task::find_process(cpid));
        if let Some(c) = &ended {
            let t = crate::task::acct::process_times(c);
            let (cu, cs) = c.child_times.get();
            let rss = c.maxrss_kb.load(Ordering::Relaxed);
            let ctr = crate::task::acct::reaped_counters(c);
            ru = crate::task::acct::rusage((t.0 + cu, t.1 + cs), rss, ctr);
        }
        if !nowait {
            // A traced thread's exit is only removed from the tracee list.
            crate::task::ptrace::reaped(&me, cpid);
            let child = {
                let mut ch = me.children.lock();
                ch.iter().position(|c| c.pid == cpid).map(|i| ch.remove(i))
            };
            if let Some(c) = child {
                crate::task::acct::reaped(&me, &c);
                unregister_process(cpid);
            } else if let Some(p) = ended {
                crate::task::exit::release_held(&p);
            }
        }
    }
    Ok((vpid, st, ru, uid))
}

// Process ids below are global; the caller's numbers are translated
// through its PID namespace (a parent or session outside it reads as 0).

pub fn sys_getppid() -> KResult<u64> {
    let pp = current().process.parent().map(|p| p.pid).unwrap_or(0);
    Ok(crate::pidns::vnr(pp) as u64)
}

pub fn sys_setpgid(pid: i32, pgid: i32) -> KResult<u64> {
    if pgid < 0 {
        return Err(EINVAL);
    }
    let me = current().process.clone();
    let target = if pid == 0 {
        me.clone()
    } else {
        let (p, t) = crate::task::signal::by_number(pid as u32).ok_or(ESRCH)?;
        if t.is_some_and(|t| t.tid() != p.pid) {
            return Err(EINVAL);
        }
        p
    };
    if target.pid != me.pid && target.parent().is_none_or(|p| p.pid != me.pid) {
        return Err(ESRCH);
    }
    if target.sid() == target.pid {
        return Err(EPERM);
    }
    let pg = if pgid == 0 {
        target.pid
    } else {
        crate::pidns::current().global(pgid as u32).ok_or(EPERM)?
    };
    if pg != target.pid
        && !all_processes()
            .iter()
            .any(|p| p.pgid() == pg && p.sid() == target.sid())
    {
        return Err(EPERM);
    }
    target.pgid.store(pg, Ordering::Relaxed);
    Ok(0)
}

pub fn sys_getpgid(pid: i32) -> KResult<u64> {
    let p = if pid == 0 {
        current().process.clone()
    } else {
        crate::task::signal::by_number(pid as u32).ok_or(ESRCH)?.0
    };
    Ok(crate::pidns::vnr(p.pgid()) as u64)
}

pub fn sys_getsid(pid: i32) -> KResult<u64> {
    let p = if pid == 0 {
        current().process.clone()
    } else {
        crate::task::signal::by_number(pid as u32).ok_or(ESRCH)?.0
    };
    Ok(crate::pidns::vnr(p.sid()) as u64)
}

pub fn sys_setsid() -> KResult<u64> {
    let p = current().process.clone();
    if all_processes().iter().any(|q| q.pgid() == p.pid) {
        return Err(EPERM);
    }
    p.sid.store(p.pid, Ordering::Relaxed);
    p.pgid.store(p.pid, Ordering::Relaxed);
    Ok(crate::pidns::vnr(p.pid) as u64)
}

pub fn sys_set_tid_address(addr: u64) -> KResult<u64> {
    let t = current();
    t.inner.lock().clear_child_tid = addr;
    Ok(crate::pidns::vnr(t.tid()) as u64)
}

const ROBUST_HEAD_SIZE: u64 = 24;

pub fn sys_get_robust_list(tid: u32, head: u64, len: u64) -> KResult<u64> {
    let target = if tid == 0 {
        current_arc()
    } else {
        crate::pidns::find_task(tid).ok_or(ESRCH)?
    };
    let list = || target.inner.lock().robust_list;
    let ptr = cred::access_to(&target.process, cred::may_access, list)?.ok_or(EPERM)?;
    uaccess::write(len, ROBUST_HEAD_SIZE)?;
    uaccess::write(head, ptr)?;
    Ok(0)
}

pub fn sys_set_robust_list(head: u64, len: u64) -> KResult<u64> {
    if len != ROBUST_HEAD_SIZE {
        return Err(EINVAL);
    }
    current().inner.lock().robust_list = head;
    Ok(0)
}

/// unshare(2): namespaces, the fs context (cwd/root/umask) and the fd table.
pub fn sys_unshare(flags: u64) -> KResult<u64> {
    const CLONE_VM: u64 = 0x100;
    const CLONE_FS: u64 = 0x200;
    const CLONE_FILES: u64 = 0x400;
    const CLONE_SIGHAND: u64 = 0x800;
    const CLONE_SYSVSEM: u64 = 0x4_0000;
    let known = crate::ns::ALL
        | CLONE_VM
        | CLONE_FS
        | CLONE_FILES
        | CLONE_SIGHAND
        | CLONE_THREAD
        | CLONE_SYSVSEM;
    if flags & !known != 0 {
        return Err(EINVAL);
    }
    let me = current();
    // Unsharing the thread group, signal handlers or address space only
    // works when they aren't shared to begin with.
    if flags & (CLONE_THREAD | CLONE_SIGHAND | CLONE_VM) != 0 && me.process.threads.lock().len() > 1
    {
        return Err(EINVAL);
    }
    crate::ns::unshare(flags)?;
    // A new mount or user namespace implies a private fs context.
    if flags & (CLONE_FS | crate::ns::CLONE_NEWNS | crate::ns::CLONE_NEWUSER) != 0 {
        let mut i = me.inner.lock();
        let mut copy = i.fs.lock().clone();
        if flags & crate::ns::CLONE_NEWNS != 0 {
            crate::ns::current().mnt.enter(&mut copy);
        }
        let old = core::mem::replace(&mut i.fs, Arc::new(SpinLock::new(copy)));
        drop(i);
        drop(old);
    }
    if flags & CLONE_FILES != 0 {
        let mut i = me.inner.lock();
        let copy: FdTable = i.files.lock().clone();
        let old = core::mem::replace(&mut i.files, Arc::new(SpinLock::new(copy)));
        drop(i); // a file's end may take it
        drop(old);
    }
    Ok(0)
}

/// setns(2): `fd` is a namespace file or a pidfd.
pub fn sys_setns(fd: i32, nstype: u64) -> KResult<u64> {
    let f = file(fd)?;
    if let Some(n) = f.node.as_any().downcast_ref::<crate::ns::NsFile>() {
        crate::ns::setns_file(n, nstype)?;
        return Ok(0);
    }
    // Neither a namespace file nor a pidfd: EINVAL (Linux).
    if f.node
        .as_any()
        .downcast_ref::<crate::pidfd::PidFd>()
        .is_none()
    {
        return Err(EINVAL);
    }
    let p = crate::pidfd::with(fd, |p| p.live())?.ok_or(ESRCH)?;
    crate::ns::setns_process(&p, nstype)?;
    Ok(0)
}

const KCMP_FILE: i32 = 0;
const KCMP_VM: i32 = 1;
const KCMP_FILES: i32 = 2;
const KCMP_FS: i32 = 3;
const KCMP_SIGHAND: i32 = 4;
const KCMP_IO: i32 = 5;
const KCMP_SYSVSEM: i32 = 6;
const KCMP_EPOLL_TFD: i32 = 7;

/// Order two kernel object addresses as Linux's kcmp_ptr does: through a
/// per-boot, per-type obfuscation, so the order is stable but not the
/// addresses.
fn kcmp_ptr(a: usize, b: usize, ty: i32) -> u64 {
    static COOKIE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let mut c = COOKIE.load(Ordering::Relaxed);
    if c == 0 {
        c = crate::dev::random_u64() | 1;
        COOKIE.store(c, Ordering::Relaxed);
    }
    let x = c.rotate_left(8 * ty as u32);
    let f = |v: usize| (v as u64 ^ x).wrapping_mul(x | 1);
    let (a, b) = (f(a), f(b));
    (a < b) as u64 | ((a > b) as u64) << 1
}

fn kcmp_file(t: &Task, fd: i32) -> KResult<usize> {
    let files = t.files();
    let f = files.lock().get(fd).map_err(|_| EBADF)?;
    Ok(Arc::as_ptr(&f) as usize)
}

/// kcmp: whether two tasks share a kernel object. Lazily allocated objects
/// (I/O context, SysV undo list) count as absent until a process uses them.
pub fn sys_kcmp(pid1: i32, pid2: i32, ty: i32, idx1: u64, idx2: u64) -> KResult<u64> {
    let t1 = crate::pidns::find_task(pid1 as u32).ok_or(ESRCH)?;
    let t2 = crate::pidns::find_task(pid2 as u32).ok_or(ESRCH)?;
    let me = current();
    if !cred::may_access(&me.process, &t1.process) || !cred::may_access(&me.process, &t2.process) {
        return Err(EPERM);
    }
    let same = |a: &Process, b: &Process| core::ptr::eq(a, b);
    let (p1, p2) = (&*t1.process, &*t2.process);
    let addr = |p: &Process| p as *const Process as usize;
    let (a, b) = match ty {
        KCMP_FILE => (kcmp_file(&t1, idx1 as i32)?, kcmp_file(&t2, idx2 as i32)?),
        KCMP_VM => (
            Arc::as_ptr(&t1.mm()) as usize,
            Arc::as_ptr(&t2.mm()) as usize,
        ),
        KCMP_FILES => (
            Arc::as_ptr(&t1.files()) as usize,
            Arc::as_ptr(&t2.files()) as usize,
        ),
        KCMP_FS => (
            Arc::as_ptr(&t1.fs()) as usize,
            Arc::as_ptr(&t2.fs()) as usize,
        ),
        KCMP_SIGHAND => (addr(p1), addr(p2)),
        KCMP_IO => {
            // A thread has an I/O context once it was given a priority.
            let obj = |t: &Arc<Task>| {
                let io = t.ioprio.lock().clone();
                match io.load(Ordering::Relaxed) {
                    0 => 0,
                    _ => Arc::as_ptr(&io) as usize,
                }
            };
            (obj(&t1), obj(&t2))
        }
        KCMP_SYSVSEM => {
            let obj = |p: &Process| match p.sem_undo.load(Ordering::Relaxed) {
                true => addr(p),
                false => 0,
            };
            if same(p1, p2) {
                (0, 0)
            } else {
                (obj(p1), obj(p2))
            }
        }
        KCMP_EPOLL_TFD => {
            let slot = uaccess::read::<[u32; 3]>(idx2)?;
            let a = kcmp_file(&t1, idx1 as i32)?;
            let files = t2.files();
            let ep = files.lock().get(slot[0] as i32).map_err(|_| EBADF)?;
            let ep = ep
                .node
                .as_any()
                .downcast_ref::<crate::epoll::Epoll>()
                .ok_or(EINVAL)?;
            (
                a,
                ep.target(slot[1] as i32, slot[2] as usize).ok_or(ENOENT)?,
            )
        }
        _ => return Err(EINVAL),
    };
    // Epoll targets are files, ordered as KCMP_FILE.
    Ok(kcmp_ptr(
        a,
        b,
        if ty == KCMP_EPOLL_TFD { KCMP_FILE } else { ty },
    ))
}
