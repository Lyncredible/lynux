//! Process syscalls: clone, execve, exit, wait, process groups.
use super::fs::{AT_EMPTY_PATH, AT_FDCWD, file, lookup_at};
use crate::arch::TrapFrame;
use crate::errno::*;
use crate::fd::FdTable;
use crate::sync::SpinLock;
use crate::task::exit::{VFORK_WAIT, exit_group, exit_status, release_vfork};
use crate::task::signal::SigAction;
use crate::task::wait::{WaitError, wait_event};
use crate::task::*;
use crate::uaccess;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

pub const CLONE_VM: u64 = 0x100;
pub const CLONE_FS: u64 = 0x200;
pub const CLONE_FILES: u64 = 0x400;
pub const CLONE_SIGHAND: u64 = 0x800;
pub const CLONE_VFORK: u64 = 0x4000;
pub const CLONE_PARENT: u64 = 0x8000;
pub const CLONE_THREAD: u64 = 0x10000;
pub const CLONE_SETTLS: u64 = 0x80000;
pub const CLONE_PARENT_SETTID: u64 = 0x100000;
pub const CLONE_CHILD_CLEARTID: u64 = 0x200000;
pub const CLONE_CHILD_SETTID: u64 = 0x1000000;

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
    do_clone(tf, flags, stack, ptid, ctid, tls)
}

pub fn sys_clone3(tf: &mut TrapFrame, args: u64, size: u64) -> KResult<u64> {
    if size < 64 {
        return Err(EINVAL);
    }
    let a: [u64; 8] = uaccess::read(args)?;
    // flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls
    let stack = if a[5] != 0 { a[5] + a[6] } else { 0 };
    do_clone(tf, a[0] | (a[4] & 0xff), stack, a[3], a[2], a[7])
}

fn do_clone(
    tf: &mut TrapFrame,
    flags: u64,
    stack: u64,
    ptid: u64,
    ctid: u64,
    tls: u64,
) -> KResult<u64> {
    let me = current();
    if flags & CLONE_THREAD != 0 && flags & (CLONE_VM | CLONE_SIGHAND) != (CLONE_VM | CLONE_SIGHAND)
    {
        return Err(EINVAL);
    }
    let tid = alloc_tid();
    let (mm, files, fs, sigmask, fs_base, gs_base, comm) = {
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
        mm.fork()?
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
        Arc::new(SpinLock::new(fs.lock().clone()))
    };
    let process = if flags & CLONE_THREAD != 0 {
        me.process.clone()
    } else {
        let parent = if flags & CLONE_PARENT != 0 {
            me.process.parent().ok_or(EINVAL)?
        } else {
            me.process.clone()
        };
        let p = Process::new(
            tid,
            Arc::downgrade(&parent),
            me.process.pgid(),
            me.process.sid(),
        );
        p.sig.lock().actions = me.process.sig.lock().actions;
        *p.rlimits.lock() = *me.process.rlimits.lock();
        *p.exe.lock() = me.process.exe.lock().clone();
        p.nice
            .store(me.process.nice.load(Ordering::Relaxed), Ordering::Relaxed);
        parent.children.lock().push(p.clone());
        register_process(&p);
        crate::task::acct::FORKS.fetch_add(1, Ordering::Relaxed);
        crate::tty::process_forked(&me.process, &p);
        p
    };
    let inner = TaskInner {
        mm: mm.clone(),
        files,
        fs,
        sigmask,
        pending: 0,
        saved_mask: None,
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
        altstack: if flags & CLONE_VM != 0 && flags & CLONE_VFORK == 0 {
            Default::default()
        } else {
            me.inner.lock().altstack
        },
        comm,
    };
    let mut ctf = *tf;
    ctf.rax = 0;
    ctf.vector = 0;
    if stack != 0 {
        ctf.rsp = stack;
    }
    let mut fpu = switch::FpuState::new();
    fpu.save();
    let child = new_task(tid, process.clone(), inner, &ctf, fpu);
    process.threads.lock().push(child.clone());
    if flags & CLONE_PARENT_SETTID != 0 {
        uaccess::write::<u32>(ptid, tid)?;
    }
    if flags & CLONE_CHILD_SETTID != 0 {
        write_u32_in(&mm, ctid, tid)?;
    }
    let ev = crate::task::ptrace::on_clone(&child, flags);
    spawn(child.clone());
    if let Some(ev) = ev {
        crate::task::ptrace::event(tf, ev, tid as u64);
    }
    if flags & CLONE_VFORK != 0 {
        let _ = wait_event(&[&VFORK_WAIT], None, false, || {
            if child.vfork_done.load(Ordering::Relaxed) {
                Some(())
            } else {
                None
            }
        });
    }
    Ok(tid as u64)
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
    let argv = uaccess::read_str_array(argv)?;
    let envp = uaccess::read_str_array(envp)?;
    let (node, canon) = if p.is_empty() && flags & AT_EMPTY_PATH != 0 {
        let f = file(dirfd)?;
        (f.node.clone(), f.path.clone())
    } else {
        let r = lookup_at(dirfd, &p, true)?;
        (r.node, r.path)
    };
    if node.kind() == crate::fs::Kind::Dir {
        return Err(EACCES);
    }
    if node.stat().mode & 0o111 == 0 {
        return Err(EACCES);
    }
    let shown = if p.starts_with('/') || dirfd != AT_FDCWD {
        canon.clone()
    } else {
        p.clone()
    };
    let (node, ipath, argv) = crate::exec::resolve_script(node, shown, argv)?;
    let img = crate::exec::load(&node, &ipath, &argv, &envp)?;
    // comm is the basename of the filename passed to execve (fexecve: fd number).
    let comm = if p.is_empty() {
        alloc::format!("{}", dirfd)
    } else {
        p.clone()
    };
    exec_commit(tf, img, &canon, &comm);
    crate::task::ptrace::on_exec(tf);
    Ok(0)
}

fn exec_commit(tf: &mut TrapFrame, img: crate::exec::Image, path: &str, name: &str) {
    let me = current();
    // Other threads die on exec.
    let others: alloc::vec::Vec<_> = me
        .process
        .threads
        .lock()
        .iter()
        .filter(|t| t.tid != me.tid)
        .cloned()
        .collect();
    for o in others {
        crate::task::signal::send_thread(&o, crate::task::signal::SIGKILL);
    }
    let old_files = {
        let mut i = me.inner.lock();
        i.mm = img.mm.clone();
        i.fs_base = 0;
        i.gs_base = 0;
        i.altstack = Default::default();
        i.clear_child_tid = 0;
        i.robust_list = 0;
        i.comm = String::from(name.rsplit('/').next().unwrap_or(name));
        i.comm.truncate(15);
        let mut t: FdTable = i.files.lock().clone();
        let closed = t.close_on_exec();
        let old = core::mem::replace(&mut i.files, Arc::new(SpinLock::new(t)));
        (old, closed)
    };
    drop(old_files);
    crate::mm::paging::write_cr3(img.mm.root());
    crate::arch::msr::wrmsr(crate::arch::msr::FS_BASE, 0);
    *me.process.exe.lock() = String::from(path);
    crate::task::itimer::exec(&me.process);
    {
        let mut s = me.process.sig.lock();
        for a in s.actions.iter_mut() {
            if a.handler != crate::task::signal::SIG_IGN {
                *a = SigAction::default();
            }
        }
    }
    release_vfork(me);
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
}

pub fn sys_exit(code: i32) -> KResult<u64> {
    let p = &current().process;
    if p.threads.lock().len() == 1 {
        p.exit_code.store(exit_status(code), Ordering::Relaxed);
    }
    crate::task::exit::do_exit_thread()
}

pub fn sys_exit_group(code: i32) -> KResult<u64> {
    exit_group(exit_status(code))
}

const WNOHANG: i32 = 1;
const WUNTRACED: i32 = 2;
const WCONTINUED: i32 = 8;

pub fn sys_wait4(pid: i32, status: u64, options: i32, rusage: u64) -> KResult<u64> {
    let me = current().process.clone();
    let matches = |c: &Process| -> bool {
        match pid {
            -1 => true,
            0 => c.pgid() == me.pgid(),
            p if p > 0 => c.pid == p as u32,
            p => c.pgid() == (-p) as u32,
        }
    };
    let r = wait_event(
        &[&me.child_wait],
        None,
        true,
        || -> Option<KResult<(u32, i32)>> {
            let mut any = false;
            if let Some(v) = crate::task::ptrace::wait_tracees(&me, pid, &mut any) {
                return Some(Ok(v));
            }
            let children = me.children.lock();
            for c in children.iter() {
                if !matches(c) {
                    continue;
                }
                any = true;
                if let Some(st) = *c.zombie.lock() {
                    return Some(Ok((c.pid, st)));
                }
                let mut ev = c.event.lock();
                match *ev {
                    ChildEvent::Stopped(sig) if options & WUNTRACED != 0 => {
                        *ev = ChildEvent::None;
                        return Some(Ok((c.pid, (sig << 8) | 0x7f)));
                    }
                    ChildEvent::Continued if options & WCONTINUED != 0 => {
                        *ev = ChildEvent::None;
                        return Some(Ok((c.pid, 0xffff)));
                    }
                    _ => {}
                }
            }
            if !any {
                return Some(Err(ECHILD));
            }
            if options & WNOHANG != 0 {
                return Some(Ok((0, 0)));
            }
            None
        },
    );
    let (cpid, st) = match r {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return Err(e),
        Err(WaitError::Interrupted) => return Err(ERESTARTSYS),
        Err(_) => return Err(EINTR),
    };
    let mut ru_done = false;
    if cpid != 0 && (st & 0x7f != 0x7f) && st != 0xffff {
        // Reap (a traced thread's exit is only removed from the tracee list).
        crate::task::ptrace::reaped(&me, cpid);
        if !me.children.lock().iter().any(|c| c.pid == cpid) {
            if rusage != 0 {
                uaccess::write_bytes(rusage, &[0u8; 144])?;
            }
            if status != 0 {
                uaccess::write::<i32>(status, st)?;
            }
            return Ok(cpid as u64);
        }
        let child = me.children.lock().iter().find(|c| c.pid == cpid).cloned();
        if let Some(c) = &child {
            crate::task::acct::reaped(&me, c);
            if rusage != 0 {
                let t = crate::task::acct::process_times(c);
                let (cu, cs) = c.child_times.get();
                let rss = c.maxrss_kb.load(Ordering::Relaxed);
                uaccess::write_bytes(
                    rusage,
                    &crate::task::acct::rusage((t.0 + cu, t.1 + cs), rss),
                )?;
                ru_done = true;
            }
        }
        me.children.lock().retain(|c| c.pid != cpid);
        unregister_process(cpid);
        super::fs::release_all_locks(cpid);
    }
    if status != 0 && cpid != 0 {
        uaccess::write::<i32>(status, st)?;
    }
    if rusage != 0 && !ru_done {
        uaccess::write_bytes(rusage, &[0u8; 144])?;
    }
    Ok(cpid as u64)
}

pub fn sys_getppid() -> KResult<u64> {
    Ok(current().process.parent().map(|p| p.pid).unwrap_or(0) as u64)
}

pub fn sys_setpgid(pid: i32, pgid: i32) -> KResult<u64> {
    let me = current().process.clone();
    let target = if pid == 0 {
        me.clone()
    } else {
        find_process(pid as u32).ok_or(ESRCH)?
    };
    if target.pid != me.pid && target.parent().is_none_or(|p| p.pid != me.pid) {
        return Err(ESRCH);
    }
    if target.sid() == target.pid {
        return Err(EPERM);
    }
    let pg = if pgid == 0 { target.pid } else { pgid as u32 };
    if pgid < 0 {
        return Err(EINVAL);
    }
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
        find_process(pid as u32).ok_or(ESRCH)?
    };
    Ok(p.pgid() as u64)
}

pub fn sys_getsid(pid: i32) -> KResult<u64> {
    let p = if pid == 0 {
        current().process.clone()
    } else {
        find_process(pid as u32).ok_or(ESRCH)?
    };
    Ok(p.sid() as u64)
}

pub fn sys_setsid() -> KResult<u64> {
    let p = current().process.clone();
    if all_processes().iter().any(|q| q.pgid() == p.pid) {
        return Err(EPERM);
    }
    p.sid.store(p.pid, Ordering::Relaxed);
    p.pgid.store(p.pid, Ordering::Relaxed);
    crate::tty::session_created(&p);
    Ok(p.pid as u64)
}

pub fn sys_set_tid_address(addr: u64) -> KResult<u64> {
    let t = current();
    t.inner.lock().clear_child_tid = addr;
    Ok(t.tid as u64)
}

pub fn sys_set_robust_list(head: u64, len: u64) -> KResult<u64> {
    if len != 24 {
        return Err(EINVAL);
    }
    current().inner.lock().robust_list = head;
    Ok(0)
}
