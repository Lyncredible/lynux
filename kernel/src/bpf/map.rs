//! BPF maps (kernel/bpf/{arraymap,hashtab,queue_stack_maps,syscall}.c).
use super::{ATTR_SIZE, Attr};
use crate::errno::*;
use crate::fd::File;
use crate::fs::{Node, Stat};
use crate::mm::frame;
use crate::sync::SpinLock;
use crate::syscall::fs as sfs;
use crate::uaccess;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

pub const HASH: u32 = 1;
pub const ARRAY: u32 = 2;
pub const QUEUE: u32 = 22;
pub const STACK: u32 = 23;

const BPF_NOEXIST: u64 = 1;
const BPF_EXIST: u64 = 2;
const BPF_F_LOCK: u64 = 4;

const F_NO_PREALLOC: u32 = 1;
const F_NUMA_NODE: u32 = 4;
const F_RDONLY: u32 = 8;
const F_WRONLY: u32 = 16;
const F_ZERO_SEED: u32 = 0x40;
const F_RDONLY_PROG: u32 = 0x80;
const F_WRONLY_PROG: u32 = 0x100;
const F_MMAPABLE: u32 = 0x400;
const F_INNER_MAP: u32 = 0x1000;
const ACCESS: u32 = F_RDONLY | F_WRONLY | F_RDONLY_PROG | F_WRONLY_PROG;

/// MAX_BPF_STACK: the largest hash key.
const MAX_KEY: u32 = 512;
/// KMALLOC_MAX_SIZE: the largest value.
const MAX_VALUE: u32 = 1 << 22;
const PAGE: usize = 4096;
/// sizeof(struct bpf_map_info).
const INFO_SIZE: usize = 104;

enum Data {
    /// Values at a stride of the value size rounded to 8, in frames (so
    /// BPF_F_MMAPABLE maps can be mapped).
    Array(Vec<u64>),
    Hash(BTreeMap<Vec<u8>, Vec<u8>>),
    Queue(VecDeque<Vec<u8>>),
}

pub struct Map {
    pub ty: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
    pub name: [u8; 16],
    pub id: u32,
    frozen: AtomicBool,
    /// A writable mapping exists (freezing is refused).
    write_mapped: AtomicBool,
    data: SpinLock<Data>,
}

static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// Programs running now: values they may point at aren't freed until
/// none is (Linux: RCU).
pub static RUNNING: AtomicUsize = AtomicUsize::new(0);
static GRAVE: SpinLock<Vec<Vec<u8>>> = SpinLock::new(Vec::new());

fn retire(v: Vec<u8>) {
    if RUNNING.load(Ordering::SeqCst) > 0 {
        GRAVE.lock().push(v);
    }
}

/// A program run ended: free what was retired meanwhile, if none runs.
pub fn run_done() {
    if RUNNING.fetch_sub(1, Ordering::SeqCst) == 1 {
        let g = core::mem::take(&mut *GRAVE.lock());
        drop(g);
    }
}
static MAPS: SpinLock<BTreeMap<u32, Weak<Map>>> = SpinLock::new(BTreeMap::new());

impl Drop for Map {
    fn drop(&mut self) {
        MAPS.lock().remove(&self.id);
        if let Data::Array(pages) = &*self.data.lock() {
            for &p in pages {
                frame::decref(p);
            }
        }
    }
}

impl Map {
    fn stride(&self) -> usize {
        (self.value_size as usize).next_multiple_of(8)
    }

    fn arr_rw(pages: &[u64], off: usize, buf: &mut [u8], write: bool) {
        let mut done = 0;
        while done < buf.len() {
            let o = off + done;
            let n = (PAGE - o % PAGE).min(buf.len() - done);
            let p = unsafe { crate::phys_to_virt(pages[o / PAGE]).add(o % PAGE) };
            unsafe {
                if write {
                    core::ptr::copy_nonoverlapping(buf[done..].as_ptr(), p, n);
                } else {
                    core::ptr::copy_nonoverlapping(p, buf[done..].as_mut_ptr(), n);
                }
            }
            done += n;
        }
    }

    fn index(&self, key: &[u8]) -> u32 {
        u32::from_le_bytes(key[..4].try_into().unwrap())
    }

    pub fn lookup(&self, key: &[u8]) -> KResult<Vec<u8>> {
        let d = self.data.lock();
        match &*d {
            Data::Array(pages) => {
                let i = self.index(key);
                if i >= self.max_entries {
                    return Err(ENOENT);
                }
                let mut v = alloc::vec![0; self.value_size as usize];
                Self::arr_rw(pages, i as usize * self.stride(), &mut v, false);
                Ok(v)
            }
            Data::Hash(h) => h.get(key).cloned().ok_or(ENOENT),
            Data::Queue(q) => {
                let v = if self.ty == QUEUE {
                    q.front()
                } else {
                    q.back()
                };
                v.cloned().ok_or(ENOENT)
            }
        }
    }

    pub fn update(&self, key: &[u8], val: &[u8], flags: u64) -> KResult<()> {
        let mut d = self.data.lock();
        match &mut *d {
            Data::Array(pages) => {
                if flags & !BPF_F_LOCK > BPF_EXIST || flags & BPF_F_LOCK != 0 {
                    return Err(EINVAL);
                }
                let i = self.index(key);
                if i >= self.max_entries {
                    return Err(E2BIG);
                }
                if flags == BPF_NOEXIST {
                    return Err(EEXIST);
                }
                let mut v = val.to_vec();
                Self::arr_rw(pages, i as usize * self.stride(), &mut v, true);
                Ok(())
            }
            Data::Hash(h) => {
                if flags & !BPF_F_LOCK > BPF_EXIST || flags & BPF_F_LOCK != 0 {
                    return Err(EINVAL);
                }
                let present = h.contains_key(key);
                if present && flags == BPF_NOEXIST {
                    return Err(EEXIST);
                }
                if !present && flags == BPF_EXIST {
                    return Err(ENOENT);
                }
                if !present && h.len() >= self.max_entries as usize {
                    return Err(E2BIG);
                }
                // In place: programs may hold pointers to the value.
                match h.get_mut(key) {
                    Some(v) => v.copy_from_slice(val),
                    None => {
                        h.insert(key.to_vec(), val.to_vec());
                    }
                }
                Ok(())
            }
            Data::Queue(q) => {
                if flags & BPF_NOEXIST != 0 || flags > BPF_EXIST {
                    return Err(EINVAL);
                }
                if q.len() >= self.max_entries as usize {
                    if flags != BPF_EXIST {
                        return Err(E2BIG);
                    }
                    // Overwrite: drop the oldest.
                    q.pop_front();
                }
                q.push_back(val.to_vec());
                Ok(())
            }
        }
    }

    pub fn delete(&self, key: &[u8]) -> KResult<()> {
        match &mut *self.data.lock() {
            Data::Hash(h) => h.remove(key).map(retire).ok_or(ENOENT),
            _ => Err(EINVAL),
        }
    }

    pub fn pop(&self, key: &[u8]) -> KResult<Vec<u8>> {
        match &mut *self.data.lock() {
            Data::Hash(h) => {
                let v = h.remove(key).ok_or(ENOENT)?;
                let out = v.clone();
                retire(v);
                Ok(out)
            }
            Data::Queue(q) => {
                let v = if self.ty == QUEUE {
                    q.pop_front()
                } else {
                    q.pop_back()
                };
                v.ok_or(ENOENT)
            }
            Data::Array(_) => Err(ENOTSUPP),
        }
    }

    pub fn next_key(&self, key: Option<&[u8]>) -> KResult<Vec<u8>> {
        match &*self.data.lock() {
            Data::Array(_) => {
                let next = match key.map(|k| self.index(k)) {
                    Some(i) if i < self.max_entries => {
                        if i + 1 == self.max_entries {
                            return Err(ENOENT);
                        }
                        i + 1
                    }
                    _ => 0,
                };
                Ok(next.to_le_bytes().to_vec())
            }
            Data::Hash(h) => {
                // An absent key restarts at the first.
                let next = match key {
                    Some(k) if h.contains_key(k) => h
                        .range::<[u8], _>((
                            core::ops::Bound::Excluded(k),
                            core::ops::Bound::Unbounded,
                        ))
                        .next(),
                    _ => h.iter().next(),
                };
                next.map(|(k, _)| k.clone()).ok_or(ENOENT)
            }
            Data::Queue(_) => Err(EINVAL),
        }
    }

    /// Where an array map's values start (contiguous).
    pub fn array_base(&self) -> Option<*mut u8> {
        match &*self.data.lock() {
            Data::Array(p) => Some(crate::phys_to_virt(p[0])),
            _ => None,
        }
    }

    /// bpf_map_lookup_elem from a program: the value's address, or 0.
    pub fn prog_lookup(&self, key: &[u8]) -> u64 {
        match &*self.data.lock() {
            Data::Array(p) => {
                let i = self.index(key);
                if i >= self.max_entries {
                    return 0;
                }
                crate::phys_to_virt(p[0]) as u64 + i as u64 * self.stride() as u64
            }
            Data::Hash(h) => h.get(key).map_or(0, |v| v.as_ptr() as u64),
            Data::Queue(_) => 0,
        }
    }

    /// bpf_map_delete_elem from a program.
    pub fn prog_delete(&self, key: &[u8]) -> i64 {
        match self.delete(key) {
            Ok(()) => 0,
            Err(e) => -(e.0 as i64),
        }
    }

    /// bpf_map_peek_elem / bpf_map_pop_elem into `out`.
    pub fn prog_take(&self, out: &mut [u8], pop: bool) -> i64 {
        let r = if pop { self.pop(&[]) } else { self.lookup(&[]) };
        match r {
            Ok(v) => {
                out.copy_from_slice(&v);
                0
            }
            Err(e) => -(e.0 as i64),
        }
    }

    pub fn info(&self) -> [u8; INFO_SIZE] {
        let mut b = [0u8; INFO_SIZE];
        for (o, v) in [
            (0, self.ty),
            (4, self.id),
            (8, self.key_size),
            (12, self.value_size),
            (16, self.max_entries),
            (20, self.flags),
        ] {
            b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        b[24..40].copy_from_slice(&self.name);
        b
    }

    fn memlock(&self) -> u64 {
        let n = match self.ty {
            ARRAY => self.max_entries as u64 * self.stride() as u64,
            _ => {
                self.max_entries as u64
                    * (self.key_size as u64 + self.value_size as u64 + 48).next_multiple_of(8)
            }
        };
        (n + 256).next_multiple_of(PAGE as u64)
    }
}

/// The fd's node: the map, shared with BPF_MAP_GET_FD_BY_ID's fds.
pub struct MapNode {
    pub map: Arc<Map>,
    ino: u64,
}

impl Node for MapNode {
    fn stat(&self) -> Stat {
        Stat {
            dev: 10,
            ino: self.ino,
            mode: 0o600,
            nlink: 1,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, _buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn mmap_check(&self, off: u64, len: u64) -> KResult<()> {
        let m = &self.map;
        if m.ty != ARRAY || m.flags & F_MMAPABLE == 0 {
            return Err(EINVAL);
        }
        let size = (m.max_entries as u64 * m.stride() as u64).next_multiple_of(PAGE as u64);
        if off + len > size {
            return Err(EINVAL);
        }
        Ok(())
    }
    fn get_page(&self, idx: u64) -> KResult<crate::mm::frame::Page> {
        match &*self.map.data.lock() {
            Data::Array(p) => {
                let p = p.get(idx as usize).ok_or(EINVAL)?;
                Ok(crate::mm::frame::Page::of(*p))
            }
            _ => Err(EINVAL),
        }
    }
    fn fdinfo(&self) -> String {
        let m = &self.map;
        alloc::format!(
            "map_type:\t{}\nkey_size:\t{}\nvalue_size:\t{}\nmax_entries:\t{}\nmap_flags:\t{:#x}\nmap_extra:\t0x0\nmemlock:\t{}\nmap_id:\t{}\nfrozen:\t{}\n",
            m.ty,
            m.key_size,
            m.value_size,
            m.max_entries,
            m.flags,
            m.memlock(),
            m.id,
            m.frozen.load(Ordering::Relaxed) as u32,
        )
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl MapNode {
    /// mmap(2) of the map: shared only; writable not once frozen.
    pub fn mmap_prep(&self, shared: bool, write: bool) -> KResult<()> {
        if !shared {
            return Err(EINVAL);
        }
        if write {
            if self.map.frozen.load(Ordering::SeqCst) {
                return Err(EPERM);
            }
            self.map.write_mapped.store(true, Ordering::SeqCst);
        }
        Ok(())
    }
}

/// The map behind `fd` and the fd (its mode is the syscall-side access).
pub fn map_of(fd: i32) -> KResult<(Arc<File>, Arc<Map>)> {
    let f = sfs::file(fd)?;
    let m = f
        .node
        .as_any()
        .downcast_ref::<MapNode>()
        .ok_or(EINVAL)?
        .map
        .clone();
    Ok((f, m))
}

fn install(m: Arc<Map>, mode: u32) -> KResult<u64> {
    let ino = crate::fs::procfs_ino();
    let node = Arc::new(MapNode { map: m, ino });
    sfs::install_fd(File::new(node, mode, "anon_inode:bpf-map".into()), true)
}

fn mode_of(flags: u32) -> u32 {
    if flags & F_RDONLY != 0 {
        crate::fd::O_RDONLY
    } else if flags & F_WRONLY != 0 {
        crate::fd::O_WRONLY
    } else {
        crate::fd::O_RDWR
    }
}

/// bpf_obj_name_cpy: letters, digits, '_' and '.', NUL-terminated.
pub fn name_ok(n: &[u8]) -> bool {
    let Some(end) = n.iter().position(|&c| c == 0) else {
        return false;
    };
    n[..end]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.')
}

pub fn create(a: &Attr) -> KResult<u64> {
    a.check(100)?;
    let (ty, ks, vs, max, flags) = (a.u32(0), a.u32(4), a.u32(8), a.u32(12), a.u32(16));
    let mut name = [0u8; 16];
    name.copy_from_slice(&a.0[28..44]);
    if !name_ok(&name) {
        return Err(EINVAL);
    }
    if flags & F_RDONLY != 0 && flags & F_WRONLY != 0
        || flags & F_RDONLY_PROG != 0 && flags & F_WRONLY_PROG != 0
    {
        return Err(EINVAL);
    }
    let allowed = match ty {
        ARRAY => F_NUMA_NODE | F_MMAPABLE | F_INNER_MAP | ACCESS,
        HASH => F_NO_PREALLOC | F_NUMA_NODE | F_ZERO_SEED | ACCESS,
        QUEUE | STACK => F_NUMA_NODE | ACCESS,
        _ => return Err(EINVAL),
    };
    if flags & !allowed != 0 || max == 0 {
        return Err(EINVAL);
    }
    let data = match ty {
        ARRAY => {
            if ks != 4 || vs == 0 {
                return Err(EINVAL);
            }
            if vs > MAX_VALUE {
                return Err(E2BIG);
            }
            let total = max as u64 * vs.next_multiple_of(8) as u64;
            if total > 1 << 30 {
                return Err(ENOMEM);
            }
            // Contiguous, so programs can index values directly.
            let n = total.div_ceil(PAGE as u64) as usize;
            let base = frame::alloc_contig(n, PAGE).ok_or(ENOMEM)?;
            unsafe { core::ptr::write_bytes(crate::phys_to_virt(base), 0, n * PAGE) };
            Data::Array((0..n as u64).map(|i| base + i * PAGE as u64).collect())
        }
        HASH => {
            if ks == 0 || vs == 0 {
                return Err(EINVAL);
            }
            if ks > MAX_KEY || vs > MAX_VALUE {
                return Err(E2BIG);
            }
            Data::Hash(BTreeMap::new())
        }
        _ => {
            if ks != 0 || vs == 0 {
                return Err(EINVAL);
            }
            if vs > MAX_VALUE {
                return Err(E2BIG);
            }
            Data::Queue(VecDeque::new())
        }
    };
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let m = Arc::new(Map {
        ty,
        key_size: ks,
        value_size: vs,
        max_entries: max,
        flags,
        name,
        id,
        frozen: AtomicBool::new(false),
        write_mapped: AtomicBool::new(false),
        data: SpinLock::new(data),
    });
    MAPS.lock().insert(id, Arc::downgrade(&m));
    install(m, mode_of(flags))
}

/// The key at attr.key (none for queue and stack maps).
fn key(m: &Map, a: &Attr) -> KResult<Vec<u8>> {
    if m.key_size == 0 {
        return Ok(Vec::new());
    }
    uaccess::read_vec(a.u64(8), m.key_size as usize)
}

pub fn lookup(a: &Attr) -> KResult<u64> {
    a.check(32)?;
    let (f, m) = map_of(a.u32(0) as i32)?;
    let flags = a.u64(24);
    if flags & !BPF_F_LOCK != 0 || flags & BPF_F_LOCK != 0 {
        return Err(EINVAL);
    }
    if !f.readable() {
        return Err(EPERM);
    }
    let k = key(&m, a)?;
    let v = m.lookup(&k)?;
    uaccess::write_bytes(a.u64(16), &v)?;
    Ok(0)
}

fn writable(f: &File, m: &Map) -> KResult<()> {
    if !f.writable() || m.frozen.load(Ordering::SeqCst) {
        return Err(EPERM);
    }
    Ok(())
}

pub fn update(a: &Attr) -> KResult<u64> {
    a.check(32)?;
    let (f, m) = map_of(a.u32(0) as i32)?;
    writable(&f, &m)?;
    let k = key(&m, a)?;
    let v = uaccess::read_vec(a.u64(16), m.value_size as usize)?;
    m.update(&k, &v, a.u64(24))?;
    Ok(0)
}

pub fn delete(a: &Attr) -> KResult<u64> {
    a.check(32)?;
    let (f, m) = map_of(a.u32(0) as i32)?;
    writable(&f, &m)?;
    let k = key(&m, a)?;
    m.delete(&k)?;
    Ok(0)
}

pub fn next_key(a: &Attr) -> KResult<u64> {
    a.check(24)?;
    let (f, m) = map_of(a.u32(0) as i32)?;
    if !f.readable() {
        return Err(EPERM);
    }
    if m.key_size == 0 {
        return Err(EINVAL);
    }
    let k = match a.u64(8) {
        0 => None,
        p => Some(uaccess::read_vec(p, m.key_size as usize)?),
    };
    let n = m.next_key(k.as_deref())?;
    uaccess::write_bytes(a.u64(16), &n)?;
    Ok(0)
}

pub fn lookup_and_delete(a: &Attr) -> KResult<u64> {
    a.check(32)?;
    let (f, m) = map_of(a.u32(0) as i32)?;
    if a.u64(24) != 0 {
        return Err(EINVAL);
    }
    if !f.readable() {
        return Err(EPERM);
    }
    writable(&f, &m)?;
    let k = key(&m, a)?;
    let v = m.pop(&k)?;
    uaccess::write_bytes(a.u64(16), &v)?;
    Ok(0)
}

pub fn freeze(a: &Attr) -> KResult<u64> {
    a.check(4)?;
    let (f, m) = map_of(a.u32(0) as i32)?;
    if !f.writable() {
        return Err(EPERM);
    }
    if m.write_mapped.load(Ordering::SeqCst) {
        return Err(EBUSY);
    }
    if m.frozen.swap(true, Ordering::SeqCst) {
        return Err(EPERM);
    }
    Ok(0)
}

/// BPF_MAP_GET_NEXT_ID: the smallest live map ID above start_id.
pub fn next_id(a: &Attr, uattr: u64) -> KResult<u64> {
    a.check(8)?;
    if !crate::task::cred::capable(crate::task::cred::CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    let start = a.u32(0);
    let next = MAPS
        .lock()
        .range(start.saturating_add(1)..)
        .find(|(_, w)| w.strong_count() > 0)
        .map(|(id, _)| *id)
        .ok_or(ENOENT)?;
    if start == u32::MAX {
        return Err(ENOENT);
    }
    uaccess::write::<u32>(uattr + 4, next)?;
    Ok(0)
}

/// BPF_MAP_GET_FD_BY_ID: a new fd for a live map; open_flags picks
/// read-only or write-only access.
pub fn fd_by_id(a: &Attr) -> KResult<u64> {
    a.check(16)?;
    if !crate::task::cred::capable(crate::task::cred::CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    let of = a.u32(8);
    if of & !(F_RDONLY | F_WRONLY) != 0 || of == F_RDONLY | F_WRONLY {
        return Err(EINVAL);
    }
    let m = MAPS
        .lock()
        .get(&a.u32(0))
        .and_then(|w| w.upgrade())
        .ok_or(ENOENT)?;
    install(m, mode_of(of))
}

const _: () = assert!(ATTR_SIZE >= 100);
