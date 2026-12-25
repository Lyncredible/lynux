//! binfmt_misc, as Linux 7.0's fs/binfmt_misc.c: a filesystem (usually at
//! /proc/sys/fs/binfmt_misc) whose `register` file adds interpreters for
//! files matched by magic bytes or by extension, `status` turns them all
//! on or off, and a file per entry shows or changes it. exec consults the
//! entries before `#!` and ELF (resolve_script). One instance: Linux's are
//! per user namespace. The entries last while it is mounted or open.
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

const BINFMTFS_MAGIC: u64 = 0x4249_4e4d;
/// BINPRM_BUF_SIZE: the bytes of a file magic can match.
pub const BUF: usize = 256;
const MAX_REGISTER_LENGTH: usize = 1920;
const P: u8 = 1; // MISC_FMT_PRESERVE_ARGV0
const O: u8 = 2; // MISC_FMT_OPEN_BINARY
const C: u8 = 4; // MISC_FMT_CREDENTIALS
const F: u8 = 8; // MISC_FMT_OPEN_FILE

/// A registered interpreter.
pub struct Entry {
    name: String,
    enabled: AtomicBool,
    /// Magic (offset, bytes, mask), or None: by extension.
    magic: Option<(usize, Vec<u8>, Option<Vec<u8>>)>,
    ext: Vec<u8>,
    interp: String,
    flags: u8,
    /// F: the interpreter, opened at registration, and its name.
    file: Option<(Arc<dyn Node>, Arc<crate::fs::live::LivePath>)>,
    ino: u64,
    born: Timespec,
}

/// The instance: its entries, newest first.
struct Inst {
    enabled: AtomicBool,
    entries: SpinLock<Vec<Arc<Entry>>>,
    dev: u64,
    /// The root's, status's and register's inode numbers.
    ino: [u64; 3],
    born: Timespec,
}

static INST: SpinLock<Weak<Inst>> = SpinLock::new(Weak::new());
/// Linux's binfmt_misc is a module, registered on its first mount; until
/// then /proc/filesystems doesn't list it.
pub static LOADED: AtomicBool = AtomicBool::new(false);

/// A mount: the existing instance, or a new one, enabled.
pub fn mount() -> (Arc<dyn Node>, u64) {
    LOADED.store(true, Ordering::Relaxed);
    let mut g = INST.lock();
    let inst = g.upgrade().unwrap_or_else(|| {
        let i = Arc::new(Inst {
            enabled: AtomicBool::new(true),
            entries: SpinLock::new(Vec::new()),
            dev: crate::fs::tmpfs::new_dev(),
            ino: [procfs_ino(), procfs_ino(), procfs_ino()],
            born: Timespec::now(),
        });
        *g = Arc::downgrade(&i);
        i
    });
    let dev = inst.dev;
    (Arc::new(Root(inst)), dev)
}

/// What an exec does with a file an entry matched.
pub struct Handler {
    pub interp: String,
    /// F: the interpreter opened at registration, and its name.
    pub file: Option<(Arc<dyn Node>, Arc<crate::fs::live::LivePath>)>,
    pub preserve_argv0: bool,
    pub open_binary: bool,
    pub credentials: bool,
}

/// The newest enabled entry matching a file named `path` that starts with
/// `head` (BUF bytes, zero past the end), if binfmt_misc is enabled
/// (search_binfmt_handler).
pub fn find(head: &[u8; BUF], path: &str) -> Option<Handler> {
    let inst = INST.lock().upgrade()?;
    if !inst.enabled.load(Ordering::Relaxed) {
        return None;
    }
    let ext = path.rfind('.').map(|i| &path.as_bytes()[i + 1..]);
    let entries = inst.entries.lock();
    let e = entries.iter().find(|e| {
        if !e.enabled.load(Ordering::Relaxed) {
            return false;
        }
        match &e.magic {
            None => ext == Some(&e.ext[..]),
            Some((off, m, mask)) => m.iter().enumerate().all(|(j, &b)| {
                let k = mask.as_ref().map_or(0xff, |k| k[j]);
                (head[off + j] ^ b) & k == 0
            }),
        }
    })?;
    Some(Handler {
        interp: e.interp.clone(),
        file: e.file.clone(),
        preserve_argv0: e.flags & P != 0,
        open_binary: e.flags & O != 0,
        credentials: e.flags & C != 0,
    })
}

/// The index of `del` from `p`, or None at a NUL first (strchr).
fn strchr(b: &[u8], p: usize, del: u8) -> Option<usize> {
    for (i, &c) in b.iter().enumerate().skip(p) {
        if c == del {
            return Some(i);
        }
        if c == 0 {
            return None;
        }
    }
    None
}

/// scanarg: a field up to `del`, `\x` followed by two hex digits; the
/// field's range and where the next starts.
fn scanarg(b: &[u8], mut p: usize, del: u8) -> Option<(usize, usize, usize)> {
    let start = p;
    loop {
        let c = *b.get(p)?;
        p += 1;
        if c == del {
            return Some((start, p - 1, p));
        }
        if c == b'\\' && b.get(p) == Some(&b'x') {
            p += 1;
            for _ in 0..2 {
                let h = *b.get(p)?;
                p += 1;
                if !h.is_ascii_hexdigit() {
                    return None;
                }
            }
        }
    }
}

/// string_unescape_inplace(UNESCAPE_HEX), up to the first NUL.
fn unescape(raw: &[u8]) -> Vec<u8> {
    let raw = &raw[..raw.iter().position(|&c| c == 0).unwrap_or(raw.len())];
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && raw.get(i + 1) == Some(&b'x') {
            if let Some(h) = raw.get(i + 2).and_then(|&c| hex(c)) {
                let mut v = h;
                i += 3;
                if let Some(l) = raw.get(i).and_then(|&c| hex(c)) {
                    v = v << 4 | l;
                    i += 1;
                }
                out.push(v);
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

/// kstrtoint(s, 10): an optional sign, digits, an optional newline.
fn kstrtoint(s: &[u8]) -> Option<i32> {
    let s = s.strip_suffix(b"\n").unwrap_or(s);
    let (neg, d) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if d.is_empty() || !d.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut v: i64 = 0;
    for &c in d {
        v = v.checked_mul(10)?.checked_add((c - b'0') as i64)?;
        if v > i32::MAX as i64 + 1 {
            return None;
        }
    }
    let v = if neg { -v } else { v };
    i32::try_from(v).ok()
}

/// create_entry: `:name:type:offset:magic:mask:interpreter:flags`, the
/// first byte choosing the delimiter.
fn parse(buf: &[u8]) -> KResult<Entry> {
    if buf.len() < 11 || buf.len() > MAX_REGISTER_LENGTH {
        return Err(EINVAL);
    }
    let del = buf[0];
    // Padded with the delimiter, as Linux, to simplify the parsing.
    let mut b = buf.to_vec();
    b.extend([del; 8]);
    let utf8 = |s: &[u8]| {
        core::str::from_utf8(s)
            .map(str::to_string)
            .map_err(|_| EINVAL)
    };
    let mut p = 1;
    let q = strchr(&b, p, del).ok_or(EINVAL)?;
    let name = &b[p..q];
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
        return Err(EINVAL);
    }
    let name = utf8(name)?;
    p = q + 1;
    let is_magic = match b[p] {
        b'E' => false,
        b'M' => true,
        _ => return Err(EINVAL),
    };
    p += 1;
    if b[p] != del {
        return Err(EINVAL);
    }
    p += 1;
    let mut magic = None;
    let mut ext = Vec::new();
    if is_magic {
        let s = strchr(&b, p, del).ok_or(EINVAL)?;
        let mut offset = 0;
        if p != s {
            offset = kstrtoint(&b[p..s]).filter(|&o| o >= 0).ok_or(EINVAL)? as usize;
        }
        p = s + 1;
        let (ms, me, next) = scanarg(&b, p, del).ok_or(EINVAL)?;
        if me == ms || b[ms] == 0 {
            return Err(EINVAL);
        }
        let (ks, ke, next) = scanarg(&b, next, del).ok_or(EINVAL)?;
        p = next;
        let m = unescape(&b[ms..me]);
        let mask = if ke == ks || b[ks] == 0 {
            None
        } else {
            let k = unescape(&b[ks..ke]);
            if k.len() != m.len() {
                return Err(EINVAL);
            }
            Some(k)
        };
        if m.len() > BUF || BUF - m.len() < offset {
            return Err(EINVAL);
        }
        magic = Some((offset, m, mask));
    } else {
        p = strchr(&b, p, del).ok_or(EINVAL)? + 1;
        let q = strchr(&b, p, del).ok_or(EINVAL)?;
        ext = b[p..q].to_vec();
        if ext.is_empty() || ext.contains(&b'/') {
            return Err(EINVAL);
        }
        p = strchr(&b, q + 1, del).ok_or(EINVAL)? + 1;
    }
    let q = strchr(&b, p, del).ok_or(EINVAL)?;
    let interp = &b[p..q];
    if interp.is_empty() {
        return Err(EINVAL);
    }
    let interp = utf8(interp)?;
    p = q + 1;
    let mut flags = 0;
    loop {
        flags |= match b[p] {
            b'P' => P,
            b'O' => O,
            b'C' => C | O,
            b'F' => F,
            _ => break,
        };
        p += 1;
    }
    if b[p] == b'\n' {
        p += 1;
    }
    if p != buf.len() {
        return Err(EINVAL);
    }
    Ok(Entry {
        name,
        enabled: AtomicBool::new(true),
        magic,
        ext,
        interp,
        flags,
        file: None,
        ino: procfs_ino(),
        born: Timespec::now(),
    })
}

/// parse_command: 1 disable, 2 enable, 3 remove; None: an empty write.
fn command(buf: &[u8]) -> KResult<Option<u8>> {
    if buf.len() > 3 {
        return Err(EINVAL);
    }
    let s = buf.strip_suffix(b"\n").unwrap_or(buf);
    match (buf.len(), s) {
        (0, _) => Ok(None),
        (_, b"0") => Ok(Some(1)),
        (_, b"1") => Ok(Some(2)),
        (_, b"-1") => Ok(Some(3)),
        _ => Err(EINVAL),
    }
}

/// entry_status.
fn status(e: &Entry) -> String {
    let st = if e.enabled.load(Ordering::Relaxed) {
        "enabled"
    } else {
        "disabled"
    };
    let mut s = format!("{st}\ninterpreter {}\nflags: ", e.interp);
    for (f, c) in [(P, 'P'), (O, 'O'), (C, 'C'), (F, 'F')] {
        if e.flags & f != 0 {
            s.push(c);
        }
    }
    s.push('\n');
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    match &e.magic {
        None => s += &format!("extension .{}\n", String::from_utf8_lossy(&e.ext)),
        Some((off, m, mask)) => {
            s += &format!("offset {off}\nmagic {}", hex(m));
            if let Some(k) = mask {
                s += &format!("\nmask {}", hex(k));
            }
            s.push('\n');
        }
    }
    s
}

/// open_exec for F: the interpreter, as the registering task.
fn open_interp(path: &str) -> KResult<(Arc<dyn Node>, Arc<crate::fs::live::LivePath>)> {
    let t = crate::task::current();
    let fsx = t.fs().lock().clone();
    let r = crate::fs::path::resolve(&fsx.root, &fsx.cwd, path, true)?;
    crate::fs::perm::may_exec(&*r.node, r.mnt.get())?;
    Ok((r.node, crate::fs::live::LivePath::new_on(r.path, r.mnt)))
}

struct Root(Arc<Inst>);

enum What {
    Status,
    Register,
    Entry(Arc<Entry>),
}

struct File {
    inst: Arc<Inst>,
    what: What,
    ino: u64,
}

impl Root {
    fn file(&self, what: What, ino: u64) -> Arc<dyn Node> {
        Arc::new(File {
            inst: self.0.clone(),
            what,
            ino,
        })
    }
}

impl Node for Root {
    fn stat(&self) -> Stat {
        Stat {
            dev: self.0.dev,
            ino: self.0.ino[0],
            mode: S_IFDIR | 0o755,
            nlink: 2,
            atime: self.0.born,
            mtime: self.0.born,
            ctime: self.0.born,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn statfs(&self) -> Option<StatFs> {
        Some(StatFs {
            magic: BINFMTFS_MAGIC,
            bsize: 4096,
            namelen: 255,
            ..Default::default()
        })
    }
    fn lookup(&self, name: &str) -> KResult<Arc<dyn Node>> {
        match name {
            "status" => Ok(self.file(What::Status, self.0.ino[1])),
            "register" => Ok(self.file(What::Register, self.0.ino[2])),
            _ => {
                let e = self
                    .0
                    .entries
                    .lock()
                    .iter()
                    .find(|e| e.name == name)
                    .cloned();
                let e = e.ok_or(ENOENT)?;
                let ino = e.ino;
                Ok(self.file(What::Entry(e), ino))
            }
        }
    }
    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        let mut v = alloc::vec![
            DirEntry {
                name: "status".to_string(),
                ino: self.0.ino[1],
                kind: Kind::File,
                cookie: 0
            },
            DirEntry {
                name: "register".to_string(),
                ino: self.0.ino[2],
                kind: Kind::File,
                cookie: 0
            },
        ];
        for e in self.0.entries.lock().iter() {
            v.push(DirEntry {
                name: e.name.clone(),
                ino: e.ino,
                kind: Kind::File,
                cookie: 0,
            });
        }
        Ok(v)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl Node for File {
    fn stat(&self) -> Stat {
        let (mode, born) = match &self.what {
            What::Status => (0o644, self.inst.born),
            What::Register => (0o200, self.inst.born),
            What::Entry(e) => (0o644, e.born),
        };
        Stat {
            dev: self.inst.dev,
            ino: self.ino,
            mode: S_IFREG | mode,
            nlink: 1,
            atime: born,
            mtime: born,
            ctime: born,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let s = match &self.what {
            What::Register => return Err(EINVAL),
            What::Status => {
                let on = self.inst.enabled.load(Ordering::Relaxed);
                (if on { "enabled\n" } else { "disabled\n" }).to_string()
            }
            What::Entry(e) => status(e),
        };
        let s = s.as_bytes();
        let off = (off as usize).min(s.len());
        let n = buf.len().min(s.len() - off);
        buf[..n].copy_from_slice(&s[off..off + n]);
        Ok(n)
    }
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        match &self.what {
            What::Register => {
                let mut e = parse(buf)?;
                if e.flags & F != 0 {
                    e.file = Some(open_interp(&e.interp)?);
                }
                let mut l = self.inst.entries.lock();
                // The fixed files' names are taken too (simple_start_creating).
                if e.name == "status" || e.name == "register" || l.iter().any(|x| x.name == e.name)
                {
                    return Err(EEXIST);
                }
                l.insert(0, Arc::new(e));
            }
            What::Status => match command(buf)? {
                None => return Ok(0),
                Some(1) => self.inst.enabled.store(false, Ordering::Relaxed),
                Some(2) => self.inst.enabled.store(true, Ordering::Relaxed),
                _ => self.inst.entries.lock().clear(),
            },
            What::Entry(e) => match command(buf)? {
                None => return Ok(0),
                Some(1) => e.enabled.store(false, Ordering::Relaxed),
                Some(2) => e.enabled.store(true, Ordering::Relaxed),
                _ => self.inst.entries.lock().retain(|x| !Arc::ptr_eq(x, e)),
            },
        }
        Ok(buf.len())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
