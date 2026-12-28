//! ext2/ext3/ext4 filesystem on a block device.
//!
//! ext4: extents (read and write), 64-bit descriptors (volumes below 2^32
//! blocks), flex_bg, uninitialized groups and metadata checksums (crc32c).
//! All updates are written through synchronously (data and metadata), so an
//! ext3 journal is never needed for our own writes: it is replayed on mount if
//! the volume needs recovery and is otherwise left empty, which keeps the
//! volume valid for Linux and e2fsck. Indexed (htree) directories are read
//! linearly; modifying one clears its index flag, as old ext2 drivers did.
//! One spinlock guards the whole filesystem (I/O is polled and never sleeps).
use super::*;
use crate::blk::{Disk, SECTOR};
use crate::errno::*;
use crate::mm::frame;
use crate::phys_to_virt;
use crate::sync::SpinLock;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;

const MAGIC: u16 = 0xEF53;
const ROOT_INO: u32 = 2;
const PAGE: usize = 4096;

const COMPAT_HAS_JOURNAL: u32 = 0x4;
const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_RECOVER: u32 = 0x4;
const INCOMPAT_EXTENTS: u32 = 0x40;
const INCOMPAT_64BIT: u32 = 0x80;
const INCOMPAT_FLEX_BG: u32 = 0x200;
const INCOMPAT_CSUM_SEED: u32 = 0x2000;
const INCOMPAT_OK: u32 = INCOMPAT_FILETYPE
    | INCOMPAT_RECOVER
    | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT
    | INCOMPAT_FLEX_BG
    | INCOMPAT_CSUM_SEED;
const RO_SPARSE_SUPER: u32 = 0x1;
const RO_LARGE_FILE: u32 = 0x2;
const RO_METADATA_CSUM: u32 = 0x400;
const RO_OK: u32 = RO_SPARSE_SUPER
    | RO_LARGE_FILE
    | 0x4 /* btree_dir */
    | 0x8 /* huge_file */
    | 0x20 /* dir_nlink */
    | 0x40 /* extra_isize */
    | RO_METADATA_CSUM;

// Group descriptor fields.
const G_BLOCK_BITMAP: usize = 0;
const G_INODE_BITMAP: usize = 4;
const G_INODE_TABLE: usize = 8;
const G_FREE_BLOCKS: usize = 12;
const G_FREE_INODES: usize = 14;
const G_USED_DIRS: usize = 16;
const G_FLAGS: usize = 18;
const G_BBM_CSUM: usize = 24;
const G_IBM_CSUM: usize = 26;
const G_ITABLE_UNUSED: usize = 28;
const G_CSUM: usize = 30;
const G_BBM_CSUM_HI: usize = 56;
const G_IBM_CSUM_HI: usize = 58;
const BG_INODE_UNINIT: u16 = 1;
const BG_BLOCK_UNINIT: u16 = 2;

const INDEX_FL: u32 = 0x1000;
const EXTENTS_FL: u32 = 0x80000;
const JOURNAL_DATA_FL: u32 = 0x4000;
const CASEFOLD_FL: u32 = 0x4000_0000;
const DAX_FL: u32 = 0x200_0000;
/// Flags that exclude DAX: verity, encrypt, journal_data, inline_data.
const DAX_EXCL: u32 = 0x1010_0800 | JOURNAL_DATA_FL;
/// EXT4_FL_USER_VISIBLE and EXT4_FL_USER_MODIFIABLE.
const FL_VISIBLE: u32 = 0x725b_dfff;
const FL_MODIFIABLE: u32 = 0x624b_c0ff;
/// EXT4_FL_INHERITED.
const FL_INHERITED: u32 = 0x6201_c4cf;

/// The flags a file of `kind` can have (ext4_mask_flags).
fn mask_flags(kind: Kind, flags: u32) -> u32 {
    match kind {
        Kind::Dir => flags,
        // Not DIRSYNC, TOPDIR, PROJINHERIT and CASEFOLD.
        Kind::File => flags & !0x6003_0000,
        _ => flags & (super::attr::NODUMP_FL | super::attr::NOATIME_FL),
    }
}
const STATE_VALID: u16 = 1;

// Superblock field offsets.
const S_INODES: usize = 0;
const S_BLOCKS: usize = 4;
const S_FREE_BLOCKS: usize = 12;
const S_FREE_INODES: usize = 16;
const S_FIRST_DATA: usize = 20;
const S_LOG_BS: usize = 24;
const S_BPG: usize = 32;
const S_IPG: usize = 40;
const S_MTIME: usize = 44;
const S_WTIME: usize = 48;
const S_MNT_COUNT: usize = 52;
const S_STATE: usize = 58;
const S_REV: usize = 76;
const S_FIRST_INO: usize = 84;
const S_INODE_SIZE: usize = 88;
const S_COMPAT: usize = 92;
const S_INCOMPAT: usize = 96;
const S_RO_COMPAT: usize = 100;
const S_UUID: usize = 104;
const S_RESERVED_GDT: usize = 206;
const S_JOURNAL_INUM: usize = 224;
const S_LAST_ORPHAN: usize = 232;
const S_DESC_SIZE: usize = 254;
const S_BLOCKS_HI: usize = 336;
const S_CSUM_SEED: usize = 624;
const S_CSUM: usize = 1020;

// Inode field offsets.
const I_MODE: usize = 0;
const I_UID: usize = 2;
const I_SIZE: usize = 4;
const I_ATIME: usize = 8;
const I_CTIME: usize = 12;
const I_MTIME: usize = 16;
const I_DTIME: usize = 20;
const I_GID: usize = 24;
const I_LINKS: usize = 26;
const I_BLOCKS: usize = 28;
const I_FLAGS: usize = 32;
/// i_flags: accesses are not recorded.
const NOATIME_FL: u32 = 0x80;
const I_BLOCK: usize = 40;
const I_FILE_ACL: usize = 104;
const I_SIZE_HIGH: usize = 108;
const I_BLOCKS_HI: usize = 116;
const I_UID_HIGH: usize = 120;
const I_GID_HIGH: usize = 122;
const I_CSUM_LO: usize = 124;
const I_EXTRA_ISIZE: usize = 128;
const I_CSUM_HI: usize = 130;
/// ext4 creation time (i_crtime), its extra field at 148.
const I_CRTIME: usize = 144;

const EXT_MAGIC: u16 = 0xF30A;
/// Longest initialized extent (longer lengths mark unwritten ones).
const EXT_INIT_MAX: u32 = 32768;

// Extended attributes (external block, plus read-only in-inode area).
const XATTR_MAGIC: u32 = 0xEA02_0000;
const COMPAT_EXT_ATTR: u32 = 0x8;

/// (name index, name without prefix, value)
type Xa = (u8, Vec<u8>, Vec<u8>);

fn xattr_split(name: &str) -> Option<(u8, &str)> {
    for (pre, i) in [("user.", 1), ("trusted.", 4), ("security.", 6)] {
        if let Some(n) = name.strip_prefix(pre) {
            return Some((i, n));
        }
    }
    match name {
        "system.posix_acl_access" => Some((2, "")),
        "system.posix_acl_default" => Some((3, "")),
        _ => None,
    }
}

fn xattr_join(i: u8, n: &[u8]) -> Option<String> {
    let pre = match i {
        1 => "user.",
        2 => return Some("system.posix_acl_access".into()),
        3 => return Some("system.posix_acl_default".into()),
        4 => "trusted.",
        6 => "security.",
        7 => "system.",
        _ => return None,
    };
    Some(alloc::format!("{}{}", pre, core::str::from_utf8(n).ok()?))
}

/// ext2_xattr_hash_entry (name chars as signed char, as Linux on x86).
fn xattr_hash(name: &[u8], value: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &c in name {
        h = (h << 5) ^ (h >> 27) ^ (c as i8 as i32 as u32);
    }
    for w in value.chunks(4) {
        let mut b = [0u8; 4];
        b[..w.len()].copy_from_slice(w);
        h = (h << 16) ^ (h >> 16) ^ u32::from_le_bytes(b);
    }
    h
}

/// Entries starting at `start` (value offsets relative to `base`), up to `end`.
fn xattr_parse(buf: &[u8], start: usize, base: usize, end: usize) -> KResult<Vec<Xa>> {
    let mut v = Vec::new();
    let mut off = start;
    while off + 4 <= end && g32(buf, off) != 0 {
        if off + 16 > end {
            return Err(EIO);
        }
        let nl = buf[off] as usize;
        let idx = buf[off + 1];
        let voff = g16(buf, off + 2) as usize;
        let vinum = g32(buf, off + 4);
        let vsize = g32(buf, off + 8) as usize;
        if vinum != 0 || off + 16 + nl > end || base + voff + vsize > end {
            return Err(EIO);
        }
        v.push((
            idx,
            buf[off + 16..off + 16 + nl].to_vec(),
            buf[base + voff..base + voff + vsize].to_vec(),
        ));
        off += (16 + nl + 3) & !3;
    }
    Ok(v)
}

/// CRC-32C (Castagnoli), reflected, without the final inversion (as Linux's
/// crc32c(), which ext4 and jbd2 use).
const CRC32C: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

fn crc32c(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c = CRC32C[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c
}

fn g16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn g32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn p16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn p32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}
fn now() -> u32 {
    Timespec::now().sec as u32
}

/// Offset of the nanosecond field for timestamp `off`, if the inode has one
/// (large inodes: `(nsec << 2) | epoch bits`).
fn time_extra(r: &[u8], off: usize) -> Option<usize> {
    let x = match off {
        I_CTIME => 132,
        I_MTIME => 136,
        I_ATIME => 140,
        I_CRTIME => 148,
        _ => return None,
    };
    (r.len() >= x + 4 && 128 + g16(r, I_EXTRA_ISIZE) as usize >= x + 4).then_some(x)
}

/// EXT4_FITS_IN_INODE: whether the 4-byte field at `off` is within the
/// inode's extra space.
fn fits(r: &[u8], off: usize) -> bool {
    r.len() >= off + 4 && 128 + g16(r, I_EXTRA_ISIZE) as usize >= off + 4
}

fn put_time(r: &mut [u8], off: usize, ts: Timespec) {
    p32(r, off, ts.sec as u32);
    if let Some(x) = time_extra(r, off) {
        let epoch = ((ts.sec - (ts.sec as i32 as i64)) >> 32) as u32 & 3;
        p32(r, x, (ts.nsec as u32) << 2 | epoch);
    }
}

fn get_time(r: &[u8], off: usize) -> Timespec {
    let mut sec = g32(r, off) as i32 as i64;
    let mut nsec = 0;
    if let Some(x) = time_extra(r, off) {
        let e = g32(r, x);
        sec += ((e & 3) as i64) << 32;
        nsec = (e >> 2) as i64;
    }
    Timespec { sec, nsec }
}

fn ftype(k: Kind) -> u8 {
    match k {
        Kind::File => 1,
        Kind::Dir => 2,
        Kind::CharDev => 3,
        Kind::BlockDev => 4,
        Kind::Fifo => 5,
        Kind::Socket => 6,
        Kind::Symlink => 7,
    }
}

/// Group 0, 1 and powers of 3, 5, 7 hold superblock backups (sparse_super).
fn has_super(g: u32, sparse: bool) -> bool {
    if !sparse || g <= 1 {
        return true;
    }
    for p in [3u32, 5, 7] {
        let mut x = p;
        while x < g {
            x *= p;
        }
        if x == g {
            return true;
        }
    }
    false
}

/// An extent: logical start, length, unwritten, physical start; where it
/// was loaded from (leaf block, 0 for the inode, and slot).
#[derive(Clone, Copy)]
struct Extent {
    first: u32,
    len: u32,
    uninit: bool,
    start: u32,
    at: (u32, usize),
}

/// Merge physically and logically contiguous extents of the same kind.
fn ext_merge(v: &mut Vec<Extent>) {
    let mut out: Vec<Extent> = Vec::with_capacity(v.len());
    for e in v.drain(..) {
        if let Some(p) = out.last_mut() {
            let max = if e.uninit {
                EXT_INIT_MAX - 1
            } else {
                EXT_INIT_MAX
            };
            if p.uninit == e.uninit
                && p.first + p.len == e.first
                && p.start + p.len == e.start
                && p.len + e.len <= max
            {
                p.len += e.len;
                continue;
            }
        }
        out.push(e);
    }
    *v = out;
}

/// Make block `lb` the start of an extent if it is inside one.
fn ext_split(v: &mut Vec<Extent>, lb: u32) {
    let i = v.partition_point(|e| e.first + e.len <= lb);
    if let Some(e) = v.get(i).copied().filter(|e| e.first < lb) {
        let n = lb - e.first;
        v[i].len = n;
        let rest = Extent {
            first: lb,
            len: e.len - n,
            start: e.start + n,
            ..e
        };
        v.insert(i + 1, rest);
    }
}

/// The pages a change took from a file's cache, for its mappings: all from
/// `from` on, or only those in `gone`, whose frames are held here.
#[derive(Default)]
struct Cut {
    from: Option<u64>,
    gone: BTreeMap<u64, u64>,
}

/// In-memory state of a live inode.
struct IData {
    raw: Vec<u8>,
    /// Page cache: page index -> physical frame (one reference held here).
    pages: BTreeMap<u64, u64>,
    /// Pages handed out to mmap: written back on fsync/sync/umount.
    mapped: bool,
    /// Pages may be in page tables (get_page gave some).
    faulted: bool,
}

struct DirEnt {
    lb: u64,
    off: usize,
    ino: u32,
    rec_len: usize,
    name: String,
    ft: u8,
}

pub struct Ext {
    disk: Arc<Disk>,
    ro: bool,
    bs: usize,
    groups: u32,
    ipg: u32,
    bpg: u32,
    isz: usize,
    first_data: u32,
    first_ino: u32,
    filetype: bool,
    /// Group descriptor size (32, or 64 with the 64bit feature).
    ds: usize,
    /// metadata_csum: the checksum seed.
    csum: Option<u32>,
    /// New files and directories use extents.
    extents: bool,
    sb: Vec<u8>,
    gdt: Vec<u8>,
    sb_dirty: bool,
    /// Metadata block cache (write-through, so entries are always clean).
    cache: BTreeMap<u32, Vec<u8>>,
    idata: BTreeMap<u32, IData>,
    /// O_TMPFILE inodes (link count 0) that linkat may still name.
    linkable: alloc::collections::BTreeSet<u32>,
}

pub struct Fs {
    pub dev: u64,
    pub e: SpinLock<Ext>,
    nodes: SpinLock<BTreeMap<u32, Weak<Inode>>>,
    /// Held (before `e`) while a file's size changes, until no mapping has
    /// the pages cut off.
    sizing: SpinLock<()>,
    me: Weak<Fs>,
}

pub struct Inode {
    fs: Arc<Fs>,
    ino: u32,
}

const CACHE_MAX: usize = 4096;

impl Ext {
    fn sectors(&self, b: u32) -> u64 {
        b as u64 * (self.bs / SECTOR) as u64
    }
    fn per(&self) -> u64 {
        (self.bs / 4) as u64
    }

    fn bread(&mut self, b: u32) -> KResult<Vec<u8>> {
        if b == 0 || b >= g32(&self.sb, S_BLOCKS) {
            return Err(EIO);
        }
        if let Some(v) = self.cache.get(&b) {
            return Ok(v.clone());
        }
        let mut v = vec![0u8; self.bs];
        self.disk.read(self.sectors(b), &mut v)?;
        if self.cache.len() >= CACHE_MAX {
            let k = *self.cache.keys().next().unwrap();
            self.cache.remove(&k);
        }
        self.cache.insert(b, v.clone());
        Ok(v)
    }

    fn bwrite(&mut self, b: u32, data: &[u8]) -> KResult<()> {
        if self.ro {
            return Err(EROFS);
        }
        self.disk.write(self.sectors(b), data)?;
        if let Some(v) = self.cache.get_mut(&b) {
            v.copy_from_slice(data);
        }
        Ok(())
    }

    // ---- group descriptors ----
    fn gd(&self, g: u32, off: usize) -> u32 {
        g32(&self.gdt, g as usize * self.ds + off)
    }
    fn gd16(&self, g: u32, off: usize) -> u16 {
        g16(&self.gdt, g as usize * self.ds + off)
    }
    fn gd16_set(&mut self, g: u32, off: usize, v: u16) {
        p16(&mut self.gdt, g as usize * self.ds + off, v);
    }
    /// Write group `g`'s descriptor (checksummed) to disk.
    fn gd_write(&mut self, g: u32) -> KResult<()> {
        let ds = self.ds;
        if let Some(seed) = self.csum {
            let o = g as usize * ds;
            let d = &self.gdt[o..o + ds];
            let mut c = crc32c(seed, &g.to_le_bytes());
            c = crc32c(c, &d[..G_CSUM]);
            c = crc32c(c, &[0, 0]);
            c = crc32c(c, &d[G_CSUM + 2..]);
            p16(&mut self.gdt, o + G_CSUM, c as u16);
        }
        // Write the descriptor-table block holding this entry.
        let blk = (g as usize * ds) / self.bs;
        let s = blk * self.bs;
        let mut b = vec![0u8; self.bs];
        let n = (self.gdt.len() - s).min(self.bs);
        b[..n].copy_from_slice(&self.gdt[s..s + n]);
        let gdt_block = self.first_data + 1 + blk as u32;
        // Keep bytes past the table (if any) as on disk.
        if n < self.bs {
            let old = self.bread(gdt_block)?;
            b[n..].copy_from_slice(&old[n..]);
        }
        self.bwrite(gdt_block, &b)
    }
    fn sb_add(&mut self, off: usize, d: i32) {
        let v = (g32(&self.sb, off) as i64 + d as i64) as u32;
        p32(&mut self.sb, off, v);
        self.sb_dirty = true;
    }

    fn sb_csum(&mut self) {
        if self.csum.is_some() {
            let c = crc32c(!0, &self.sb[..S_CSUM]);
            p32(&mut self.sb, S_CSUM, c);
        }
    }

    pub fn write_super(&mut self) -> KResult<()> {
        if self.ro {
            return Ok(());
        }
        p32(&mut self.sb, S_WTIME, now());
        self.sb_csum();
        self.disk.write_bytes(1024, &self.sb)?;
        self.sb_dirty = false;
        Ok(())
    }

    // ---- inodes ----
    fn iloc(&mut self, ino: u32) -> KResult<(u32, usize)> {
        if ino == 0 || ino > g32(&self.sb, S_INODES) {
            return Err(EIO);
        }
        let g = (ino - 1) / self.ipg;
        let idx = ((ino - 1) % self.ipg) as usize;
        let table = self.gd(g, G_INODE_TABLE);
        let byte = idx * self.isz;
        Ok((table + (byte / self.bs) as u32, byte % self.bs))
    }

    fn iread_disk(&mut self, ino: u32) -> KResult<Vec<u8>> {
        let (b, o) = self.iloc(ino)?;
        let blk = self.bread(b)?;
        Ok(blk[o..o + self.isz].to_vec())
    }

    fn raw(&mut self, ino: u32) -> KResult<&mut Vec<u8>> {
        if !self.idata.contains_key(&ino) {
            let raw = self.iread_disk(ino)?;
            self.idata.insert(
                ino,
                IData {
                    raw,
                    pages: BTreeMap::new(),
                    mapped: false,
                    faulted: false,
                },
            );
        }
        Ok(&mut self.idata.get_mut(&ino).unwrap().raw)
    }

    /// Per-inode checksum seed (directory, extent and inode checksums).
    fn iseed(&mut self, ino: u32) -> KResult<u32> {
        let seed = self.csum.unwrap_or(0);
        let generation = g32(self.raw(ino)?, 100);
        Ok(crc32c(
            crc32c(seed, &ino.to_le_bytes()),
            &generation.to_le_bytes(),
        ))
    }

    fn iwrite(&mut self, ino: u32) -> KResult<()> {
        let mut raw = self.raw(ino)?.clone();
        if self.csum.is_some() {
            let hi = self.isz > 128 && g16(&raw, I_EXTRA_ISIZE) >= 4;
            p16(&mut raw, I_CSUM_LO, 0);
            if hi {
                p16(&mut raw, I_CSUM_HI, 0);
            }
            let c = crc32c(self.iseed(ino)?, &raw);
            p16(&mut raw, I_CSUM_LO, c as u16);
            if hi {
                p16(&mut raw, I_CSUM_HI, (c >> 16) as u16);
            }
            *self.raw(ino)? = raw.clone();
        }
        let (b, o) = self.iloc(ino)?;
        let mut blk = self.bread(b)?;
        blk[o..o + self.isz].copy_from_slice(&raw);
        self.bwrite(b, &blk)
    }

    fn mode(&mut self, ino: u32) -> KResult<u16> {
        Ok(g16(self.raw(ino)?, I_MODE))
    }
    fn kind(&mut self, ino: u32) -> KResult<Kind> {
        Ok(Kind::from_mode(self.mode(ino)? as u32))
    }
    fn size(&mut self, ino: u32) -> KResult<u64> {
        let r = self.raw(ino)?;
        let lo = g32(r, I_SIZE) as u64;
        let hi = if Kind::from_mode(g16(r, I_MODE) as u32) == Kind::File {
            g32(r, I_SIZE_HIGH) as u64
        } else {
            0
        };
        Ok(lo | hi << 32)
    }
    fn set_size(&mut self, ino: u32, sz: u64) -> KResult<()> {
        let large = sz > 0x7fff_ffff;
        let r = self.raw(ino)?;
        p32(r, I_SIZE, sz as u32);
        if Kind::from_mode(g16(r, I_MODE) as u32) == Kind::File {
            p32(r, I_SIZE_HIGH, (sz >> 32) as u32);
        }
        if large && g32(&self.sb, S_RO_COMPAT) & RO_LARGE_FILE == 0 {
            let v = g32(&self.sb, S_RO_COMPAT) | RO_LARGE_FILE;
            p32(&mut self.sb, S_RO_COMPAT, v);
            self.sb_dirty = true;
        }
        Ok(())
    }
    fn blocks_add(&mut self, ino: u32, nblocks: i64) -> KResult<()> {
        let d = nblocks * (self.bs / 512) as i64;
        let r = self.raw(ino)?;
        let cur = g32(r, I_BLOCKS) as u64 | (g16(r, I_BLOCKS_HI) as u64) << 32;
        let v = (cur as i64 + d).max(0) as u64;
        p32(r, I_BLOCKS, v as u32);
        p16(r, I_BLOCKS_HI, (v >> 32) as u16);
        Ok(())
    }
    fn links(&mut self, ino: u32) -> KResult<u16> {
        Ok(g16(self.raw(ino)?, I_LINKS))
    }
    fn links_add(&mut self, ino: u32, d: i32) -> KResult<()> {
        let r = self.raw(ino)?;
        let v = (g16(r, I_LINKS) as i32 + d).max(0) as u16;
        p16(r, I_LINKS, v);
        put_time(r, I_CTIME, Timespec::now());
        Ok(())
    }
    fn touch(&mut self, ino: u32, m: bool, c: bool) -> KResult<()> {
        let t = Timespec::now();
        let r = self.raw(ino)?;
        if m {
            put_time(r, I_MTIME, t);
        }
        if c {
            put_time(r, I_CTIME, t);
        }
        Ok(())
    }

    // ---- bitmaps ----
    /// Group `g`'s block bitmap; an uninitialized one (BLOCK_UNINIT) is
    /// computed: the group's superblock backup and descriptor tables, and
    /// any group's bitmaps and inode table located in it (flex_bg).
    fn block_bitmap(&mut self, g: u32) -> KResult<Vec<u8>> {
        if self.csum.is_none() || self.gd16(g, G_FLAGS) & BG_BLOCK_UNINIT == 0 {
            return self.bread(self.gd(g, G_BLOCK_BITMAP));
        }
        let mut bm = vec![0u8; self.bs];
        let start = self.first_data + g * self.bpg;
        let n = self.group_blocks(g);
        let mut set = |b: u32| {
            if b >= start && b < start + n {
                let i = (b - start) as usize;
                bm[i / 8] |= 1 << (i % 8);
            }
        };
        if has_super(g, g32(&self.sb, S_RO_COMPAT) & RO_SPARSE_SUPER != 0) {
            let gdt = (self.groups as usize * self.ds).div_ceil(self.bs) as u32
                + g16(&self.sb, S_RESERVED_GDT) as u32;
            for b in start..=start + gdt {
                set(b);
            }
        }
        let itb = (self.ipg as usize * self.isz).div_ceil(self.bs) as u32;
        for h in 0..self.groups {
            set(self.gd(h, G_BLOCK_BITMAP));
            set(self.gd(h, G_INODE_BITMAP));
            let t = self.gd(h, G_INODE_TABLE);
            for b in t..t + itb {
                set(b);
            }
        }
        for i in n as usize..self.bs * 8 {
            bm[i / 8] |= 1 << (i % 8);
        }
        Ok(bm)
    }

    /// Group `g`'s inode bitmap (empty if INODE_UNINIT).
    fn inode_bitmap(&mut self, g: u32) -> KResult<Vec<u8>> {
        if self.csum.is_none() || self.gd16(g, G_FLAGS) & BG_INODE_UNINIT == 0 {
            return self.bread(self.gd(g, G_INODE_BITMAP));
        }
        let mut bm = vec![0u8; self.bs];
        for i in self.ipg as usize..self.bs * 8 {
            bm[i / 8] |= 1 << (i % 8);
        }
        Ok(bm)
    }

    /// Write a bitmap of group `g`, then its (checksummed) descriptor.
    fn bitmap_write(&mut self, g: u32, inode: bool, bm: &[u8]) -> KResult<()> {
        let (at, flag, lo, hi, bytes) = if inode {
            (
                G_INODE_BITMAP,
                BG_INODE_UNINIT,
                G_IBM_CSUM,
                G_IBM_CSUM_HI,
                self.ipg / 8,
            )
        } else {
            (
                G_BLOCK_BITMAP,
                BG_BLOCK_UNINIT,
                G_BBM_CSUM,
                G_BBM_CSUM_HI,
                self.bpg / 8,
            )
        };
        self.bwrite(self.gd(g, at), bm)?;
        self.cache.insert(self.gd(g, at), bm.to_vec());
        if let Some(seed) = self.csum {
            let c = crc32c(seed, &bm[..bytes as usize]);
            self.gd16_set(g, lo, c as u16);
            if self.ds >= 64 {
                self.gd16_set(g, hi, (c >> 16) as u16);
            }
            let f = self.gd16(g, G_FLAGS) & !flag;
            self.gd16_set(g, G_FLAGS, f);
        }
        self.gd_write(g)
    }

    // ---- block allocation ----
    fn group_blocks(&self, g: u32) -> u32 {
        let total = g32(&self.sb, S_BLOCKS) - self.first_data;
        (total - g * self.bpg).min(self.bpg)
    }

    /// Allocate a block and zero it on disk (indirect blocks).
    fn alloc_zeroed(&mut self, goal: u32) -> KResult<u32> {
        let b = self.alloc_block(goal)?;
        let z = vec![0u8; self.bs];
        self.bwrite(b, &z)?;
        self.cache.insert(b, z);
        Ok(b)
    }

    fn alloc_block(&mut self, goal: u32) -> KResult<u32> {
        if self.ro {
            return Err(EROFS);
        }
        if g32(&self.sb, S_FREE_BLOCKS) == 0 {
            return Err(ENOSPC);
        }
        let goal = goal.max(self.first_data).min(g32(&self.sb, S_BLOCKS) - 1);
        let g0 = (goal - self.first_data) / self.bpg;
        for k in 0..self.groups {
            let g = (g0 + k) % self.groups;
            if self.gd16(g, G_FREE_BLOCKS) == 0 {
                continue;
            }
            let mut bm = self.block_bitmap(g)?;
            let n = self.group_blocks(g) as usize;
            let start = if k == 0 {
                (goal - self.first_data - g * self.bpg) as usize
            } else {
                0
            };
            let pick = (start..n)
                .chain(0..start)
                .find(|&i| bm[i / 8] & (1 << (i % 8)) == 0);
            if let Some(i) = pick {
                bm[i / 8] |= 1 << (i % 8);
                let v = self.gd16(g, G_FREE_BLOCKS) - 1;
                self.gd16_set(g, G_FREE_BLOCKS, v);
                self.bitmap_write(g, false, &bm)?;
                self.sb_add(S_FREE_BLOCKS, -1);
                return Ok(self.first_data + g * self.bpg + i as u32);
            }
        }
        Err(ENOSPC)
    }

    fn free_block(&mut self, b: u32) -> KResult<()> {
        if b < self.first_data || b >= g32(&self.sb, S_BLOCKS) {
            return Err(EIO);
        }
        let g = (b - self.first_data) / self.bpg;
        let i = ((b - self.first_data) % self.bpg) as usize;
        let mut bm = self.block_bitmap(g)?;
        if bm[i / 8] & (1 << (i % 8)) == 0 {
            return Ok(()); // already free
        }
        bm[i / 8] &= !(1 << (i % 8));
        let v = self.gd16(g, G_FREE_BLOCKS) + 1;
        self.gd16_set(g, G_FREE_BLOCKS, v);
        self.bitmap_write(g, false, &bm)?;
        self.sb_add(S_FREE_BLOCKS, 1);
        self.cache.remove(&b);
        Ok(())
    }

    fn alloc_inode(&mut self, dir: bool, parent: u32) -> KResult<u32> {
        if self.ro {
            return Err(EROFS);
        }
        if g32(&self.sb, S_FREE_INODES) == 0 {
            return Err(ENOSPC);
        }
        let pg = (parent - 1) / self.ipg;
        // Directories go to the group with the most free inodes (spread);
        // files stay near their parent.
        let order: Vec<u32> = if dir {
            let mut v: Vec<u32> = (0..self.groups).collect();
            v.sort_by_key(|&g| {
                core::cmp::Reverse((self.gd16(g, G_FREE_INODES), self.gd16(g, G_FREE_BLOCKS)))
            });
            v
        } else {
            (0..self.groups).map(|k| (pg + k) % self.groups).collect()
        };
        for g in order {
            if self.gd16(g, G_FREE_INODES) == 0 {
                continue;
            }
            let mut bm = self.inode_bitmap(g)?;
            let first = if g == 0 {
                self.first_ino as usize - 1
            } else {
                0
            };
            if let Some(i) = (first..self.ipg as usize).find(|&i| bm[i / 8] & (1 << (i % 8)) == 0) {
                bm[i / 8] |= 1 << (i % 8);
                let v = self.gd16(g, G_FREE_INODES) - 1;
                self.gd16_set(g, G_FREE_INODES, v);
                if dir {
                    let v = self.gd16(g, G_USED_DIRS) + 1;
                    self.gd16_set(g, G_USED_DIRS, v);
                }
                // Inodes past bg_itable_unused are not in use yet.
                if self.csum.is_some() {
                    let unused = self.gd16(g, G_ITABLE_UNUSED) as usize;
                    let used = self.ipg as usize - unused;
                    if i >= used {
                        self.gd16_set(g, G_ITABLE_UNUSED, (self.ipg as usize - i - 1) as u16);
                    }
                }
                self.bitmap_write(g, true, &bm)?;
                self.sb_add(S_FREE_INODES, -1);
                return Ok(g * self.ipg + i as u32 + 1);
            }
        }
        Err(ENOSPC)
    }

    fn free_inode(&mut self, ino: u32) -> KResult<()> {
        let dir = self.kind(ino)? == Kind::Dir;
        // Free data blocks, then mark the inode deleted.
        if !self.fast_symlink(ino)? && !self.is_dev(ino)? {
            self.trunc_blocks(ino, 0)?;
        }
        let acl = g32(self.raw(ino)?, I_FILE_ACL);
        if acl != 0 {
            self.xattr_block_release(acl)?;
            let r = self.raw(ino)?;
            p32(r, I_FILE_ACL, 0);
        }
        let t = now();
        let r = self.raw(ino)?;
        p32(r, I_DTIME, t);
        p16(r, I_LINKS, 0);
        self.iwrite(ino)?;
        let g = (ino - 1) / self.ipg;
        let i = ((ino - 1) % self.ipg) as usize;
        let mut bm = self.inode_bitmap(g)?;
        bm[i / 8] &= !(1 << (i % 8));
        let v = self.gd16(g, G_FREE_INODES) + 1;
        self.gd16_set(g, G_FREE_INODES, v);
        if dir {
            let v = self.gd16(g, G_USED_DIRS) - 1;
            self.gd16_set(g, G_USED_DIRS, v);
        }
        self.bitmap_write(g, true, &bm)?;
        self.sb_add(S_FREE_INODES, 1);
        if let Some(d) = self.idata.get_mut(&ino) {
            for (_, f) in core::mem::take(&mut d.pages) {
                frame::decref(f);
            }
        }
        Ok(())
    }

    // ---- extended attributes ----
    /// In-inode area: (start of entries, end), if present.
    fn xattr_ibody(&mut self, ino: u32) -> KResult<Option<(usize, usize)>> {
        let isz = self.isz;
        if isz <= 128 + 4 {
            return Ok(None);
        }
        let r = self.raw(ino)?;
        let st = 128 + g16(r, I_EXTRA_ISIZE) as usize;
        Ok((st + 4 <= isz && g32(r, st) == XATTR_MAGIC).then_some((st + 4, isz)))
    }

    fn xattrs(&mut self, ino: u32) -> KResult<Vec<Xa>> {
        let mut v = Vec::new();
        if let Some((st, end)) = self.xattr_ibody(ino)? {
            let r = self.raw(ino)?.clone();
            v.extend(xattr_parse(&r, st, st, end)?);
        }
        let b = g32(self.raw(ino)?, I_FILE_ACL);
        if b != 0 {
            let blk = self.bread(b)?;
            if g32(&blk, 0) != XATTR_MAGIC || g32(&blk, 8) != 1 {
                return Err(EIO);
            }
            v.extend(xattr_parse(&blk, 32, 0, self.bs)?);
        }
        Ok(v)
    }

    /// Write an xattr block, checksummed.
    fn xattr_bwrite(&mut self, b: u32, blk: &mut [u8]) -> KResult<()> {
        if let Some(seed) = self.csum {
            p32(blk, 16, 0);
            let c = crc32c(crc32c(seed, &(b as u64).to_le_bytes()), blk);
            p32(blk, 16, c);
        }
        self.bwrite(b, blk)
    }

    /// Drop one reference to an xattr block, freeing it with the last.
    fn xattr_block_release(&mut self, b: u32) -> KResult<()> {
        let mut blk = self.bread(b)?;
        let refs = g32(&blk, 4);
        if g32(&blk, 0) == XATTR_MAGIC && refs > 1 {
            p32(&mut blk, 4, refs - 1);
            self.xattr_bwrite(b, &mut blk)
        } else {
            self.free_block(b)
        }
    }

    /// Store `list` as the inode's attributes (all in the external block;
    /// the in-inode area is cleared).
    fn xattrs_write(&mut self, ino: u32, mut list: Vec<Xa>) -> KResult<()> {
        let bs = self.bs;
        // Lay out the block first: ENOSPC leaves everything unchanged.
        list.sort_by(|a, b| (a.0, a.1.len(), &a.1).cmp(&(b.0, b.1.len(), &b.1)));
        let mut blk = vec![0u8; bs];
        let (mut eoff, mut vend) = (32usize, bs);
        let (mut bhash, mut zero) = (0u32, false);
        for (idx, name, value) in &list {
            let esz = (16 + name.len() + 3) & !3;
            let vsz = (value.len() + 3) & !3;
            if name.len() > 255 || eoff + esz + 4 > vend.saturating_sub(vsz) {
                return Err(ENOSPC);
            }
            vend -= vsz;
            blk[vend..vend + value.len()].copy_from_slice(value);
            let h = xattr_hash(name, value);
            blk[eoff] = name.len() as u8;
            blk[eoff + 1] = *idx;
            p16(
                &mut blk,
                eoff + 2,
                if value.is_empty() { 0 } else { vend as u16 },
            );
            p32(&mut blk, eoff + 8, value.len() as u32);
            p32(&mut blk, eoff + 12, h);
            blk[eoff + 16..eoff + 16 + name.len()].copy_from_slice(name);
            // ext2_xattr_rehash: any zero entry hash zeroes the block hash.
            zero |= h == 0;
            bhash = (bhash << 16) ^ (bhash >> 16) ^ h;
            eoff += esz;
        }
        p32(&mut blk, 0, XATTR_MAGIC);
        p32(&mut blk, 4, 1);
        p32(&mut blk, 8, 1);
        p32(&mut blk, 12, if zero { 0 } else { bhash });
        let ibody = self.xattr_ibody(ino)?;
        let old = g32(self.raw(ino)?, I_FILE_ACL);
        if list.is_empty() {
            if old != 0 {
                self.xattr_block_release(old)?;
                p32(self.raw(ino)?, I_FILE_ACL, 0);
                self.blocks_add(ino, -1)?;
            }
        } else {
            let shared = old != 0 && g32(&self.bread(old)?, 4) > 1;
            if old != 0 && !shared {
                self.xattr_bwrite(old, &mut blk)?;
            } else {
                // New block (none yet, or copy-on-write of a shared one):
                // write it before dropping the old reference.
                let g = (ino - 1) / self.ipg;
                let n = self.alloc_block(self.gd(g, G_INODE_TABLE))?;
                if let Err(e) = self.xattr_bwrite(n, &mut blk) {
                    let _ = self.free_block(n);
                    return Err(e);
                }
                if old != 0 {
                    // Keep the inode on the old block and drop the copy.
                    if let Err(e) = self.xattr_block_release(old) {
                        let _ = self.free_block(n);
                        return Err(e);
                    }
                } else if let Err(e) = self.blocks_add(ino, 1) {
                    let _ = self.free_block(n);
                    return Err(e);
                }
                p32(self.raw(ino)?, I_FILE_ACL, n);
            }
            if g32(&self.sb, S_COMPAT) & COMPAT_EXT_ATTR == 0 {
                let v = g32(&self.sb, S_COMPAT) | COMPAT_EXT_ATTR;
                p32(&mut self.sb, S_COMPAT, v);
                self.sb_dirty = true;
            }
        }
        // Only now that the block is written: drop the in-inode copies.
        if let Some((st, end)) = ibody {
            self.raw(ino)?[st - 4..end].fill(0);
        }
        put_time(self.raw(ino)?, I_CTIME, Timespec::now());
        self.iwrite(ino)
    }

    fn fast_symlink(&mut self, ino: u32) -> KResult<bool> {
        let per_block = self.bs as u32 / 512;
        let r = self.raw(ino)?;
        let acl = if g32(r, I_FILE_ACL) != 0 {
            per_block
        } else {
            0
        };
        Ok(Kind::from_mode(g16(r, I_MODE) as u32) == Kind::Symlink
            && g32(r, I_BLOCKS) == acl
            && g32(r, I_FLAGS) & EXTENTS_FL == 0)
    }
    fn is_dev(&mut self, ino: u32) -> KResult<bool> {
        Ok(matches!(
            self.kind(ino)?,
            Kind::CharDev | Kind::BlockDev | Kind::Fifo | Kind::Socket
        ))
    }

    // ---- block mapping ----
    /// Physical block of logical block `lb` (0 = hole). With `alloc`, holes are filled.
    fn bmap(&mut self, ino: u32, lb: u64, alloc: bool) -> KResult<u32> {
        if g32(self.raw(ino)?, I_FLAGS) & EXTENTS_FL != 0 {
            let b = self.extent_map(ino, lb)?;
            if b != 0 || !alloc {
                return Ok(b);
            }
            return self.ext_alloc(ino, lb);
        }
        let per = self.per();
        let (slot, path): (usize, Vec<u64>) = if lb < 12 {
            (lb as usize, vec![])
        } else if lb < 12 + per {
            (12, vec![lb - 12])
        } else if lb < 12 + per + per * per {
            let x = lb - 12 - per;
            (13, vec![x / per, x % per])
        } else if lb < 12 + per + per * per + per * per * per {
            let x = lb - 12 - per - per * per;
            (14, vec![x / (per * per), (x / per) % per, x % per])
        } else {
            return Err(EFBIG);
        };
        let goal = (ino - 1) / self.ipg * self.bpg + self.first_data;
        let mut b = g32(self.raw(ino)?, I_BLOCK + 4 * slot);
        let levels = path.len();
        if b == 0 {
            if !alloc {
                return Ok(0);
            }
            b = if levels == 0 {
                self.alloc_block(goal)?
            } else {
                self.alloc_zeroed(goal)?
            };
            p32(self.raw(ino)?, I_BLOCK + 4 * slot, b);
            self.blocks_add(ino, 1)?;
            self.iwrite(ino)?;
        }
        for (k, idx) in path.into_iter().enumerate() {
            let mut blk = self.bread(b)?;
            let mut n = g32(&blk, idx as usize * 4);
            if n == 0 {
                if !alloc {
                    return Ok(0);
                }
                n = if k + 1 == levels {
                    self.alloc_block(b)?
                } else {
                    self.alloc_zeroed(b)?
                };
                p32(&mut blk, idx as usize * 4, n);
                self.bwrite(b, &blk)?;
                self.cache.insert(b, blk);
                self.blocks_add(ino, 1)?;
                self.iwrite(ino)?;
            }
            b = n;
        }
        Ok(b)
    }

    /// ext4 extent lookup (read-only support).
    fn extent_map(&mut self, ino: u32, lb: u64) -> KResult<u32> {
        let mut node = self.raw(ino)?[I_BLOCK..I_BLOCK + 60].to_vec();
        for _ in 0..6 {
            let n = g16(&node, 2) as usize;
            if g16(&node, 0) != EXT_MAGIC || 12 + 12 * n > node.len() {
                return Err(EIO);
            }
            let depth = g16(&node, 6);
            if depth == 0 {
                for i in 0..n {
                    let e = &node[12 + 12 * i..24 + 12 * i];
                    let first = g32(e, 0) as u64;
                    let mut len = g16(e, 4) as u64;
                    let uninit = len > 32768;
                    if uninit {
                        len -= 32768;
                    }
                    if lb >= first && lb < first + len {
                        if uninit {
                            return Ok(0);
                        }
                        let start = (g16(e, 6) as u64) << 32 | g32(e, 8) as u64;
                        return Ok((start + lb - first) as u32);
                    }
                }
                return Ok(0);
            }
            let mut next = None;
            for i in 0..n {
                let e = &node[12 + 12 * i..24 + 12 * i];
                if g32(e, 0) as u64 <= lb {
                    next = Some((g16(e, 8) as u64) << 32 | g32(e, 4) as u64);
                }
            }
            let Some(b) = next else { return Ok(0) };
            node = self.bread(b as u32)?;
        }
        Err(EIO)
    }

    // ---- extent trees (written by rebuilding the whole tree) ----
    /// Make `ino` an empty extent-mapped inode.
    fn ext_init(&mut self, ino: u32) -> KResult<()> {
        let r = self.raw(ino)?;
        r[I_BLOCK..I_BLOCK + 60].fill(0);
        p16(r, I_BLOCK, EXT_MAGIC);
        p16(r, I_BLOCK + 4, 4);
        let f = g32(r, I_FLAGS) | EXTENTS_FL;
        p32(r, I_FLAGS, f);
        Ok(())
    }

    /// All extents of `ino` in order, and the tree blocks holding them.
    fn ext_load(&mut self, ino: u32) -> KResult<(Vec<Extent>, Vec<u32>)> {
        let root = self.raw(ino)?[I_BLOCK..I_BLOCK + 60].to_vec();
        let (mut exts, mut blocks) = (Vec::new(), Vec::new());
        self.ext_walk(&root, 0, 6, &mut exts, &mut blocks)?;
        Ok((exts, blocks))
    }

    fn ext_walk(
        &mut self,
        node: &[u8],
        leaf: u32,
        limit: u16,
        exts: &mut Vec<Extent>,
        blocks: &mut Vec<u32>,
    ) -> KResult<()> {
        let depth = g16(node, 6);
        if g16(node, 0) != EXT_MAGIC || depth >= limit {
            return Err(EIO);
        }
        let n = g16(node, 2) as usize;
        if 12 + 12 * n > node.len() {
            return Err(EIO);
        }
        for i in 0..n {
            let e = &node[12 + 12 * i..24 + 12 * i];
            // A damaged tree may loop.
            if blocks.len() > g32(&self.sb, S_BLOCKS) as usize {
                return Err(EIO);
            }
            if depth == 0 {
                let raw = g16(e, 4) as u32;
                let start = (g16(e, 6) as u64) << 32 | g32(e, 8) as u64;
                let (len, uninit) = if raw > EXT_INIT_MAX {
                    (raw - EXT_INIT_MAX, true)
                } else {
                    (raw, false)
                };
                // In order, apart, and within the disk and the block numbers.
                let first = g32(e, 0);
                let after = exts.last().map_or(0, |p| p.first + p.len);
                if start + len as u64 > g32(&self.sb, S_BLOCKS) as u64
                    || first < after
                    || len == 0
                    || first.checked_add(len).is_none()
                {
                    return Err(EIO);
                }
                exts.push(Extent {
                    first,
                    len,
                    uninit,
                    start: start as u32,
                    at: (leaf, i),
                });
            } else {
                let b = ((g16(e, 8) as u64) << 32 | g32(e, 4) as u64) as u32;
                blocks.push(b);
                let child = self.bread(b)?;
                self.ext_walk(&child, b, depth, exts, blocks)?;
            }
        }
        Ok(())
    }

    /// Write `exts` (sorted) as `ino`'s tree, reusing the `old` tree blocks.
    fn ext_store(&mut self, ino: u32, exts: &[Extent], old: Vec<u32>) -> KResult<()> {
        self.ext_store_inner(ino, exts, old).map_err(|(e, _)| e)
    }

    /// ext_store; an error says whether the live tree (old tree blocks or
    /// the cached inode) may already have changed. If not, nothing of the
    /// new tree is referenced and its fresh blocks are given back.
    fn ext_store_inner(
        &mut self,
        ino: u32,
        exts: &[Extent],
        mut old: Vec<u32>,
    ) -> Result<(), (Errno, bool)> {
        let cap = (self.bs - 12) / 12;
        // Tree blocks needed, level by level, until the root (4 slots) holds the rest.
        let mut need = 0;
        let mut n = exts.len();
        while n > 4 {
            n = n.div_ceil(cap);
            need += n;
        }
        let old_count = old.len() as i64;
        let goal = old
            .first()
            .copied()
            .unwrap_or((ino - 1) / self.ipg * self.bpg + self.first_data);
        let mut fresh = Vec::new();
        let give_back = |s: &mut Self, fresh: &[u32], e: Errno| {
            for &b in fresh {
                let _ = s.free_block(b);
            }
            (e, false)
        };
        while old.len() + fresh.len() < need {
            match self.alloc_block(goal) {
                Ok(b) => fresh.push(b),
                Err(e) => return Err(give_back(self, &fresh, e)),
            }
        }
        // Fresh blocks are used first (popped from the end): until an old
        // block is rewritten, a failure leaves the live tree untouched.
        let mut pool: Vec<u32> = old.drain(..).chain(fresh.iter().copied()).collect();
        let seed = match self.iseed(ino) {
            Ok(s) => s,
            Err(e) => return Err(give_back(self, &fresh, e)),
        };
        let mut touched = false;
        let mut items: Vec<(u32, [u8; 12])> = exts
            .iter()
            .map(|e| {
                let mut b = [0u8; 12];
                p32(&mut b, 0, e.first);
                p16(
                    &mut b,
                    4,
                    (e.len + if e.uninit { EXT_INIT_MAX } else { 0 }) as u16,
                );
                p32(&mut b, 8, e.start);
                (e.first, b)
            })
            .collect();
        let mut depth = 0u16;
        while items.len() > 4 {
            let mut next = Vec::new();
            for chunk in items.chunks(cap) {
                let b = pool.pop().unwrap();
                let mut blk = vec![0u8; self.bs];
                p16(&mut blk, 0, EXT_MAGIC);
                p16(&mut blk, 2, chunk.len() as u16);
                p16(&mut blk, 4, cap as u16);
                p16(&mut blk, 6, depth);
                for (i, it) in chunk.iter().enumerate() {
                    blk[12 + 12 * i..24 + 12 * i].copy_from_slice(&it.1);
                }
                if self.csum.is_some() {
                    let t = 12 + 12 * cap;
                    let c = crc32c(seed, &blk[..t]);
                    p32(&mut blk, t, c);
                }
                touched |= !fresh.contains(&b);
                if let Err(e) = self.bwrite(b, &blk) {
                    return Err(if touched {
                        (e, true)
                    } else {
                        give_back(self, &fresh, e)
                    });
                }
                self.cache.insert(b, blk);
                let mut ie = [0u8; 12];
                p32(&mut ie, 0, chunk[0].0);
                p32(&mut ie, 4, b);
                next.push((chunk[0].0, ie));
            }
            items = next;
            depth += 1;
        }
        // From here the live tree changes.
        let t = |e| (e, true);
        // Blocks left over: the tree shrank.
        for b in pool {
            self.free_block(b).map_err(t)?;
        }
        let r = self.raw(ino).map_err(t)?;
        r[I_BLOCK..I_BLOCK + 60].fill(0);
        p16(r, I_BLOCK, EXT_MAGIC);
        p16(r, I_BLOCK + 2, items.len() as u16);
        p16(r, I_BLOCK + 4, 4);
        p16(r, I_BLOCK + 6, depth);
        for (i, it) in items.iter().enumerate() {
            let o = I_BLOCK + 12 + 12 * i;
            r[o..o + 12].copy_from_slice(&it.1);
        }
        self.blocks_add(ino, need as i64 - old_count).map_err(t)?;
        self.iwrite(ino).map_err(t)
    }

    /// The extent containing logical block `lb`, following one path.
    fn ext_find(&mut self, ino: u32, lb: u32) -> KResult<Option<Extent>> {
        let mut node = self.raw(ino)?[I_BLOCK..I_BLOCK + 60].to_vec();
        let mut leaf = 0;
        for _ in 0..6 {
            let n = g16(&node, 2) as usize;
            if g16(&node, 0) != EXT_MAGIC || 12 + 12 * n > node.len() {
                return Err(EIO);
            }
            let ent = |i: usize| &node[12 + 12 * i..24 + 12 * i];
            // The last entry starting at or before lb.
            let Some(i) = (0..n).rev().find(|&i| g32(ent(i), 0) <= lb) else {
                return Ok(None);
            };
            let e = ent(i);
            if g16(&node, 6) == 0 {
                let raw = g16(e, 4) as u32;
                let (len, uninit) = if raw > EXT_INIT_MAX {
                    (raw - EXT_INIT_MAX, true)
                } else {
                    (raw, false)
                };
                let first = g32(e, 0);
                return Ok((lb < first + len).then_some(Extent {
                    first,
                    len,
                    uninit,
                    start: g32(e, 8),
                    at: (leaf, i),
                }));
            }
            leaf = g32(e, 4);
            node = self.bread(leaf)?;
        }
        Err(EIO)
    }

    /// Set the length of the (written) extent at `at` in place.
    fn ext_set_len(&mut self, ino: u32, at: (u32, usize), len: u32) -> KResult<()> {
        let o = 12 + 12 * at.1 + 4;
        if at.0 == 0 {
            p16(self.raw(ino)?, I_BLOCK + o, len as u16);
        } else {
            let mut blk = self.bread(at.0)?;
            p16(&mut blk, o, len as u16);
            if self.csum.is_some() {
                let t = (12 + 12 * g16(&blk, 4) as usize).min(self.bs - 4);
                let c = crc32c(self.iseed(ino)?, &blk[..t]);
                p32(&mut blk, t, c);
            }
            self.bwrite(at.0, &blk)?;
            self.cache.insert(at.0, blk);
        }
        self.iwrite(ino)
    }

    /// Map logical block `lb` of an extent file, allocating a block for a
    /// hole or marking an unwritten block written.
    fn ext_alloc(&mut self, ino: u32, lb: u64) -> KResult<u32> {
        let lb: u32 = lb.try_into().map_err(|_| EFBIG)?;
        if lb == u32::MAX {
            return Err(EFBIG);
        }
        // Common case (appending): `lb` is a hole, and its block extends the
        // extent before it and joins no other, so only that entry changes.
        // (An unwritten extent at `lb` takes the split path below.)
        let mut pre = None;
        if lb > 0 && self.ext_find(ino, lb)?.is_none() {
            if let Some(p) = self.ext_find(ino, lb - 1)? {
                let end = p.start + p.len;
                if !p.uninit
                    && p.first + p.len == lb
                    && p.len < EXT_INIT_MAX
                    && self.ext_find(ino, lb + 1)?.is_none()
                {
                    let b = self.alloc_block(end)?;
                    self.blocks_add(ino, 1)?;
                    if b == end {
                        self.ext_set_len(ino, p.at, p.len + 1)?;
                        return Ok(b);
                    }
                    pre = Some(b);
                }
            }
        }
        let (mut exts, tree) = self.ext_load(ino)?;
        let pos = exts.partition_point(|e| e.first <= lb);
        let b;
        // A data block allocated here, to give back if the tree can't take it.
        let mut fresh = pre;
        if pos > 0 && lb < exts[pos - 1].first + exts[pos - 1].len {
            // Inside an extent: an unwritten one (written ones map directly).
            if let Some(x) = pre.take() {
                // Not reached (lb is checked above); never leak it.
                self.free_block(x)?;
                self.blocks_add(ino, -1)?;
                fresh = None;
            }
            let e = exts.remove(pos - 1);
            b = e.start + (lb - e.first);
            let x = |first, len, uninit, start| Extent {
                first,
                len,
                uninit,
                start,
                at: (0, 0),
            };
            let parts = [
                x(e.first, lb - e.first, true, e.start),
                x(lb, 1, false, b),
                x(lb + 1, e.first + e.len - lb - 1, true, b + 1),
            ];
            for (k, x) in parts.into_iter().filter(|x| x.len > 0).enumerate() {
                exts.insert(pos - 1 + k, x);
            }
        } else {
            let goal = if pos > 0 {
                let p = &exts[pos - 1];
                p.start + (lb - p.first)
            } else {
                (ino - 1) / self.ipg * self.bpg + self.first_data
            };
            b = match pre {
                Some(b) => b,
                None => {
                    let b = self.alloc_block(goal)?;
                    self.blocks_add(ino, 1)?;
                    fresh = Some(b);
                    b
                }
            };
            exts.insert(
                pos,
                Extent {
                    first: lb,
                    len: 1,
                    uninit: false,
                    start: b,
                    at: (0, 0),
                },
            );
        }
        ext_merge(&mut exts);
        if let Err((e, touched)) = self.ext_store_inner(ino, &exts, tree) {
            // Release the data block only if no tree can reference it; once
            // the live tree changed it may, so it stays allocated (as an
            // I/O error leaves it).
            if let Some(x) = fresh.filter(|_| !touched) {
                self.free_block(x)?;
                self.blocks_add(ino, -1)?;
            }
            return Err(e);
        }
        Ok(b)
    }

    /// Free `n` blocks from `b`, one bitmap write per group.
    fn free_range(&mut self, b: u32, n: u32) -> KResult<()> {
        let mut b = b;
        let end = b.checked_add(n).ok_or(EIO)?;
        if b < self.first_data || end > g32(&self.sb, S_BLOCKS) {
            return Err(EIO);
        }
        while b < end {
            let g = (b - self.first_data) / self.bpg;
            let gend = (self.first_data + (g + 1) * self.bpg).min(end);
            let mut bm = self.block_bitmap(g)?;
            let mut freed = 0;
            for x in b..gend {
                let i = ((x - self.first_data) % self.bpg) as usize;
                if bm[i / 8] & (1 << (i % 8)) != 0 {
                    bm[i / 8] &= !(1 << (i % 8));
                    freed += 1;
                }
                self.cache.remove(&x);
            }
            let v = self.gd16(g, G_FREE_BLOCKS) + freed;
            self.gd16_set(g, G_FREE_BLOCKS, v);
            self.bitmap_write(g, false, &bm)?;
            self.sb_add(S_FREE_BLOCKS, freed as i32);
            b = gend;
        }
        Ok(())
    }

    /// Take the blocks [from, to) out of an extent file; those after move
    /// down by `shift`.
    fn ext_remove(&mut self, ino: u32, from: u32, to: u32, shift: u32) -> KResult<()> {
        let (mut exts, tree) = self.ext_load(ino)?;
        ext_split(&mut exts, from);
        ext_split(&mut exts, to);
        let hit = |e: &Extent| e.first >= from && e.first < to;
        let gone: Vec<Extent> = exts.iter().copied().filter(hit).collect();
        if gone.is_empty() && shift == 0 {
            return Ok(());
        }
        exts.retain(|e| !hit(e));
        for e in exts.iter_mut().filter(|e| e.first >= to) {
            e.first -= shift;
        }
        ext_merge(&mut exts);
        // The tree first: no block of it is free then.
        self.ext_store(ino, &exts, tree)?;
        let mut freed = 0;
        for e in gone {
            self.free_range(e.start, e.len)?;
            freed += e.len as i64;
        }
        self.blocks_add(ino, -freed)?;
        self.iwrite(ino)
    }

    /// Free all blocks from logical block `keep` on.
    fn trunc_blocks(&mut self, ino: u32, keep: u64) -> KResult<()> {
        self.remove_blocks(ino, keep, u64::MAX)
    }

    /// Free the blocks [from, to), leaving a hole.
    fn remove_blocks(&mut self, ino: u32, from: u64, to: u64) -> KResult<()> {
        if from >= to {
            return Ok(());
        }
        if g32(self.raw(ino)?, I_FLAGS) & EXTENTS_FL != 0 {
            let lb = |x: u64| x.min(u32::MAX as u64) as u32;
            return self.ext_remove(ino, lb(from), lb(to), 0);
        }
        let per = self.per();
        let mut freed = 0i64;
        for i in from.min(12) as usize..to.min(12) as usize {
            let b = g32(self.raw(ino)?, I_BLOCK + 4 * i);
            if b != 0 {
                self.free_block(b)?;
                freed += 1;
                p32(self.raw(ino)?, I_BLOCK + 4 * i, 0);
            }
        }
        let spans = [per, per * per, per * per * per];
        let mut base = 12u64;
        for (k, &span) in spans.iter().enumerate() {
            let slot = 12 + k;
            let b = g32(self.raw(ino)?, I_BLOCK + 4 * slot);
            let (start, end) = (from.saturating_sub(base), to.saturating_sub(base));
            if b != 0 && start < span && end > 0 {
                let (empty, n) = self.free_tree(b, k as u32 + 1, start, end)?;
                freed += n;
                if empty {
                    self.free_block(b)?;
                    freed += 1;
                    p32(self.raw(ino)?, I_BLOCK + 4 * slot, 0);
                }
            }
            base += span;
        }
        self.blocks_add(ino, -freed)?;
        self.iwrite(ino)
    }

    /// Free entries of indirect block `b` (at `level`) covering the indexes
    /// [start, end). Returns (block now empty, blocks freed).
    fn free_tree(&mut self, b: u32, level: u32, start: u64, end: u64) -> KResult<(bool, i64)> {
        let per = self.per();
        let child_span = per.pow(level - 1);
        let mut blk = self.bread(b)?;
        let mut freed = 0;
        let mut changed = false;
        for i in 0..per {
            let lo = i * child_span;
            if lo + child_span <= start || lo >= end {
                continue;
            }
            let p = g32(&blk, i as usize * 4);
            if p == 0 {
                continue;
            }
            if level == 1 {
                self.free_block(p)?;
                freed += 1;
                p32(&mut blk, i as usize * 4, 0);
                changed = true;
            } else {
                let (from, to) = (start.saturating_sub(lo), end - lo);
                let (empty, n) = self.free_tree(p, level - 1, from, to)?;
                freed += n;
                if empty {
                    self.free_block(p)?;
                    freed += 1;
                    p32(&mut blk, i as usize * 4, 0);
                    changed = true;
                }
            }
        }
        // Kept, though empty, by a punch that ends within it, as Linux's.
        let empty = end >= per * child_span && blk.chunks(4).all(|c| c == [0, 0, 0, 0]);
        if changed && !empty {
            self.bwrite(b, &blk)?;
            self.cache.insert(b, blk);
        }
        Ok((empty, freed))
    }

    /// The blocks a file has, in order, and those of its block map.
    fn blocks_of(&mut self, ino: u32) -> KResult<(Vec<Extent>, Vec<u32>)> {
        self.blocks_in(ino, 0, u64::MAX)
    }

    /// Those within [from, to) at least.
    fn blocks_in(&mut self, ino: u32, from: u64, to: u64) -> KResult<(Vec<Extent>, Vec<u32>)> {
        if g32(self.raw(ino)?, I_FLAGS) & EXTENTS_FL != 0 {
            return self.ext_load(ino);
        }
        let mut v = (Vec::new(), Vec::new());
        let (per, mut base) = (self.per(), 0);
        for slot in 0..15usize {
            let level = slot.saturating_sub(11) as u32;
            let b = g32(self.raw(ino)?, I_BLOCK + 4 * slot);
            self.ind_blocks(b, level, base, (from, to), &mut v)?;
            base += per.pow(level);
        }
        Ok(v)
    }

    fn ind_blocks(
        &mut self,
        b: u32,
        level: u32,
        base: u64,
        (from, to): (u64, u64),
        v: &mut (Vec<Extent>, Vec<u32>),
    ) -> KResult<()> {
        let span = self.per().pow(level);
        if b == 0 || base >= to || base + span <= from {
            return Ok(());
        }
        // A damaged map may loop.
        if v.0.len().max(v.1.len()) > g32(&self.sb, S_BLOCKS) as usize {
            return Err(EIO);
        }
        if level > 0 {
            v.1.push(b);
            let (blk, per) = (self.bread(b)?, self.per());
            for i in 0..per {
                let p = g32(&blk, i as usize * 4);
                let at = base + i * per.pow(level - 1);
                self.ind_blocks(p, level - 1, at, (from, to), v)?;
            }
            return Ok(());
        }
        match v.0.last_mut() {
            Some(e)
                if (e.first + e.len) as u64 == base
                    && e.start + e.len == b
                    && e.len < EXT_INIT_MAX =>
            {
                e.len += 1;
            }
            _ => v.0.push(Extent {
                first: base as u32,
                len: 1,
                uninit: false,
                start: b,
                at: (0, 0),
            }),
        }
        Ok(())
    }

    /// Turn a block map into extents (ext4_ext_migrate) or back
    /// (ext4_ind_migrate: only one extent within the first 12 blocks).
    fn convert_map(&mut self, ino: u32) -> KResult<()> {
        if !self.extents {
            return Err(EINVAL);
        }
        let (exts, tree) = self.blocks_of(ino)?;
        let flags = g32(self.raw(ino)?, I_FLAGS);
        if flags & EXTENTS_FL != 0 {
            let fits = |e: &Extent| !e.uninit && e.first + e.len <= 12;
            if exts.len() > 1 || !tree.is_empty() || !exts.iter().all(fits) {
                return Err(EOPNOTSUPP);
            }
            let r = self.raw(ino)?;
            r[I_BLOCK..I_BLOCK + 60].fill(0);
            for e in exts {
                for i in 0..e.len {
                    p32(r, I_BLOCK + 4 * (e.first + i) as usize, e.start + i);
                }
            }
            p32(r, I_FLAGS, flags & !EXTENTS_FL);
            return self.iwrite(ino);
        }
        let old = self.raw(ino)?.clone();
        self.ext_init(ino)?;
        self.ext_store_inner(ino, &exts, tree)
            .map_err(|(e, touched)| {
                if !touched && let Ok(r) = self.raw(ino) {
                    *r = old;
                }
                e
            })
    }

    // ---- fallocate(2) ----
    /// Up to `max` free blocks in a row near `goal`, now taken.
    fn alloc_run(&mut self, goal: u32, max: u32) -> KResult<(u32, u32)> {
        let b = self.alloc_block(goal)?;
        let g = (b - self.first_data) / self.bpg;
        let first = ((b - self.first_data) % self.bpg) as usize;
        let end = (self.group_blocks(g) as usize).min(first + max as usize);
        let mut bm = self.block_bitmap(g)?;
        let mut i = first + 1;
        while i < end && bm[i / 8] & (1 << (i % 8)) == 0 {
            bm[i / 8] |= 1 << (i % 8);
            i += 1;
        }
        let more = (i - first - 1) as u32;
        if more > 0 {
            let v = self.gd16(g, G_FREE_BLOCKS) - more as u16;
            self.gd16_set(g, G_FREE_BLOCKS, v);
            self.bitmap_write(g, false, &bm)?;
            self.sb_add(S_FREE_BLOCKS, -(more as i32));
        }
        Ok((b, more + 1))
    }

    /// Give the holes of an extent file in [from, to) unwritten blocks, and
    /// make the written ones in `clear` unwritten. Says up to where there
    /// are blocks now, and why it isn't `to`.
    fn prealloc(
        &mut self,
        ino: u32,
        from: u32,
        to: u32,
        clear: (u32, u32),
    ) -> KResult<(u32, Errno)> {
        let (mut exts, tree) = self.ext_load(ino)?;
        if clear.0 < clear.1 {
            ext_split(&mut exts, clear.0);
            ext_split(&mut exts, clear.1);
        }
        let mut out: Vec<Extent> = Vec::new();
        for mut e in exts.iter().copied() {
            if e.first >= clear.0 && e.first < clear.1 && !e.uninit {
                e.uninit = true;
                // An unwritten one is a block shorter at most.
                if e.len == EXT_INIT_MAX {
                    e.len -= 1;
                    out.push(e);
                    (e.first, e.start, e.len) = (e.first + e.len, e.start + e.len, 1);
                }
            }
            out.push(e);
        }
        let mut goal = (ino - 1) / self.ipg * self.bpg + self.first_data;
        let mut new = Vec::new();
        let mut why = ENOSPC;
        let mut at = from;
        let mut i = 0;
        while at < to {
            // Past what is there.
            while let Some(e) = exts.get(i).filter(|e| e.first <= at) {
                goal = e.start + e.len;
                at = at.max(e.first + e.len);
                i += 1;
            }
            let end = exts.get(i).map_or(to, |e| e.first.min(to));
            if at >= end {
                continue;
            }
            let run = self.alloc_run(goal, (end - at).min(EXT_INIT_MAX - 1));
            let (start, len) = match run {
                Ok(r) => r,
                Err(e) => {
                    why = e;
                    break;
                }
            };
            new.push(Extent {
                first: at,
                len,
                uninit: true,
                start,
                at: (0, 0),
            });
            at += len;
            goal = start + len;
        }
        let mut give = 1;
        loop {
            let n: i64 = new.iter().map(|e| e.len as i64).sum();
            let mut all = out.clone();
            all.extend(new.iter().copied());
            all.sort_by_key(|e| e.first);
            ext_merge(&mut all);
            self.blocks_add(ino, n)?;
            let Err((e, touched)) = self.ext_store_inner(ino, &all, tree.clone()) else {
                break;
            };
            if touched {
                return Err(e);
            }
            self.blocks_add(ino, -n)?;
            // A full disk: some of the new blocks are for the tree instead.
            if e != ENOSPC || new.is_empty() {
                for x in new {
                    self.free_range(x.start, x.len)?;
                }
                return Err(e);
            }
            why = e;
            let mut more = give;
            while more > 0
                && let Some(last) = new.last_mut()
            {
                let n = last.len.min(more);
                last.len -= n;
                more -= n;
                at = last.first + last.len;
                let b = last.start + last.len;
                new.pop_if(|x| x.len == 0);
                self.free_range(b, n)?;
            }
            give *= 2;
        }
        Ok((at.min(to), why))
    }

    /// Take the cached pages within the bytes [from, to), and zero what is
    /// in the pages and blocks only partly there.
    fn clear_bytes(&mut self, ino: u32, from: u64, to: u64, cut: &mut Cut) -> KResult<()> {
        if from >= to {
            return Ok(());
        }
        self.raw(ino)?;
        let ps = PAGE as u64;
        let pages = &mut self.idata.get_mut(&ino).unwrap().pages;
        let idxs: Vec<u64> = pages
            .range(from / ps..to.div_ceil(ps))
            .map(|(&i, _)| i)
            .collect();
        for i in idxs {
            let (a, b) = (from.max(i * ps), to.min((i + 1) * ps));
            if b - a == ps {
                cut.gone.insert(i, pages.remove(&i).unwrap());
                continue;
            }
            let p = unsafe { phys_to_virt(pages[&i]).add((a - i * ps) as usize) };
            unsafe { core::ptr::write_bytes(p, 0, (b - a) as usize) };
        }
        let bs = self.bs as u64;
        for lb in [from / bs, to / bs] {
            let (a, b) = (from.max(lb * bs), to.min((lb + 1) * bs));
            if a >= b || b - a == bs {
                continue;
            }
            let at = self.bmap(ino, lb, false)?;
            if at == 0 {
                continue;
            }
            let mut blk = vec![0u8; self.bs];
            match self.idata[&ino].pages.get(&(lb * bs / ps)) {
                Some(&f) => {
                    let p = unsafe { phys_to_virt(f).add((lb * bs % ps) as usize) };
                    unsafe { core::ptr::copy_nonoverlapping(p, blk.as_mut_ptr(), self.bs) };
                }
                None => {
                    self.disk.read(self.sectors(at), &mut blk)?;
                    blk[(a - lb * bs) as usize..(b - lb * bs) as usize].fill(0);
                }
            }
            self.disk.write(self.sectors(at), &blk)?;
        }
        Ok(())
    }

    /// Whether `ino` can have fallocate's `mode` at all, up to `end`.
    fn may_fallocate(&mut self, ino: u32, mode: u32, end: u64) -> KResult<()> {
        const PUNCH: u32 = super::FALLOC_FL_PUNCH_HOLE;
        // KEEP_SIZE, PUNCH_HOLE, COLLAPSE_RANGE, ZERO_RANGE, INSERT_RANGE.
        const MODES: u32 = 0x3b;
        if end > u32::MAX as u64 * self.bs as u64 {
            return Err(EFBIG);
        }
        let extents = g32(self.raw(ino)?, I_FLAGS) & EXTENTS_FL != 0;
        if self.kind(ino)? != Kind::File || mode & !MODES != 0 || !extents && mode & PUNCH == 0 {
            return Err(EOPNOTSUPP);
        }
        match self.ro {
            true => Err(EROFS),
            false => Ok(()),
        }
    }

    /// ext4_fallocate; `cut`: what the file's mappings are to lose, also
    /// after an error.
    fn fallocate(&mut self, ino: u32, mode: u32, off: u64, len: u64, cut: &mut Cut) -> KResult<()> {
        use super::{FALLOC_FL_KEEP_SIZE as KEEP, FALLOC_FL_PUNCH_HOLE as PUNCH};
        const COLLAPSE: u32 = 0x08;
        const ZERO: u32 = 0x10;
        const INSERT: u32 = 0x20;
        let (bs, end) = (self.bs as u64, off + len);
        // The block map may have been converted since it was asked first.
        self.may_fallocate(ino, mode, end)?;
        let max = u32::MAX as u64 * bs;
        let size = self.size(ino)?;
        let lb = |x: u64| x as u32;
        if mode & PUNCH != 0 {
            let end = end.min(size.next_multiple_of(PAGE as u64));
            if off < size {
                self.clear_bytes(ino, off, end, cut)?;
                self.remove_blocks(ino, off.div_ceil(bs), end / bs)?;
            }
        } else if mode & (COLLAPSE | INSERT) != 0 {
            if !off.is_multiple_of(bs) || !len.is_multiple_of(bs) {
                return Err(EINVAL);
            }
            let collapse = mode & COLLAPSE != 0;
            if collapse && end >= size || off >= size {
                return Err(EINVAL);
            }
            if !collapse && size + len > max {
                return Err(EFBIG);
            }
            let ps = PAGE as u64;
            let whole = off.is_multiple_of(ps) && len.is_multiple_of(ps);
            if !whole {
                self.sync_inode(ino)?;
            }
            if collapse {
                self.ext_remove(ino, lb(off / bs), lb(end / bs), lb(len / bs))?;
                self.set_size(ino, size - len)?;
            } else {
                let (mut exts, tree) = self.ext_load(ino)?;
                let (at, by) = (lb(off / bs), len / bs);
                let last = exts.last().map_or(0, |e| (e.first + e.len) as u64);
                if last + by > max / bs {
                    return Err(EINVAL);
                }
                ext_split(&mut exts, at);
                for e in exts.iter_mut().filter(|e| e.first >= at) {
                    e.first += by as u32;
                }
                self.ext_store(ino, &exts, tree)?;
                self.set_size(ino, size + len)?;
            }
            // The mappings of everything from there on go. Whole pages move
            // in the cache, so stores up to then aren't lost; others are
            // read anew.
            let (from, n) = (off / ps, len / ps);
            let pages = &mut self.idata.get_mut(&ino).unwrap().pages;
            cut.from = Some(from);
            cut.gone = pages.split_off(&from);
            if whole && collapse {
                let keep = cut.gone.split_off(&(from + n));
                pages.extend(keep.into_iter().map(|(i, p)| (i - n, p)));
            } else if whole {
                let keep = core::mem::take(&mut cut.gone);
                pages.extend(keep.into_iter().map(|(i, p)| (i + n, p)));
            }
        } else {
            let mut clear = (0, 0);
            if mode & ZERO != 0 {
                self.clear_bytes(ino, off, end, cut)?;
                clear = (lb(off.div_ceil(bs)), lb(end / bs));
            }
            let to = lb(end.div_ceil(bs));
            let (got, why) = self.prealloc(ino, lb(off / bs), to, clear)?;
            let end = end.min(got as u64 * bs);
            if mode & KEEP == 0 && end > size && got > lb(off / bs) {
                self.set_size(ino, end)?;
            }
            if got < to {
                self.touch(ino, true, true)?;
                self.iwrite(ino)?;
                return Err(why);
            }
        }
        self.touch(ino, true, true)?;
        self.iwrite(ino)
    }

    /// The next byte from `off` on of data (or of a hole): written blocks,
    /// and pages in memory of unwritten ones (iomap_seek_data). Err: not
    /// before that offset; block maps are read in parts.
    fn seek_data(&mut self, ino: u32, off: i64, hole: bool) -> KResult<Result<u64, i64>> {
        let size = self.size(ino)?;
        let Some(off) = u64::try_from(off).ok().filter(|&o| o < size) else {
            return Err(ENXIO);
        };
        let (bs, ps) = (self.bs as u64, PAGE as u64);
        let mut to = u64::MAX;
        if g32(self.raw(ino)?, I_FLAGS) & EXTENTS_FL == 0 {
            to = off / bs + (1 << 16);
        }
        let mut at = off;
        for e in self.blocks_in(ino, off / bs, to)?.0 {
            let (start, end) = (e.first as u64 * bs, (e.first + e.len) as u64 * bs);
            if end <= at {
                continue;
            }
            if start > at {
                if hole {
                    return Ok(Ok(at));
                }
                at = start;
            }
            if at >= size {
                break;
            }
            if !e.uninit {
                if !hole {
                    return Ok(Ok(at));
                }
                at = end;
                continue;
            }
            let pages = &self.idata[&ino].pages;
            if !hole {
                match pages.range(at / ps..end.div_ceil(ps)).next() {
                    Some((&i, _)) if i * ps < size => return Ok(Ok(at.max(i * ps))),
                    _ => at = end,
                }
                continue;
            }
            while at < end.min(size) {
                if !pages.contains_key(&(at / ps)) {
                    return Ok(Ok(at));
                }
                at = ((at / ps + 1) * ps).min(end);
            }
        }
        let next = to.saturating_mul(bs);
        match hole {
            // It ended within the part, or goes on after it.
            true if at < next.min(size) => Ok(Ok(at)),
            _ if next < size => Ok(Err(next as i64)),
            true => Ok(Ok(size)),
            false => Err(ENXIO),
        }
    }

    // ---- file data (page cache) ----
    fn page(&mut self, ino: u32, idx: u64) -> KResult<u64> {
        self.raw(ino)?;
        if let Some(&f) = self.idata[&ino].pages.get(&idx) {
            return Ok(f);
        }
        let f = frame::alloc().ok_or(ENOMEM)?;
        let size = self.size(ino)?;
        let bpp = (PAGE / self.bs) as u64;
        let buf = unsafe { core::slice::from_raw_parts_mut(phys_to_virt(f), PAGE) };
        for k in 0..bpp {
            let lb = idx * bpp + k;
            if lb * self.bs as u64 >= size {
                break;
            }
            let b = match self.bmap(ino, lb, false) {
                Ok(b) => b,
                Err(e) => {
                    frame::decref(f);
                    return Err(e);
                }
            };
            if b != 0 {
                let s = k as usize * self.bs;
                if let Err(e) = self.disk.read(self.sectors(b), &mut buf[s..s + self.bs]) {
                    frame::decref(f);
                    return Err(e);
                }
            }
        }
        self.idata.get_mut(&ino).unwrap().pages.insert(idx, f);
        Ok(f)
    }

    fn read(&mut self, ino: u32, off: u64, buf: &mut [u8]) -> KResult<usize> {
        let size = self.size(ino)?;
        if off >= size {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(size - off) as usize;
        let mut done = 0;
        while done < n {
            let pos = off + done as u64;
            let po = (pos % PAGE as u64) as usize;
            let k = (PAGE - po).min(n - done);
            let f = self.page(ino, pos / PAGE as u64)?;
            let src = unsafe { core::slice::from_raw_parts(phys_to_virt(f).add(po), k) };
            buf[done..done + k].copy_from_slice(src);
            done += k;
        }
        Ok(n)
    }

    /// Write blocks of cached page `idx` overlapping [from, to) bytes to
    /// disk; `sparse`: a hole stays one if there are only zeros for it.
    fn flush_page(
        &mut self,
        ino: u32,
        idx: u64,
        (from, to): (usize, usize),
        sparse: bool,
    ) -> KResult<()> {
        let f = self.idata[&ino].pages[&idx];
        let bs = self.bs;
        let mut s = from / bs * bs;
        while s < to {
            let lb = idx * (PAGE / bs) as u64 + (s / bs) as u64;
            let data = unsafe { core::slice::from_raw_parts(phys_to_virt(f).add(s), bs) };
            if sparse && data.iter().all(|&x| x == 0) && self.bmap(ino, lb, false)? == 0 {
                s += bs;
                continue;
            }
            let b = self.bmap(ino, lb, true)?;
            self.disk.write(self.sectors(b), data)?;
            s += bs;
        }
        Ok(())
    }

    fn write(&mut self, ino: u32, off: u64, buf: &[u8]) -> KResult<usize> {
        if self.ro {
            return Err(EROFS);
        }
        let mut done = 0;
        while done < buf.len() {
            let pos = off + done as u64;
            let po = (pos % PAGE as u64) as usize;
            let k = (PAGE - po).min(buf.len() - done);
            let idx = pos / PAGE as u64;
            let f = self.page(ino, idx)?;
            let dst = unsafe { core::slice::from_raw_parts_mut(phys_to_virt(f).add(po), k) };
            dst.copy_from_slice(&buf[done..done + k]);
            if let Err(e) = self.flush_page(ino, idx, (po, po + k), false) {
                if done == 0 {
                    return Err(e);
                }
                break;
            }
            done += k;
            if pos + k as u64 > self.size(ino)? {
                self.set_size(ino, pos + k as u64)?;
            }
        }
        self.touch(ino, true, true)?;
        self.iwrite(ino)?;
        Ok(done)
    }

    fn truncate(&mut self, ino: u32, len: u64) -> KResult<()> {
        if self.ro {
            return Err(EROFS);
        }
        let old = self.size(ino)?;
        if len < old {
            let bs = self.bs as u64;
            // Zero the tail of the last kept block on disk and in the cache.
            if !len.is_multiple_of(bs) {
                let lb = len / bs;
                let b = self.bmap(ino, lb, false)?;
                if b != 0 {
                    let mut blk = vec![0u8; self.bs];
                    self.disk.read(self.sectors(b), &mut blk)?;
                    blk[(len % bs) as usize..].fill(0);
                    self.disk.write(self.sectors(b), &blk)?;
                }
            }
            if let Some(d) = self.idata.get_mut(&ino) {
                let first_gone = len.div_ceil(PAGE as u64);
                let gone: Vec<u64> = d.pages.range(first_gone..).map(|(&k, _)| k).collect();
                for k in gone {
                    frame::decref(d.pages.remove(&k).unwrap());
                }
                if !len.is_multiple_of(PAGE as u64) {
                    if let Some(&f) = d.pages.get(&(len / PAGE as u64)) {
                        let o = (len % PAGE as u64) as usize;
                        unsafe { core::ptr::write_bytes(phys_to_virt(f).add(o), 0, PAGE - o) };
                    }
                }
            }
            self.set_size(ino, len)?;
        }
        if len <= old {
            // Also what is allocated past the end.
            self.trunc_blocks(ino, len.div_ceil(self.bs as u64))?;
        } else {
            self.set_size(ino, len)?;
        }
        self.touch(ino, true, true)?;
        self.iwrite(ino)
    }

    /// Write back pages that may have been modified through shared mappings.
    fn sync_inode(&mut self, ino: u32) -> KResult<()> {
        let Some(d) = self.idata.get(&ino) else {
            return Ok(());
        };
        if !d.mapped || self.ro {
            return Ok(());
        }
        let size = self.size(ino)?;
        let idxs: Vec<u64> = self.idata[&ino].pages.keys().copied().collect();
        for idx in idxs {
            let start = idx * PAGE as u64;
            if start >= size {
                continue;
            }
            let end = ((size - start) as usize).min(PAGE);
            self.flush_page(ino, idx, (0, end), true)?;
        }
        Ok(())
    }

    /// Write everything back, then mark the volume clean. The clean bit is
    /// only set once writeback succeeded.
    fn finish(&mut self) -> KResult<()> {
        if self.ro {
            return Ok(());
        }
        self.sync_all()?;
        let st = g16(&self.sb, S_STATE) | STATE_VALID;
        p16(&mut self.sb, S_STATE, st);
        self.write_super()?;
        self.disk.flush()
    }

    fn sync_all(&mut self) -> KResult<()> {
        let inos: Vec<u32> = self.idata.keys().copied().collect();
        for ino in inos {
            self.sync_inode(ino)?;
        }
        if self.sb_dirty {
            self.write_super()?;
        }
        self.disk.flush()
    }

    // ---- directories ----
    fn dir_entries(&mut self, ino: u32) -> KResult<Vec<DirEnt>> {
        let size = self.size(ino)?;
        let nb = size.div_ceil(self.bs as u64);
        let mut v = Vec::new();
        for lb in 0..nb {
            let b = self.bmap(ino, lb, false)?;
            if b == 0 {
                continue;
            }
            let blk = self.bread(b)?;
            let mut off = 0;
            while off + 8 <= self.bs {
                let ino = g32(&blk, off);
                let rec_len = g16(&blk, off + 4) as usize;
                if rec_len < 8 || off + rec_len > self.bs {
                    return Err(EIO);
                }
                let nl = if self.filetype {
                    blk[off + 6] as usize
                } else {
                    g16(&blk, off + 6) as usize
                };
                let ft = if self.filetype { blk[off + 7] } else { 0 };
                if ino != 0 && 8 + nl <= rec_len {
                    v.push(DirEnt {
                        lb,
                        off,
                        ino,
                        rec_len,
                        name: String::from_utf8_lossy(&blk[off + 8..off + 8 + nl]).into_owned(),
                        ft,
                    });
                }
                off += rec_len;
            }
        }
        Ok(v)
    }

    fn find(&mut self, dir: u32, name: &str) -> KResult<Option<DirEnt>> {
        Ok(self.dir_entries(dir)?.into_iter().find(|e| e.name == name))
    }

    fn put_dirent(&self, blk: &mut [u8], off: usize, ino: u32, rec_len: usize, name: &str, ft: u8) {
        p32(blk, off, ino);
        p16(blk, off + 4, rec_len as u16);
        if self.filetype {
            blk[off + 6] = name.len() as u8;
            blk[off + 7] = ft;
        } else {
            p16(blk, off + 6, name.len() as u16);
        }
        blk[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
    }

    /// Whether a directory block ends with a checksum tail (metadata_csum).
    fn has_tail(&self, blk: &[u8]) -> bool {
        let t = self.bs - 12;
        self.csum.is_some()
            && g32(blk, t) == 0
            && g16(blk, t + 4) == 12
            && blk[t + 6] == 0
            && blk[t + 7] == 0xDE
    }

    /// End of the entries in a directory block (before the tail).
    fn dir_end(&self, blk: &[u8]) -> usize {
        if self.has_tail(blk) {
            self.bs - 12
        } else {
            self.bs
        }
    }

    /// Put an empty checksum tail at the end of a new directory block.
    fn put_tail(&self, blk: &mut [u8]) {
        let t = self.bs - 12;
        blk[t..].fill(0);
        p16(blk, t + 4, 12);
        blk[t + 7] = 0xDE;
    }

    /// Room for entries in a new directory block.
    fn dir_room(&self) -> usize {
        if self.csum.is_some() {
            self.bs - 12
        } else {
            self.bs
        }
    }

    /// Write directory block `b` of `dir`, updating its checksum tail.
    fn dir_bwrite(&mut self, dir: u32, b: u32, mut blk: Vec<u8>) -> KResult<()> {
        if self.has_tail(&blk) {
            let t = self.bs - 12;
            let c = crc32c(self.iseed(dir)?, &blk[..t]);
            p32(&mut blk, t + 8, c);
        }
        self.bwrite(b, &blk)?;
        self.cache.insert(b, blk);
        Ok(())
    }

    /// Turn an htree directory into a linear one. The index blocks read as
    /// empty entries already; with checksums they are rewritten as empty
    /// blocks with a tail, as they have none.
    fn clear_index(&mut self, dir: u32) -> KResult<()> {
        let r = self.raw(dir)?;
        let fl = g32(r, I_FLAGS);
        if fl & INDEX_FL == 0 {
            return Ok(());
        }
        if self.csum.is_some() {
            let b0 = self.bmap(dir, 0, false)?;
            let root = self.bread(b0)?;
            let levels = root[24 + 6] as usize;
            // Index node blocks: those listed at every level above the leaves.
            let mut nodes = Vec::new();
            let mut cur = vec![(root, 32usize)];
            for _ in 0..levels.min(3) {
                let mut next = Vec::new();
                for (blk, at) in &cur {
                    let count = g16(blk, at + 2) as usize;
                    for i in 0..count {
                        let lb = g32(blk, at + 4 + 8 * i) & 0x0fff_ffff;
                        let pb = self.bmap(dir, lb as u64, false)?;
                        if pb != 0 && !nodes.contains(&lb) {
                            nodes.push(lb);
                            next.push((self.bread(pb)?, 8usize));
                        }
                    }
                }
                cur = next;
            }
            let mut blk = vec![0u8; self.bs];
            let parent = g32(&self.bread(b0)?, 12);
            let room = self.dir_room();
            self.put_dirent(&mut blk, 0, dir, 12, ".", 2);
            self.put_dirent(&mut blk, 12, parent, room - 12, "..", 2);
            self.put_tail(&mut blk);
            self.dir_bwrite(dir, b0, blk)?;
            for lb in nodes {
                let pb = self.bmap(dir, lb as u64, false)?;
                let mut blk = vec![0u8; self.bs];
                p16(&mut blk, 4, room as u16);
                self.put_tail(&mut blk);
                self.dir_bwrite(dir, pb, blk)?;
            }
        }
        let r = self.raw(dir)?;
        p32(r, I_FLAGS, fl & !INDEX_FL);
        self.iwrite(dir)
    }

    fn add_entry(&mut self, dir: u32, name: &str, ino: u32, kind: Kind) -> KResult<()> {
        if name.len() > 255 {
            return Err(ENAMETOOLONG);
        }
        self.clear_index(dir)?;
        let need = (8 + name.len()).next_multiple_of(4);
        let ft = ftype(kind);
        let size = self.size(dir)?;
        let nb = size.div_ceil(self.bs as u64);
        for lb in 0..nb {
            let b = self.bmap(dir, lb, false)?;
            if b == 0 {
                continue;
            }
            let mut blk = self.bread(b)?;
            let end = self.dir_end(&blk);
            let mut off = 0;
            while off + 8 <= end {
                let e_ino = g32(&blk, off);
                let rec_len = g16(&blk, off + 4) as usize;
                if rec_len < 8 || off + rec_len > end {
                    return Err(EIO);
                }
                let nl = if self.filetype {
                    blk[off + 6] as usize
                } else {
                    g16(&blk, off + 6) as usize
                };
                let used = if e_ino == 0 {
                    0
                } else {
                    (8 + nl).next_multiple_of(4)
                };
                if rec_len - used >= need {
                    if e_ino == 0 {
                        self.put_dirent(&mut blk, off, ino, rec_len, name, ft);
                    } else {
                        p16(&mut blk, off + 4, used as u16);
                        self.put_dirent(&mut blk, off + used, ino, rec_len - used, name, ft);
                    }
                    self.dir_bwrite(dir, b, blk)?;
                    self.touch(dir, true, true)?;
                    return self.iwrite(dir);
                }
                off += rec_len;
            }
        }
        // Append a block.
        let b = self.bmap(dir, nb, true)?;
        let mut blk = vec![0u8; self.bs];
        self.put_dirent(&mut blk, 0, ino, self.dir_room(), name, ft);
        if self.csum.is_some() {
            self.put_tail(&mut blk);
        }
        self.dir_bwrite(dir, b, blk)?;
        self.set_size(dir, (nb + 1) * self.bs as u64)?;
        self.touch(dir, true, true)?;
        self.iwrite(dir)
    }

    fn remove_entry(&mut self, dir: u32, e: &DirEnt) -> KResult<()> {
        self.clear_index(dir)?;
        let b = self.bmap(dir, e.lb, false)?;
        let mut blk = self.bread(b)?;
        // Merge into the previous entry of the block, or clear the inode.
        let mut prev = None;
        let mut off = 0;
        while off < e.off {
            prev = Some(off);
            off += g16(&blk, off + 4) as usize;
        }
        match prev {
            Some(p) => {
                let l = g16(&blk, p + 4) as usize + e.rec_len;
                p16(&mut blk, p + 4, l as u16);
            }
            None => p32(&mut blk, e.off, 0),
        }
        self.dir_bwrite(dir, b, blk)?;
        self.touch(dir, true, true)?;
        self.iwrite(dir)
    }

    /// Make entry `e` of `dir` name inode `ino`.
    fn set_entry(&mut self, dir: u32, e: &DirEnt, ino: u32, kind: Kind) -> KResult<()> {
        let b = self.bmap(dir, e.lb, false)?;
        let mut blk = self.bread(b)?;
        p32(&mut blk, e.off, ino);
        if self.filetype {
            blk[e.off + 7] = ftype(kind);
        }
        self.dir_bwrite(dir, b, blk)?;
        self.touch(dir, true, true)?;
        self.iwrite(dir)
    }

    /// Directory `ino` went from directory `a` to `b`.
    fn moved(&mut self, ino: u32, a: u32, b: u32) -> KResult<()> {
        self.set_dotdot(ino, b)?;
        self.links_add(a, -1)?;
        self.iwrite(a)?;
        self.links_add(b, 1)?;
        self.iwrite(b)
    }

    /// Whether directory `d` is `above` or somewhere below it.
    fn is_below(&mut self, mut d: u32, above: u32) -> KResult<bool> {
        for _ in 0..4096 {
            if d == above {
                return Ok(true);
            }
            if d == ROOT_INO {
                break;
            }
            d = self.find(d, "..")?.ok_or(EIO)?.ino;
        }
        Ok(false)
    }

    fn set_dotdot(&mut self, dir: u32, parent: u32) -> KResult<()> {
        // An index's root has its checksum elsewhere.
        self.clear_index(dir)?;
        let e = self.find(dir, "..")?.ok_or(EIO)?;
        let b = self.bmap(dir, e.lb, false)?;
        let mut blk = self.bread(b)?;
        p32(&mut blk, e.off, parent);
        self.dir_bwrite(dir, b, blk)?;
        Ok(())
    }

    fn is_empty_dir(&mut self, dir: u32) -> KResult<bool> {
        Ok(self
            .dir_entries(dir)?
            .iter()
            .all(|e| e.name == "." || e.name == ".."))
    }

    fn new_inode(
        &mut self,
        parent: u32,
        kind: Kind,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> KResult<u32> {
        let ino = self.alloc_inode(kind == Kind::Dir, parent)?;
        let mut raw = vec![0u8; self.isz];
        let t = Timespec::now();
        p16(
            &mut raw,
            I_MODE,
            (kind.mode_bits() | (mode & 0o7777)) as u16,
        );
        p16(&mut raw, I_UID, uid as u16);
        p16(&mut raw, I_UID_HIGH, (uid >> 16) as u16);
        p16(&mut raw, I_GID, gid as u16);
        p16(&mut raw, I_GID_HIGH, (gid >> 16) as u16);
        if self.isz >= 160 {
            p16(&mut raw, I_EXTRA_ISIZE, 32);
        }
        for o in [I_ATIME, I_CTIME, I_MTIME] {
            put_time(&mut raw, o, t);
        }
        if fits(&raw, I_CRTIME) {
            put_time(&mut raw, I_CRTIME, t);
        }
        let inherited = g32(self.raw(parent)?, I_FLAGS) & FL_INHERITED;
        p32(&mut raw, I_FLAGS, mask_flags(kind, inherited));
        // A reused inode keeps its generation incremented, as Linux does.
        let old = self.iread_disk(ino)?;
        p32(&mut raw, 100, g32(&old, 100).wrapping_add(1));
        self.idata.insert(
            ino,
            IData {
                raw,
                pages: BTreeMap::new(),
                mapped: false,
                faulted: false,
            },
        );
        if self.extents && matches!(kind, Kind::File | Kind::Dir) {
            self.ext_init(ino)?;
        }
        Ok(ino)
    }

    // ---- ext3 journal ----
    /// Replay a JBD/JBD2 journal that needs recovery, then mark it empty.
    fn replay_journal(&mut self) -> KResult<()> {
        let jino = g32(&self.sb, S_JOURNAL_INUM);
        if jino == 0 {
            return Err(EINVAL);
        }
        let jb = |e: &mut Ext, lb: u32| -> KResult<u32> {
            match e.bmap(jino, lb as u64, false)? {
                0 => Err(EIO),
                b => Ok(b),
            }
        };
        let jsb_blk = jb(self, 0)?;
        let mut jsb = vec![0u8; self.bs];
        self.disk.read(self.sectors(jsb_blk), &mut jsb)?;
        if be32(&jsb, 0) != 0xC03B_3998 {
            return Err(EINVAL);
        }
        let maxlen = be32(&jsb, 16);
        let first = be32(&jsb, 20);
        let mut seq = be32(&jsb, 24);
        let start = be32(&jsb, 28);
        let v2 = be32(&jsb, 4) == 4;
        let incompat = if v2 { be32(&jsb, 40) } else { 0 };
        let (f64, csum3, csum2) = (incompat & 2 != 0, incompat & 0x10 != 0, incompat & 8 != 0);
        if start == 0 {
            return Ok(());
        }
        // JBD2 tag: blocknr, csum16, flags16[, blocknr_hi]; CSUM_V3 tag3 is 16 bytes.
        let tag_size = if csum3 {
            16
        } else {
            8 + if f64 { 4 } else { 0 }
        };
        let tail = if csum2 || csum3 { 4 } else { 0 };
        let wrap = |b: u32| if b >= maxlen { first + (b - maxlen) } else { b };
        // Pass 1: find committed transactions and revoked blocks.
        struct Tx {
            seq: u32,
            tags: Vec<(u64, u32, bool)>, // (fs block, journal block, escaped)
        }
        let mut txs: Vec<Tx> = Vec::new();
        let mut revoked: BTreeMap<u64, u32> = BTreeMap::new();
        let mut pos = start;
        let mut cur = Tx {
            seq,
            tags: Vec::new(),
        };
        let mut cur_revokes: Vec<u64> = Vec::new();
        let mut buf = vec![0u8; self.bs];
        for _ in 0..maxlen {
            let pb = jb(self, pos)?;
            self.disk.read(self.sectors(pb), &mut buf)?;
            if be32(&buf, 0) != 0xC03B_3998 || be32(&buf, 8) != seq {
                break;
            }
            match be32(&buf, 4) {
                1 => {
                    let mut off = 12;
                    let mut data = wrap(pos + 1);
                    loop {
                        if off + tag_size > self.bs - tail {
                            break;
                        }
                        let t = &buf[off..off + tag_size];
                        let mut blk = be32(t, 0) as u64;
                        let flags = if csum3 {
                            be32(t, 4)
                        } else {
                            u16::from_be_bytes([t[6], t[7]]) as u32
                        };
                        if f64 {
                            blk |= (be32(t, 8) as u64) << 32;
                        }
                        cur.tags.push((blk, data, flags & 1 != 0));
                        data = wrap(data + 1);
                        off += tag_size;
                        if flags & 2 == 0 {
                            off += 16; // UUID follows
                        }
                        if flags & 8 != 0 {
                            break;
                        }
                    }
                    pos = data;
                }
                2 => {
                    for r in cur_revokes.drain(..) {
                        let e = revoked.entry(r).or_insert(seq);
                        *e = (*e).max(seq);
                    }
                    txs.push(core::mem::replace(
                        &mut cur,
                        Tx {
                            seq: seq + 1,
                            tags: Vec::new(),
                        },
                    ));
                    seq += 1;
                    pos = wrap(pos + 1);
                }
                5 => {
                    let count = (be32(&buf, 12) as usize).min(self.bs);
                    let rsz = if f64 { 8 } else { 4 };
                    let mut off = 16;
                    while off + rsz <= count {
                        let b = if f64 {
                            (be32(&buf, off) as u64) << 32 | be32(&buf, off + 4) as u64
                        } else {
                            be32(&buf, off) as u64
                        };
                        cur_revokes.push(b);
                        off += rsz;
                    }
                    pos = wrap(pos + 1);
                }
                _ => break,
            }
        }
        // Pass 2: write back blocks of committed transactions not revoked later.
        let mut n = 0;
        for tx in &txs {
            for &(blk, jblk, esc) in &tx.tags {
                if revoked.get(&blk).is_some_and(|&rs| rs >= tx.seq) {
                    continue;
                }
                let pb = jb(self, jblk)?;
                self.disk.read(self.sectors(pb), &mut buf)?;
                if esc {
                    buf[..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
                }
                self.disk.write(self.sectors(blk as u32), &buf)?;
                n += 1;
            }
        }
        crate::kprintln!(
            "ext3: journal replayed: {} transactions, {} blocks",
            txs.len(),
            n
        );
        // Mark the journal empty.
        jsb[24..28].copy_from_slice(&seq.to_be_bytes());
        jsb[28..32].copy_from_slice(&0u32.to_be_bytes());
        if csum2 || csum3 {
            jsb[0xFC..0x100].fill(0);
            let c = crc32c(!0, &jsb[..1024]);
            jsb[0xFC..0x100].copy_from_slice(&c.to_be_bytes());
        }
        self.disk.write(self.sectors(jsb_blk), &jsb)?;
        self.cache.clear();
        // Replayed blocks may include the superblock and descriptors: reload.
        let mut sb = vec![0u8; 1024];
        self.disk.read_bytes(1024, &mut sb)?;
        let v = g32(&sb, S_INCOMPAT) & !INCOMPAT_RECOVER;
        p32(&mut sb, S_INCOMPAT, v);
        self.sb = sb;
        self.load_gdt()?;
        self.sb_csum();
        self.disk.write_bytes(1024, &self.sb)?;
        Ok(())
    }

    fn load_gdt(&mut self) -> KResult<()> {
        let len = (self.groups as usize * self.ds).next_multiple_of(SECTOR);
        let mut gdt = vec![0u8; len.next_multiple_of(self.bs)];
        self.disk
            .read(self.sectors(self.first_data + 1), &mut gdt)?;
        gdt.truncate(self.groups as usize * self.ds);
        self.gdt = gdt;
        Ok(())
    }

    /// Process the orphan list left by an unclean shutdown.
    fn orphans(&mut self) -> KResult<()> {
        let mut ino = g32(&self.sb, S_LAST_ORPHAN);
        let mut n = 0;
        while ino != 0 && n < 100_000 {
            let next = g32(self.raw(ino)?, I_DTIME);
            if self.links(ino)? == 0 {
                self.free_inode(ino)?;
            } else {
                let sz = self.size(ino)?;
                self.trunc_blocks(ino, sz.div_ceil(self.bs as u64))?;
                p32(self.raw(ino)?, I_DTIME, 0);
                self.iwrite(ino)?;
            }
            self.idata.remove(&ino);
            ino = next;
            n += 1;
        }
        p32(&mut self.sb, S_LAST_ORPHAN, 0);
        self.sb_dirty = true;
        Ok(())
    }
}

/// Whether this driver can write a volume with these superblock features.
fn writable_features(sb: &[u8]) -> bool {
    g32(sb, S_REV) == 0 || g32(sb, S_RO_COMPAT) & !RO_OK == 0
}

impl Fs {
    /// Mount the ext2/3 volume on `disk`.
    pub fn mount(disk: Arc<Disk>, dev: u64, mut ro: bool) -> KResult<Arc<Fs>> {
        let mut sb = vec![0u8; 1024];
        disk.read_bytes(1024, &mut sb)?;
        if g16(&sb, 56) != MAGIC {
            return Err(EINVAL);
        }
        let rev = g32(&sb, S_REV);
        let incompat = if rev >= 1 { g32(&sb, S_INCOMPAT) } else { 0 };
        let ro_compat = if rev >= 1 { g32(&sb, S_RO_COMPAT) } else { 0 };
        if incompat & !INCOMPAT_OK != 0 {
            crate::kprintln!("ext2: unsupported features {:#x}", incompat & !INCOMPAT_OK);
            return Err(EINVAL);
        }
        let ds = if incompat & INCOMPAT_64BIT != 0 {
            g16(&sb, S_DESC_SIZE) as usize
        } else {
            32
        };
        // Block numbers are 32-bit here.
        if !(32..=1024).contains(&ds) || !ds.is_power_of_two() || g32(&sb, S_BLOCKS_HI) != 0 {
            crate::kprintln!("ext2: unsupported 64bit layout");
            return Err(EINVAL);
        }
        let csum = (ro_compat & RO_METADATA_CSUM != 0).then(|| {
            if incompat & INCOMPAT_CSUM_SEED != 0 {
                g32(&sb, S_CSUM_SEED)
            } else {
                crc32c(!0, &sb[S_UUID..S_UUID + 16])
            }
        });
        if ro_compat & !RO_OK != 0 {
            crate::kprintln!(
                "ext2: read-only (ro_compat features {:#x})",
                ro_compat & !RO_OK
            );
            ro = true;
        }
        let bs = 1024usize << g32(&sb, S_LOG_BS);
        if bs > PAGE {
            return Err(EINVAL);
        }
        let blocks = g32(&sb, S_BLOCKS);
        let first_data = g32(&sb, S_FIRST_DATA);
        let bpg = g32(&sb, S_BPG);
        let ipg = g32(&sb, S_IPG);
        if bpg == 0 || ipg == 0 || disk.size() < blocks as u64 * bs as u64 {
            return Err(EINVAL);
        }
        let groups = (blocks - first_data).div_ceil(bpg);
        let (isz, first_ino) = if rev >= 1 {
            (g16(&sb, S_INODE_SIZE) as usize, g32(&sb, S_FIRST_INO))
        } else {
            (128, 11)
        };
        if !(128..=bs).contains(&isz) || !isz.is_power_of_two() {
            return Err(EINVAL);
        }
        let mut e = Ext {
            disk,
            ro,
            bs,
            groups,
            ipg,
            bpg,
            isz,
            first_data,
            first_ino,
            filetype: incompat & INCOMPAT_FILETYPE != 0,
            ds,
            csum,
            extents: incompat & INCOMPAT_EXTENTS != 0,
            sb,
            gdt: Vec::new(),
            sb_dirty: false,
            cache: BTreeMap::new(),
            idata: BTreeMap::new(),
            linkable: alloc::collections::BTreeSet::new(),
        };
        e.load_gdt()?;
        if incompat & INCOMPAT_RECOVER != 0 {
            if g32(&e.sb, S_COMPAT) & COMPAT_HAS_JOURNAL == 0 || e.disk.read_only {
                return Err(EINVAL);
            }
            let was_ro = e.ro;
            e.ro = false;
            e.replay_journal()?;
            e.ro = was_ro;
        }
        if !e.ro {
            if g32(&e.sb, S_LAST_ORPHAN) != 0 {
                e.orphans()?;
            }
            // Mounted read-write: not clean until unmounted.
            let st = g16(&e.sb, S_STATE) & !STATE_VALID;
            p16(&mut e.sb, S_STATE, st);
            let c = g16(&e.sb, S_MNT_COUNT).wrapping_add(1);
            p16(&mut e.sb, S_MNT_COUNT, c);
            p32(&mut e.sb, S_MTIME, now());
            e.write_super()?;
            e.disk.flush()?;
        }
        if e.kind(ROOT_INO)? != Kind::Dir {
            return Err(EINVAL);
        }
        Ok(Arc::new_cyclic(|me| Fs {
            dev,
            e: SpinLock::new(e),
            nodes: SpinLock::new(BTreeMap::new()),
            sizing: SpinLock::new(()),
            me: me.clone(),
        }))
    }

    pub fn root(&self) -> Arc<dyn Node> {
        self.iget(&self.e.lock(), ROOT_INO)
    }

    pub fn read_only(&self) -> bool {
        self.e.lock().ro
    }

    /// The node of an inode in use. `_e`: held since that was seen, or the
    /// last link could go and free it before.
    fn iget(&self, _e: &Ext, ino: u32) -> Arc<Inode> {
        let mut n = self.nodes.lock();
        if let Some(i) = n.get(&ino).and_then(|w| w.upgrade()) {
            return i;
        }
        let i = Arc::new(Inode {
            fs: self.me.upgrade().unwrap(),
            ino,
        });
        n.insert(ino, Arc::downgrade(&i));
        i
    }

    pub fn sync(&self) -> KResult<()> {
        self.e.lock().sync_all()
    }

    /// Flush everything and mark the volume clean (umount, remount ro).
    pub fn unmount(&self) -> KResult<()> {
        self.e.lock().finish()
    }

    /// The type Linux mounts it as when none is named, trying ext3, ext2
    /// and ext4 in turn (ext3_feature_set_ok, ext2_feature_set_ok).
    pub fn auto_type(&self) -> &'static str {
        const INCOMPAT_META_BG: u32 = 0x10;
        const RO_BTREE_DIR: u32 = 0x4;
        let e = self.e.lock();
        let incompat = g32(&e.sb, S_INCOMPAT) & !(INCOMPAT_FILETYPE | INCOMPAT_META_BG);
        let ro = g32(&e.sb, S_RO_COMPAT) & !(RO_SPARSE_SUPER | RO_LARGE_FILE | RO_BTREE_DIR);
        let journal = g32(&e.sb, S_COMPAT) & COMPAT_HAS_JOURNAL != 0;
        if ro != 0 || incompat & !INCOMPAT_RECOVER != 0 {
            "ext4"
        } else if journal {
            "ext3"
        } else if incompat == 0 {
            "ext2"
        } else {
            "ext4"
        }
    }

    pub fn remount(&self, ro: bool) -> KResult<()> {
        if ro {
            // A deleted file still in use has yet to be freed (Linux
            // s_remove_count).
            // Its data stays loaded until then. Locked throughout, so none
            // is deleted or written after the check.
            let mut e = self.e.lock();
            let used: Vec<u32> = e.idata.keys().copied().collect();
            if !e.ro && used.iter().any(|&i| e.links(i).is_ok_and(|l| l == 0)) {
                return Err(EBUSY);
            }
            e.finish()?;
            e.ro = true;
        } else {
            let mut e = self.e.lock();
            if e.ro {
                if e.disk.read_only || !writable_features(&e.sb) {
                    return Err(EROFS);
                }
                e.ro = false;
                let st = g16(&e.sb, S_STATE) & !STATE_VALID;
                p16(&mut e.sb, S_STATE, st);
                if let Err(err) = e.write_super() {
                    e.ro = true;
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// Open files, cwds or mappings inside the filesystem, besides `root`
    /// held `expected_root_refs` times (mount table + caller).
    pub fn busy(&self, expected_root_refs: usize) -> bool {
        self.nodes.lock().iter().any(|(&ino, w)| {
            let n = w.strong_count();
            if ino == ROOT_INO {
                n > expected_root_refs
            } else {
                n > 0
            }
        })
    }

    pub fn statfs(&self) -> StatFs {
        let e = self.e.lock();
        let free = g32(&e.sb, S_FREE_BLOCKS) as u64;
        let r = g32(&e.sb, 8) as u64;
        // f_blocks excludes the metadata overhead, like Linux's default (bsddf).
        let overhead = e.first_data as u64
            + (0..e.groups)
                .map(|g| {
                    let sup = has_super(g, g32(&e.sb, S_RO_COMPAT) & RO_SPARSE_SUPER != 0);
                    let gdt_blocks = (e.groups as u64 * e.ds as u64).div_ceil(e.bs as u64)
                        + if sup {
                            g16(&e.sb, S_RESERVED_GDT) as u64
                        } else {
                            0
                        };
                    let itb = (e.ipg as u64 * e.isz as u64).div_ceil(e.bs as u64);
                    (if sup { 1 + gdt_blocks } else { 0 }) + 2 + itb
                })
                .sum::<u64>();
        StatFs {
            magic: 0xEF53,
            bsize: e.bs as u64,
            blocks: (g32(&e.sb, S_BLOCKS) as u64).saturating_sub(overhead),
            bfree: free,
            bavail: free.saturating_sub(r),
            files: g32(&e.sb, S_INODES) as u64,
            ffree: g32(&e.sb, S_FREE_INODES) as u64,
            namelen: 255,
            flags: if e.ro { 1 } else { 0 },
        }
    }
}

impl Inode {
    fn ext(&self) -> crate::sync::SpinLockGuard<'_, Ext> {
        self.fs.e.lock()
    }
    fn child(&self, target: &Arc<dyn Node>) -> KResult<u32> {
        let i = target.as_any().downcast_ref::<Inode>().ok_or(EXDEV)?;
        if !Arc::ptr_eq(&i.fs, &self.fs) {
            return Err(EXDEV);
        }
        Ok(i.ino)
    }
    fn dir_check(e: &mut Ext, ino: u32) -> KResult<()> {
        if e.kind(ino)? != Kind::Dir {
            return Err(ENOTDIR);
        }
        Ok(())
    }
    /// Rename, leaving a whiteout if `whiteout`: returned.
    fn move_entry(
        &self,
        name: &str,
        newdir: &Arc<dyn Node>,
        newname: &str,
        whiteout: bool,
    ) -> KResult<Option<Arc<dyn Node>>> {
        let nd = self.child(newdir)?;
        let mut e = self.ext();
        Self::dir_check(&mut e, self.ino)?;
        Self::dir_check(&mut e, nd)?;
        if e.ro {
            return Err(EROFS);
        }
        if e.links(nd)? == 0 {
            return Err(ENOENT); // removed
        }
        let src = e.find(self.ino, name)?.ok_or(ENOENT)?;
        let kind = e.kind(src.ino)?;
        let is_dir = kind == Kind::Dir;
        // Refuse moving a directory into its own subtree.
        if is_dir && nd != self.ino && e.is_below(nd, src.ino)? {
            return Err(EINVAL);
        }
        let dst = e.find(nd, newname)?;
        if let Some(dst) = &dst {
            if dst.ino == src.ino {
                return Ok(None);
            }
            let dkind = e.kind(dst.ino)?;
            if is_dir && dkind != Kind::Dir {
                return Err(ENOTDIR);
            }
            if !is_dir && dkind == Kind::Dir {
                return Err(EISDIR);
            }
            if dkind == Kind::Dir && !e.is_empty_dir(dst.ino)? {
                return Err(ENOTEMPTY);
            }
        }
        // Before anything changes: it may be out of space.
        let white = match whiteout {
            true => {
                let w = e.new_inode(self.ino, Kind::CharDev, 0, 0, 0)?;
                p16(e.raw(w)?, I_LINKS, 1);
                e.iwrite(w)?;
                Some(w)
            }
            false => None,
        };
        if let Some(dst) = dst {
            let dir = e.kind(dst.ino)? == Kind::Dir;
            e.set_entry(nd, &dst, src.ino, kind)?;
            if dir {
                e.links_add(nd, -1)?;
                e.iwrite(nd)?;
            }
            self.drop_link(&mut e, dst.ino, dir)?;
        } else if let Err(err) = e.add_entry(nd, newname, src.ino, kind) {
            if let Some(w) = white {
                let _ = e.free_inode(w);
                e.idata.remove(&w);
            }
            return Err(err);
        }
        // The old entry may have moved if both names live in the same directory.
        let src2 = e.find(self.ino, name)?.ok_or(EIO)?;
        match white {
            Some(w) => e.set_entry(self.ino, &src2, w, Kind::CharDev)?,
            None => e.remove_entry(self.ino, &src2)?,
        }
        if is_dir && nd != self.ino {
            e.moved(src.ino, self.ino, nd)?;
        }
        e.touch(src.ino, false, true)?;
        e.iwrite(src.ino)?;
        Ok(white.map(|w| self.fs.iget(&e, w) as Arc<dyn Node>))
    }

    /// Drop one link to `ino`; frees it now if unreferenced, else when last closed.
    fn drop_link(&self, e: &mut Ext, ino: u32, dir: bool) -> KResult<()> {
        e.links_add(ino, if dir { -2 } else { -1 })?;
        e.iwrite(ino)?;
        if e.links(ino)? == 0 {
            let live = self.fs.nodes.lock().contains_key(&ino);
            // One being dropped frees it itself.
            if !live {
                e.free_inode(ino)?;
                e.idata.remove(&ino);
            }
        }
        Ok(())
    }
}

impl Drop for Inode {
    fn drop(&mut self) {
        let mut e = self.fs.e.lock();
        // Opened again while this waited: the new one has the inode now.
        let mut nodes = self.fs.nodes.lock();
        let me = self as *const Inode;
        if nodes.get(&self.ino).is_none_or(|w| w.as_ptr() != me) {
            return;
        }
        nodes.remove(&self.ino);
        drop(nodes);
        if e.ro {
            e.idata.remove(&self.ino);
            return;
        }
        let gone = e.links(self.ino).map(|l| l == 0).unwrap_or(false);
        e.linkable.remove(&self.ino);
        if gone && e.idata.contains_key(&self.ino) {
            let _ = e.free_inode(self.ino);
        } else {
            let _ = e.sync_inode(self.ino);
        }
        if let Some(d) = e.idata.remove(&self.ino) {
            for (_, f) in d.pages {
                frame::decref(f);
            }
        }
    }
}

impl Node for Inode {
    fn can_odirect(&self) -> bool {
        self.kind() == Kind::File
    }
    /// ext4_getattr: i_crtime, when the inode has room for it.
    fn btime(&self) -> Option<Timespec> {
        let mut e = self.ext();
        let r = e.raw(self.ino).ok()?;
        (r.len() > 128 && fits(r, I_CRTIME)).then(|| get_time(r, I_CRTIME))
    }

    fn stat(&self) -> Stat {
        let mut e = self.ext();
        let size = e.size(self.ino).unwrap_or(0);
        let r = match e.raw(self.ino) {
            Ok(r) => r.clone(),
            Err(_) => return Stat::default(),
        };
        let mode = g16(&r, I_MODE) as u32;
        let kind = Kind::from_mode(mode);
        let rdev = if matches!(kind, Kind::CharDev | Kind::BlockDev) {
            let old = g32(&r, I_BLOCK);
            if old != 0 {
                (((old >> 8) & 0xff) as u64) << 8 | (old & 0xff) as u64
            } else {
                let n = g32(&r, I_BLOCK + 4);
                let major = ((n & 0xfff00) >> 8) as u64;
                let minor = ((n & 0xff) | ((n >> 12) & 0xfff00)) as u64;
                (major << 8) | minor
            }
        } else {
            0
        };
        let ts = |o: usize| get_time(&r, o);
        Stat {
            dev: self.fs.dev,
            ino: self.ino as u64,
            mode,
            nlink: g16(&r, I_LINKS) as u32,
            uid: g16(&r, I_UID) as u32 | (g16(&r, I_UID_HIGH) as u32) << 16,
            gid: g16(&r, I_GID) as u32 | (g16(&r, I_GID_HIGH) as u32) << 16,
            rdev,
            size,
            blocks: g32(&r, I_BLOCKS) as u64 | (g16(&r, I_BLOCKS_HI) as u64) << 32,
            atime: ts(I_ATIME),
            mtime: ts(I_MTIME),
            ctime: ts(I_CTIME),
        }
    }

    fn open(self: Arc<Self>, flags: u32) -> KResult<Arc<dyn Node>> {
        let (kind, rdev) = {
            let s = self.stat();
            (Kind::from_mode(s.mode), s.rdev)
        };
        match kind {
            Kind::CharDev | Kind::BlockDev => crate::dev::open(self, rdev, flags),
            Kind::Fifo => crate::pipe::open_fifo(self, flags),
            Kind::Socket => Err(ENXIO),
            _ => Ok(self),
        }
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        const FIBMAP: u32 = 1;
        match cmd {
            FIBMAP => {
                // The physical block of a logical block (0 for a hole).
                if !crate::task::cred::capable(crate::task::cred::CAP_SYS_RAWIO) {
                    return Err(EPERM);
                }
                let lb: i32 = crate::uaccess::read(arg)?;
                if lb < 0 {
                    return Err(EINVAL);
                }
                let mut e = self.ext();
                if e.kind(self.ino)? != Kind::File {
                    return Err(EINVAL);
                }
                let b = e.bmap(self.ino, lb as u64, false)?;
                crate::uaccess::write::<i32>(arg, b as i32)?;
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }

    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let mut done = 0;
        // Chunked so the filesystem lock (and interrupts) is released regularly.
        while done < buf.len() {
            let k = (buf.len() - done).min(64 * 1024);
            let mut e = self.ext();
            match e.kind(self.ino)? {
                Kind::Dir => return Err(EISDIR),
                Kind::File => {}
                _ => return Err(EINVAL),
            }
            let n = e.read(self.ino, off + done as u64, &mut buf[done..done + k])?;
            done += n;
            if n < k {
                break;
            }
        }
        Ok(done)
    }

    fn write_at(&self, off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        let mut done = 0;
        while done < buf.len() {
            let k = (buf.len() - done).min(64 * 1024);
            let _s = self.fs.sizing.lock();
            let mut e = self.ext();
            if e.kind(self.ino)? != Kind::File {
                return Err(EINVAL);
            }
            // Even through a descriptor from before (ext4_write_checks).
            if g32(e.raw(self.ino)?, I_FLAGS) & super::attr::IMMUTABLE_FL != 0 {
                return Err(EPERM);
            }
            match e.write(self.ino, off + done as u64, &buf[done..done + k]) {
                Ok(n) => {
                    done += n;
                    if n < k {
                        break;
                    }
                }
                Err(err) if done == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    fn truncate(&self, len: u64) -> KResult<()> {
        let _s = self.fs.sizing.lock();
        let mut e = self.ext();
        if g32(e.raw(self.ino)?, I_FLAGS) & super::attr::IMMUTABLE_FL != 0 {
            return Err(EPERM);
        }
        match e.kind(self.ino)? {
            Kind::Dir => Err(EISDIR),
            Kind::File => {
                let shrinks = len < e.size(self.ino)?;
                let r = e.truncate(self.ino, len);
                let faulted = e.idata.get(&self.ino).is_some_and(|d| d.faulted);
                drop(e);
                if shrinks && faulted {
                    crate::mm::vm::cut_file(self.map_key(), len.div_ceil(PAGE as u64), None);
                }
                r
            }
            _ => Err(EINVAL),
        }
    }

    fn fallocate(&self, mode: u32, off: u64, len: u64) -> KResult<()> {
        const MOVES: u32 = 0x28; // COLLAPSE_RANGE, INSERT_RANGE
        // The locks turn interrupts off: 128 MB at a time. A truncation may
        // come between, where Linux's waits.
        const PART: u64 = 128 << 20;
        let end = off + len;
        self.ext().may_fallocate(self.ino, mode, end)?;
        super::perm::kill_priv(self);
        let mut at = off;
        loop {
            let to = match mode & MOVES {
                0 => end.min((at / PART + 1) * PART),
                _ => end,
            };
            let _s = self.fs.sizing.lock();
            let mut e = self.ext();
            let mut cut = Cut::default();
            let r = e.fallocate(self.ino, mode, at, to - at, &mut cut);
            let faulted = e.idata.get(&self.ino).is_some_and(|d| d.faulted);
            let size = e.size(self.ino);
            drop(e);
            if faulted {
                let holes = cut.from.is_none().then_some(&cut.gone);
                let first = cut.from.or(cut.gone.keys().next().copied());
                if let Some(first) = first {
                    crate::mm::vm::cut_file(self.map_key(), first, holes);
                }
            }
            cut.gone.into_values().for_each(frame::decref);
            r?;
            let punch = mode & super::FALLOC_FL_PUNCH_HOLE != 0;
            if to == end || punch && to >= size? {
                return Ok(());
            }
            if crate::task::signal::fatal_pending(crate::task::current()) {
                return Err(EINTR);
            }
            at = to;
        }
    }

    fn seek_data(&self, mut off: i64, hole: bool) -> Option<KResult<u64>> {
        loop {
            let mut e = self.ext();
            if !matches!(e.kind(self.ino), Ok(Kind::File)) {
                return None;
            }
            match e.seek_data(self.ino, off, hole) {
                Ok(Ok(at)) => return Some(Ok(at)),
                Ok(Err(next)) => off = next,
                Err(e) => return Some(Err(e)),
            }
        }
    }

    fn map_key(&self) -> (usize, u64) {
        (Arc::as_ptr(&self.fs) as *const u8 as usize, self.ino as u64)
    }

    fn get_page(&self, idx: u64) -> KResult<crate::mm::frame::Page> {
        let mut e = self.ext();
        if e.kind(self.ino)? != Kind::File {
            return Err(ENODEV);
        }
        if idx >= e.size(self.ino)?.div_ceil(PAGE as u64) {
            return Err(EFAULT); // cut off since
        }
        let p = e.page(self.ino, idx).map(crate::mm::frame::Page::of)?;
        e.idata.get_mut(&self.ino).unwrap().faulted = true;
        Ok(p)
    }

    fn map_shared_writable(&self) {
        let mut e = self.ext();
        if e.raw(self.ino).is_ok() {
            e.idata.get_mut(&self.ino).unwrap().mapped = true;
        }
    }

    fn fsync(&self) -> KResult<()> {
        let mut e = self.ext();
        e.sync_inode(self.ino)?;
        if e.sb_dirty {
            e.write_super()?;
        }
        e.disk.flush()
    }

    /// Flush the filesystem containing this node.
    fn syncfs(&self) -> KResult<()> {
        self.fs.sync()
    }
    fn statfs(&self) -> Option<StatFs> {
        Some(self.fs.statfs())
    }
    /// generic_encode_ino32_fh: FILEID_INO32_GEN (inode, generation).
    fn file_handle(&self) -> Option<(i32, Vec<u8>)> {
        let generation = g32(self.ext().raw(self.ino).ok()?, 100);
        let mut h = Vec::with_capacity(8);
        h.extend_from_slice(&self.ino.to_le_bytes());
        h.extend_from_slice(&generation.to_le_bytes());
        Some((1, h))
    }
    /// generic_encode_ino32_fh with a parent: FILEID_INO32_GEN_PARENT
    /// (inode, generation, parent inode, parent generation).
    fn connectable_handle(&self, parent: Option<&dyn Node>) -> Option<(i32, Vec<u8>)> {
        let (ty, mut h) = self.file_handle()?;
        let Some(p) = parent else {
            return Some((ty, h));
        };
        let (_, ph) = p.file_handle()?;
        h.extend_from_slice(&ph);
        Some((2, h))
    }
    /// ext4_fh_to_dentry: an in-use inode with a matching generation.
    fn decode_handle(&self, ty: i32, fh: &[u8]) -> KResult<Arc<dyn Node>> {
        // FILEID_INO32_GEN and FILEID_INO32_GEN_PARENT.
        if !(ty == 1 || ty == 2) || fh.len() < 8 {
            return Err(ESTALE);
        }
        let ino = u32::from_le_bytes(fh[0..4].try_into().unwrap());
        let generation = u32::from_le_bytes(fh[4..8].try_into().unwrap());
        let mut e = self.ext();
        if (ino < e.first_ino && ino != ROOT_INO) || ino > e.groups * e.ipg {
            return Err(ESTALE);
        }
        let known = e.idata.contains_key(&ino);
        let r = e.raw(ino).map_err(|_| ESTALE)?;
        let free = g16(r, I_LINKS) == 0 || g16(r, I_MODE) == 0;
        if free || generation != 0 && g32(r, 100) != generation {
            if !known {
                e.idata.remove(&ino);
            }
            return Err(ESTALE);
        }
        Ok(self.fs.iget(&e, ino))
    }

    fn lookup(&self, name: &str) -> KResult<Arc<dyn Node>> {
        let mut e = self.ext();
        Self::dir_check(&mut e, self.ino)?;
        let ino = e.find(self.ino, name)?.ok_or(ENOENT)?.ino;
        Ok(self.fs.iget(&e, ino))
    }

    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        let mut e = self.ext();
        Self::dir_check(&mut e, self.ino)?;
        if e.links(self.ino)? == 0 {
            return Err(ENOENT); // removed
        }
        let ents = e.dir_entries(self.ino)?;
        let bs = e.bs as u64;
        let mut v = Vec::with_capacity(ents.len());
        for d in ents {
            let kind = match d.ft {
                1 => Kind::File,
                2 => Kind::Dir,
                3 => Kind::CharDev,
                4 => Kind::BlockDev,
                5 => Kind::Fifo,
                6 => Kind::Socket,
                7 => Kind::Symlink,
                _ => e.kind(d.ino).unwrap_or(Kind::File),
            };
            // On-disk order, by the entry's offset (Linux, for directories
            // without an htree index): stable while others are removed.
            v.push(DirEntry {
                name: d.name,
                ino: d.ino as u64,
                kind,
                cookie: d.lb * bs + d.off as u64 + 1,
            });
        }
        Ok(v)
    }

    fn create(&self, name: &str, kind: Kind, mode: u32, rdev: u64) -> KResult<Arc<dyn Node>> {
        let n = {
            let mut e = self.ext();
            Self::dir_check(&mut e, self.ino)?;
            if e.ro {
                return Err(EROFS);
            }
            if e.links(self.ino)? == 0 {
                return Err(ENOENT);
            }
            if e.find(self.ino, name)?.is_some() {
                return Err(EEXIST);
            }
            if kind == Kind::Dir && e.links(self.ino)? >= 65000 {
                return Err(EMLINK);
            }
            let ino = e.new_inode(self.ino, kind, mode, 0, 0)?;
            match kind {
                Kind::Dir => {
                    p16(e.raw(ino)?, I_LINKS, 2);
                    let b = e.bmap(ino, 0, true)?;
                    let mut blk = vec![0u8; e.bs];
                    e.put_dirent(&mut blk, 0, ino, 12, ".", 2);
                    let (bs, room) = (e.bs, e.dir_room());
                    e.put_dirent(&mut blk, 12, self.ino, room - 12, "..", 2);
                    if e.csum.is_some() {
                        e.put_tail(&mut blk);
                    }
                    e.dir_bwrite(ino, b, blk)?;
                    e.set_size(ino, bs as u64)?;
                    e.links_add(self.ino, 1)?;
                    e.iwrite(self.ino)?;
                }
                Kind::CharDev | Kind::BlockDev => {
                    p16(e.raw(ino)?, I_LINKS, 1);
                    let (major, minor) = ((rdev >> 8) as u32, (rdev & 0xff) as u32);
                    if major < 256 && minor < 256 {
                        p32(e.raw(ino)?, I_BLOCK, major << 8 | minor);
                    } else {
                        let n = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
                        p32(e.raw(ino)?, I_BLOCK + 4, n);
                    }
                }
                _ => p16(e.raw(ino)?, I_LINKS, 1),
            }
            e.iwrite(ino)?;
            if let Err(err) = e.add_entry(self.ino, name, ino, kind) {
                let _ = e.free_inode(ino);
                e.idata.remove(&ino);
                if kind == Kind::Dir {
                    let _ = e.links_add(self.ino, -1);
                    let _ = e.iwrite(self.ino);
                }
                return Err(err);
            }
            self.fs.iget(&e, ino)
        };
        Ok(n)
    }

    fn create_tmpfile(&self, mode: u32, linkable: bool) -> KResult<Arc<dyn Node>> {
        let n = {
            let mut e = self.ext();
            Self::dir_check(&mut e, self.ino)?;
            if e.ro {
                return Err(EROFS);
            }
            if e.links(self.ino)? == 0 {
                return Err(EPERM); // removed
            }
            // Link count 0: freed when the last reference goes.
            let ino = e.new_inode(self.ino, Kind::File, mode, 0, 0)?;
            p16(e.raw(ino)?, I_LINKS, 0);
            e.iwrite(ino)?;
            if linkable {
                e.linkable.insert(ino);
            }
            self.fs.iget(&e, ino)
        };
        Ok(n)
    }

    fn symlink(&self, name: &str, target: &str) -> KResult<Arc<dyn Node>> {
        if target.len() >= 4096 {
            return Err(ENAMETOOLONG);
        }
        let n = {
            let mut e = self.ext();
            Self::dir_check(&mut e, self.ino)?;
            if e.ro {
                return Err(EROFS);
            }
            if e.links(self.ino)? == 0 {
                return Err(ENOENT);
            }
            if e.find(self.ino, name)?.is_some() {
                return Err(EEXIST);
            }
            let ino = e.new_inode(self.ino, Kind::Symlink, 0o777, 0, 0)?;
            p16(e.raw(ino)?, I_LINKS, 1);
            if target.len() < 60 {
                let r = e.raw(ino)?;
                r[I_BLOCK..I_BLOCK + target.len()].copy_from_slice(target.as_bytes());
            } else {
                if e.extents {
                    e.ext_init(ino)?;
                }
                let b = e.bmap(ino, 0, true)?;
                let mut blk = vec![0u8; e.bs];
                blk[..target.len()].copy_from_slice(target.as_bytes());
                e.bwrite(b, &blk)?;
            }
            e.set_size(ino, target.len() as u64)?;
            e.iwrite(ino)?;
            if let Err(err) = e.add_entry(self.ino, name, ino, Kind::Symlink) {
                let _ = e.free_inode(ino);
                e.idata.remove(&ino);
                return Err(err);
            }
            self.fs.iget(&e, ino)
        };
        Ok(n)
    }

    fn readlink(&self) -> KResult<String> {
        let mut e = self.ext();
        if e.kind(self.ino)? != Kind::Symlink {
            return Err(EINVAL);
        }
        let size = e.size(self.ino)? as usize;
        if size > 4096 {
            return Err(EIO);
        }
        let bytes = if e.fast_symlink(self.ino)? {
            e.raw(self.ino)?[I_BLOCK..I_BLOCK + size.min(60)].to_vec()
        } else {
            let b = e.bmap(self.ino, 0, false)?;
            if b == 0 {
                return Err(EIO);
            }
            e.bread(b)?[..size].to_vec()
        };
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn link(&self, name: &str, target: &Arc<dyn Node>) -> KResult<()> {
        let ino = self.child(target)?;
        let mut e = self.ext();
        Self::dir_check(&mut e, self.ino)?;
        if e.ro {
            return Err(EROFS);
        }
        // The directory may have been removed since the caller's check.
        if e.links(self.ino)? == 0 {
            return Err(ENOENT);
        }
        let kind = e.kind(ino)?;
        if kind == Kind::Dir {
            return Err(EPERM);
        }
        // An unlinked file stays so, but for an O_TMPFILE one (once).
        if e.links(ino)? == 0 && !e.linkable.remove(&ino) {
            return Err(ENOENT);
        }
        if e.links(ino)? >= 65000 {
            return Err(EMLINK);
        }
        if e.find(self.ino, name)?.is_some() {
            return Err(EEXIST);
        }
        e.add_entry(self.ino, name, ino, kind)?;
        e.links_add(ino, 1)?;
        e.iwrite(ino)
    }

    fn unlink(&self, name: &str, dir: bool) -> KResult<()> {
        if name == "." || name == ".." {
            return Err(if dir { EINVAL } else { EISDIR });
        }
        let mut e = self.ext();
        Self::dir_check(&mut e, self.ino)?;
        if e.ro {
            return Err(EROFS);
        }
        let ent = e.find(self.ino, name)?.ok_or(ENOENT)?;
        let is_dir = e.kind(ent.ino)? == Kind::Dir;
        if dir && !is_dir {
            return Err(ENOTDIR);
        }
        if !dir && is_dir {
            return Err(EISDIR);
        }
        if is_dir && !e.is_empty_dir(ent.ino)? {
            return Err(ENOTEMPTY);
        }
        e.remove_entry(self.ino, &ent)?;
        if is_dir {
            e.links_add(self.ino, -1)?;
            e.iwrite(self.ino)?;
        }
        self.drop_link(&mut e, ent.ino, is_dir)
    }

    fn rename(&self, name: &str, newdir: &Arc<dyn Node>, newname: &str) -> KResult<()> {
        self.move_entry(name, newdir, newname, false).map(drop)
    }

    fn rename_whiteout(
        &self,
        name: &str,
        newdir: &Arc<dyn Node>,
        newname: &str,
    ) -> KResult<Arc<dyn Node>> {
        self.move_entry(name, newdir, newname, true)?.ok_or(EINVAL)
    }

    /// ext4_cross_rename.
    fn exchange(&self, name: &str, newdir: &Arc<dyn Node>, newname: &str) -> KResult<()> {
        let (od, nd) = (self.ino, self.child(newdir)?);
        let mut e = self.ext();
        Self::dir_check(&mut e, od)?;
        Self::dir_check(&mut e, nd)?;
        if e.ro {
            return Err(EROFS);
        }
        let a = e.find(od, name)?.ok_or(ENOENT)?;
        let b = e.find(nd, newname)?.ok_or(ENOENT)?;
        if a.ino == b.ino {
            return Ok(());
        }
        let (ka, kb) = (e.kind(a.ino)?, e.kind(b.ino)?);
        if od != nd
            && (ka == Kind::Dir && e.is_below(nd, a.ino)?
                || kb == Kind::Dir && e.is_below(od, b.ino)?)
        {
            return Err(EINVAL);
        }
        e.set_entry(nd, &b, a.ino, ka)?;
        e.set_entry(od, &a, b.ino, kb)?;
        for (ino, kind, from, to) in [(a.ino, ka, od, nd), (b.ino, kb, nd, od)] {
            if kind == Kind::Dir && od != nd {
                e.moved(ino, from, to)?;
            }
            e.touch(ino, false, true)?;
            e.iwrite(ino)?;
        }
        Ok(())
    }

    fn xattr_get(&self, name: &str) -> KResult<Vec<u8>> {
        let (i, n) = xattr_split(name).ok_or(EOPNOTSUPP)?;
        let mut e = self.ext();
        let v = e
            .xattrs(self.ino)?
            .into_iter()
            .find(|x| x.0 == i && x.1 == n.as_bytes())
            .map(|x| x.2)
            .ok_or(ENODATA)?;
        // POSIX ACLs are kept in the ext4_acl format.
        if i == 2 || i == 3 {
            return super::acl::from_disk(&v);
        }
        Ok(v)
    }

    fn posix_acl(&self) -> bool {
        true
    }

    fn xattr_set(&self, name: &str, value: &[u8], flags: u32) -> KResult<()> {
        let (i, n) = xattr_split(name).ok_or(EOPNOTSUPP)?;
        let disk;
        let value = if i == 2 || i == 3 {
            disk = super::acl::to_disk(value)?;
            &disk[..]
        } else {
            value
        };
        let mut e = self.ext();
        if e.ro {
            return Err(EROFS);
        }
        let mut v = e.xattrs(self.ino)?;
        let pos = v.iter().position(|x| x.0 == i && x.1 == n.as_bytes());
        match pos {
            Some(_) if flags & XATTR_CREATE != 0 => return Err(EEXIST),
            None if flags & XATTR_REPLACE != 0 => return Err(ENODATA),
            Some(p) => v[p].2 = value.to_vec(),
            None => v.push((i, n.as_bytes().to_vec(), value.to_vec())),
        }
        e.xattrs_write(self.ino, v)
    }

    fn xattr_remove(&self, name: &str) -> KResult<()> {
        let (i, n) = xattr_split(name).ok_or(EOPNOTSUPP)?;
        let mut e = self.ext();
        if e.ro {
            return Err(EROFS);
        }
        let mut v = e.xattrs(self.ino)?;
        let p = v
            .iter()
            .position(|x| x.0 == i && x.1 == n.as_bytes())
            .ok_or(ENODATA)?;
        v.remove(p);
        e.xattrs_write(self.ino, v)
    }

    fn xattr_list(&self) -> KResult<Vec<String>> {
        let mut e = self.ext();
        Ok(e.xattrs(self.ino)?
            .iter()
            .filter_map(|x| xattr_join(x.0, &x.1))
            .collect())
    }

    fn inode_flags(&self) -> u32 {
        let mut e = self.ext();
        e.raw(self.ino).map_or(0, |r| g32(r, I_FLAGS) & FL_VISIBLE)
    }
    fn has_fileattr(&self) -> bool {
        matches!(self.ext().kind(self.ino), Ok(Kind::File | Kind::Dir))
    }
    fn ignores_extsize(&self) -> bool {
        true
    }
    /// ext4_fileattr_set and ext4_ioctl_setflags. SYNC, DIRSYNC,
    /// JOURNAL_DATA and DAX are kept, without effect.
    fn set_inode_flags(&self, flags: u32) -> KResult<()> {
        let mut e = self.ext();
        if e.ro {
            return Err(EROFS);
        }
        let kind = e.kind(self.ino)?;
        if flags & !FL_VISIBLE != 0 || mask_flags(kind, flags) != flags {
            return Err(EOPNOTSUPP);
        }
        let old = g32(e.raw(self.ino)?, I_FLAGS);
        let new = flags & FL_MODIFIABLE | old & !FL_MODIFIABLE;
        if (new ^ old) & JOURNAL_DATA_FL != 0
            && !crate::task::cred::capable(crate::task::cred::CAP_SYS_RESOURCE)
        {
            return Err(EPERM);
        }
        if new & DAX_FL != 0 && old & DAX_EXCL != 0
            || old & DAX_FL != 0 && new & DAX_EXCL != 0
            || (new ^ old) & CASEFOLD_FL != 0
        {
            return Err(EOPNOTSUPP);
        }
        // The block map is converted last, as Linux does.
        let convert = (new ^ old) & EXTENTS_FL != 0;
        p32(
            e.raw(self.ino)?,
            I_FLAGS,
            new & !EXTENTS_FL | old & EXTENTS_FL,
        );
        e.touch(self.ino, false, true)?;
        e.iwrite(self.ino)?;
        match convert {
            true => e.convert_map(self.ino),
            false => Ok(()),
        }
    }
    fn set_mode(&self, mode: u32) -> KResult<()> {
        let mut e = self.ext();
        if e.ro {
            return Err(EROFS);
        }
        let r = e.raw(self.ino)?;
        let m = (g16(r, I_MODE) as u32 & S_IFMT) | (mode & 0o7777);
        p16(r, I_MODE, m as u16);
        e.touch(self.ino, false, true)?;
        e.iwrite(self.ino)
    }

    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
        let mut e = self.ext();
        if e.ro {
            return Err(EROFS);
        }
        // Even one that changes neither id (ext4_setattr).
        if g32(e.raw(self.ino)?, I_FLAGS) & super::attr::IMMUTABLE_FL != 0 {
            return Err(EPERM);
        }
        let r = e.raw(self.ino)?;
        if let Some(u) = uid {
            p16(r, I_UID, u as u16);
            p16(r, I_UID_HIGH, (u >> 16) as u16);
        }
        if let Some(g) = gid {
            p16(r, I_GID, g as u16);
            p16(r, I_GID_HIGH, (g >> 16) as u16);
        }
        e.touch(self.ino, false, true)?;
        e.iwrite(self.ino)
    }

    fn set_times(&self, atime: Option<Timespec>, mtime: Option<Timespec>) -> KResult<()> {
        let mut e = self.ext();
        if e.ro {
            return Err(EROFS);
        }
        let r = e.raw(self.ino)?;
        if let Some(a) = atime {
            put_time(r, I_ATIME, a);
        }
        if let Some(m) = mtime {
            put_time(r, I_MTIME, m);
        }
        e.touch(self.ino, false, true)?;
        e.iwrite(self.ino)
    }

    fn access_times(&self) -> Option<[Timespec; 3]> {
        let mut e = self.ext();
        if e.ro {
            return None;
        }
        let r = e.raw(self.ino).ok()?;
        (g32(r, I_FLAGS) & NOATIME_FL == 0)
            .then(|| [I_ATIME, I_MTIME, I_CTIME].map(|o| get_time(r, o)))
    }
    fn set_atime(&self, now: Timespec) {
        let mut e = self.ext();
        if let Ok(r) = e.raw(self.ino) {
            put_time(r, I_ATIME, now);
            let _ = e.iwrite(self.ino);
        }
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl Drop for Fs {
    /// Last reference gone (e.g. after a lazy umount): flush and mark clean.
    fn drop(&mut self) {
        // Deferred (lazy umount) path: nobody to return an error to, so log it;
        // the volume stays marked not clean.
        if let Err(err) = self.e.get_mut().finish() {
            crate::kprintln!(
                "ext2: final writeback failed ({:?}); volume left unclean",
                err
            );
        }
    }
}

/// Whether a live filesystem (mounted or detached but still referenced) uses `disk`.
pub fn disk_in_use(disk: &Arc<Disk>) -> bool {
    MOUNTED
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .any(|f| Arc::ptr_eq(&f.e.lock().disk, disk))
}

/// Mounted ext filesystems (for sync(2)).
static MOUNTED: SpinLock<Vec<Weak<Fs>>> = SpinLock::new(Vec::new());

pub fn register(fs: &Arc<Fs>) {
    let mut m = MOUNTED.lock();
    m.retain(|w| w.strong_count() > 0);
    m.push(Arc::downgrade(fs));
}

/// The UUID of the mounted filesystem with device number `dev`.
pub fn uuid(dev: u64) -> Option<[u8; 16]> {
    let v: Vec<Arc<Fs>> = MOUNTED.lock().iter().filter_map(|w| w.upgrade()).collect();
    let fs = v.into_iter().find(|f| f.dev == dev)?;
    let e = fs.e.lock();
    e.sb[S_UUID..S_UUID + 16].try_into().ok()
}

pub fn sync_all() {
    let v: Vec<Arc<Fs>> = MOUNTED.lock().iter().filter_map(|w| w.upgrade()).collect();
    for fs in v {
        let _ = fs.sync();
    }
}

/// Power-off: flush every mounted volume and mark it clean.
pub fn shutdown() {
    let v: Vec<Arc<Fs>> = MOUNTED.lock().iter().filter_map(|w| w.upgrade()).collect();
    for fs in v {
        if let Err(e) = fs.unmount() {
            crate::kprintln!("ext2: unmount failed: {:?}", e);
        }
    }
}

/// Filesystem object of a mounted root node (for umount/remount).
pub fn fs_of(n: &Arc<dyn Node>) -> Option<Arc<Fs>> {
    n.as_any().downcast_ref::<Inode>().map(|i| i.fs.clone())
}
