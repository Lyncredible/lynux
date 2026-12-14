//! cpio "newc" archive unpacking into the root filesystem.
use super::path::{self, Base};
use super::*;
use alloc::collections::BTreeMap;

fn hex(b: &[u8]) -> u64 {
    b.iter().fold(0, |a, &c| {
        a * 16 + (c as char).to_digit(16).unwrap_or(0) as u64
    })
}

/// Returns number of entries unpacked.
pub fn unpack(data: &[u8], root: &Arc<dyn Node>) -> KResult<usize> {
    let base = Base {
        node: root.clone(),
        path: "/".into(),
    };
    let mut off = 0usize;
    let mut count = 0;
    let mut inodes: BTreeMap<u64, Arc<dyn Node>> = BTreeMap::new();
    loop {
        // Archives may be concatenated, separated by zero padding (as on Linux).
        while data.get(off) == Some(&0) {
            off += 1;
        }
        if off + 110 > data.len() {
            break;
        }
        let h = &data[off..off + 110];
        if &h[0..6] != b"070701" && &h[0..6] != b"070702" {
            return Err(EINVAL);
        }
        let f = |i: usize| hex(&h[6 + i * 8..14 + i * 8]);
        let (ino, mode, uid, gid, nlink, mtime, size) =
            (f(0), f(1) as u32, f(2), f(3), f(4), f(5), f(6) as usize);
        let (rmaj, rmin) = (f(9), f(10));
        let namesize = f(11) as usize;
        let name_start = off + 110;
        let name_end = name_start.checked_add(namesize).ok_or(EINVAL)?;
        if namesize == 0 || name_end > data.len() {
            return Err(EINVAL);
        }
        // The name must be NUL-terminated; extra trailing NULs are padding.
        let raw = &data[name_start..name_end];
        if raw[namesize - 1] != 0 {
            return Err(EINVAL);
        }
        let len = raw.iter().position(|&b| b == 0).unwrap();
        if raw[len..].iter().any(|&b| b != 0) {
            return Err(EINVAL);
        }
        let name = core::str::from_utf8(&raw[..len]).map_err(|_| EINVAL)?;
        let data_start = (name_end + 3) & !3;
        let data_end = data_start.checked_add(size).ok_or(EINVAL)?;
        if data_end > data.len() {
            return Err(EINVAL);
        }
        let body = &data[data_start..data_end];
        off = (data_start + size + 3) & !3;
        if name == "TRAILER!!!" {
            inodes.clear(); // hard link inode numbers are per archive
            continue;
        }
        let name = name.trim_start_matches("./");
        if name.is_empty() || name == "." {
            continue;
        }
        let (dir, _, last) = path::resolve_parent(root, &base, name)?;
        let kind = Kind::from_mode(mode);
        let node =
            if let (true, Some(existing)) = (nlink > 1 && kind != Kind::Dir, inodes.get(&ino)) {
                dir.link(&last, existing)?;
                existing.clone()
            } else {
                let n = match kind {
                    Kind::Dir => match dir.lookup(&last) {
                        Ok(n) => n,
                        Err(_) => dir.create(&last, kind, mode, 0)?,
                    },
                    Kind::Symlink => {
                        if let Ok(old) = dir.lookup(&last) {
                            dir.unlink(&last, old.kind() == Kind::Dir)?;
                        }
                        dir.symlink(&last, core::str::from_utf8(body).map_err(|_| EINVAL)?)?
                    }
                    _ => {
                        // A later archive replaces what an earlier one put
                        // here (Linux: clean_path, then O_TRUNC).
                        match dir.lookup(&last) {
                            Ok(old) if kind == Kind::File && old.kind() == Kind::File => {
                                old.truncate(0)?;
                                old
                            }
                            Ok(old) => {
                                dir.unlink(&last, old.kind() == Kind::Dir)?;
                                dir.create(&last, kind, mode, (rmaj << 8) | rmin)?
                            }
                            Err(_) => dir.create(&last, kind, mode, (rmaj << 8) | rmin)?,
                        }
                    }
                };
                if nlink > 1 && kind != Kind::Dir {
                    inodes.insert(ino, n.clone());
                }
                n
            };
        if kind == Kind::File && !body.is_empty() {
            node.write_at(0, body, false)?;
        }
        let _ = node.set_mode(mode);
        let _ = node.set_owner(Some(uid as u32), Some(gid as u32));
        let t = Timespec {
            sec: mtime as i64,
            nsec: 0,
        };
        let _ = node.set_times(Some(t), Some(t));
        count += 1;
    }
    // No trailer: only zero padding may remain.
    if data
        .get(off..)
        .is_some_and(|rest| rest.iter().any(|&b| b != 0))
    {
        return Err(EINVAL);
    }
    Ok(count)
}
