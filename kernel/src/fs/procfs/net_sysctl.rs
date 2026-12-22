//! /proc/sys/net: Linux 7.0's entries, modes and defaults (net_table.rs),
//! with conf and neigh directories for each interface of the reader's
//! network namespace. Values are per namespace (NetNs::sysctl); the port,
//! ping and backlog settings take effect (net::NetNs), the rest are kept.
use super::*;

use super::net_table::{CONF4, CONF6, NEIGH4, NEIGH6, NET};

/// Entries only the "default" neigh directory has (Linux's neigh_table
/// garbage collection settings).
const NEIGH_TABLE_ONLY: [&str; 4] = ["gc_interval", "gc_thresh1", "gc_thresh2", "gc_thresh3"];

fn links() -> Vec<(&'static str, u32)> {
    crate::net::current()
        .links
        .lock()
        .iter()
        .map(|l| (l.name, l.mtu))
        .collect()
}

fn ino_of(path: &str) -> u64 {
    // FNV-1a, in a range of its own.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.bytes() {
        h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3);
    }
    0x0300_0000_0000 | (h & 0xff_ffff_ffff)
}

/// The per-interface table of `fam`/`kind` (ipv4 or ipv6, conf or neigh).
fn dev_table(fam: &str, kind: &str) -> Option<&'static [(&'static str, u32, &'static str)]> {
    Some(match (fam, kind) {
        ("ipv4", "conf") => &CONF4,
        ("ipv6", "conf") => &CONF6,
        ("ipv4", "neigh") => &NEIGH4,
        ("ipv6", "neigh") => &NEIGH6,
        _ => return None,
    })
}

/// The directories of `fam`/`kind`: all (conf only), default, then each
/// interface.
fn devs(kind: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if kind == "conf" {
        v.push("all".into());
    }
    v.push("default".into());
    v.extend(links().into_iter().map(|(n, _)| n.to_string()));
    v
}

/// Mode and default of the file at `path`, if there is one.
fn entry(path: &str) -> Option<(u32, String)> {
    if let Some((_, m, d)) = NET.iter().find(|(p, _, _)| *p == path) {
        return Some((*m, d.to_string()));
    }
    let mut it = path.split('/');
    let (fam, kind, dev, key) = (it.next()?, it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || !devs(kind).iter().any(|d| d == dev) {
        return None;
    }
    if kind == "neigh" && dev != "default" && NEIGH_TABLE_ONLY.contains(&key) {
        return None;
    }
    let (_, m, d) = dev_table(fam, kind)?.iter().find(|(k, _, _)| *k == key)?;
    // Where Linux's all and lo start out other than default.
    let d = match (fam, kind, dev, key) {
        ("ipv4", "conf", "all", "accept_source_route") => "0".into(),
        ("ipv4", "conf", "lo", "disable_policy" | "disable_xfrm") => "1".into(),
        ("ipv6", "conf", "all", "accept_dad") => "0".into(),
        ("ipv6", "conf", "lo", "accept_dad" | "use_tempaddr") => "-1".into(),
        ("ipv6", "conf", d, "mtu") if d != "all" && d != "default" => links()
            .iter()
            .find(|(n, _)| *n == d)
            .map(|(_, mtu)| format!("{mtu}"))
            .unwrap_or_else(|| d.to_string()),
        _ => d.to_string(),
    };
    Some((*m, d))
}

fn is_dir(path: &str) -> bool {
    if NET.iter().any(|(p, _, _)| {
        p.len() > path.len() && p.starts_with(path) && p.as_bytes()[path.len()] == b'/'
    }) {
        return true;
    }
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        [fam] => *fam == "ipv4" || *fam == "ipv6",
        [fam, kind] => dev_table(fam, kind).is_some(),
        [fam, kind, dev] => dev_table(fam, kind).is_some() && devs(kind).iter().any(|d| d == dev),
        _ => false,
    }
}

fn children(path: &str) -> Vec<(String, Kind)> {
    let mut v: Vec<(String, Kind)> = Vec::new();
    let mut add = |n: &str, k: Kind| {
        if !v.iter().any(|(x, _)| x == n) {
            v.push((n.to_string(), k));
        }
    };
    let pre = if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    };
    for (p, _, _) in NET.iter() {
        if let Some(rest) = p.strip_prefix(pre.as_str()) {
            match rest.split_once('/') {
                Some((d, _)) => add(d, Kind::Dir),
                None => add(rest, Kind::File),
            }
        }
    }
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        [fam] if *fam == "ipv4" || *fam == "ipv6" => {
            add("conf", Kind::Dir);
            add("neigh", Kind::Dir);
        }
        [fam, kind] if dev_table(fam, kind).is_some() => {
            for d in devs(kind) {
                add(&d, Kind::Dir);
            }
        }
        [fam, kind, dev] => {
            if let Some(t) = dev_table(fam, kind) {
                for (k, _, _) in t.iter() {
                    if *kind == "neigh" && *dev != "default" && NEIGH_TABLE_ONLY.contains(k) {
                        continue;
                    }
                    add(k, Kind::File);
                }
            }
        }
        _ => {}
    }
    v
}

/// Whether every field of `s` is an integer (proc_dointvec and friends).
fn numeric(s: &str) -> bool {
    let mut n = 0;
    for x in s.split_whitespace() {
        if x.parse::<i128>().is_err() {
            return false;
        }
        n += 1;
    }
    n > 0
}

/// The value at `path` in the reader's namespace.
fn value(path: &str, def: &str) -> String {
    crate::net::current()
        .sysctl
        .lock()
        .get(path)
        .cloned()
        .unwrap_or_else(|| def.to_string())
}

/// Store `new` at `path` in the writer's namespace, with the entries
/// Linux moves along. ipv4's ip_forward and conf/all/forwarding are one
/// value; a change of it (only a change: devinet_sysctl_forward) sets
/// every ipv4 conf directory's forwarding (inet_forward_change). ipv6's
/// conf/all/forwarding sets every ipv6 one's on any write
/// (addrconf_fixup_forwarding).
fn store(path: &str, new: String) {
    const V4_ALL: &str = "ipv4/conf/all/forwarding";
    let fam = match path {
        "ipv4/ip_forward" | V4_ALL => Some("ipv4"),
        "ipv6/conf/all/forwarding" => Some("ipv6"),
        _ => None,
    };
    let dirs = if fam.is_some() {
        devs("conf")
    } else {
        Vec::new()
    };
    let ns = crate::net::current();
    let mut m = ns.sysctl.lock();
    let fan = match fam {
        Some("ipv4") => m.get(V4_ALL).map_or("0", |v| v.as_str()) != new,
        Some(_) => true,
        None => false,
    };
    if fan {
        for d in &dirs {
            m.insert(format!("{}/conf/{d}/forwarding", fam.unwrap()), new.clone());
        }
    }
    if fam == Some("ipv4") {
        m.insert("ipv4/ip_forward".into(), new.clone());
        m.insert(V4_ALL.into(), new.clone());
    }
    m.insert(path.into(), new);
}

/// Linux's checks on the settings that take effect; the new fields.
fn check(path: &str, mut v: Vec<i64>) -> KResult<Vec<i64>> {
    let ns = crate::net::current();
    let within = |v: &[i64], lo: i64, hi: i64| v.iter().all(|x| (lo..=hi).contains(x));
    match path {
        "ipv4/ip_local_port_range" => {
            if !within(&v, 1, 65535) || v[1] < v[0] || v[0] < ns.prot_sock() as i64 {
                return Err(EINVAL);
            }
        }
        "ipv4/ip_unprivileged_port_start" => {
            let low = ns.sysctl_ints("ipv4/ip_local_port_range", [32768, 60999])[0];
            if !within(&v, 0, 65535) || low < v[0] {
                return Err(EINVAL);
            }
        }
        "ipv4/ping_group_range" => {
            if !within(&v, 0, u32::MAX as i64 - 1) {
                return Err(EINVAL);
            }
            if v[1] < v[0] {
                v = alloc::vec![1, 0];
            }
        }
        "core/somaxconn" if !within(&v, 0, i32::MAX as i64) => return Err(EINVAL),
        _ => {}
    }
    Ok(v)
}

fn file(path: String, mode: u32, def: String) -> Arc<dyn Node> {
    let (p1, d1) = (path.clone(), def.clone());
    // A string entry by its default (numbers otherwise), for write
    // positions.
    let string = !numeric(&def);
    Arc::new(Sysctl {
        ino: ino_of(&path),
        string,
        mode,
        get: Box::new(move || {
            if mode & 0o444 == 0 {
                return Ok(Vec::new());
            }
            let v = value(&p1, &d1);
            // An IPv6 stable_secret reads as EIO until one is set.
            if p1.ends_with("/stable_secret") && v.is_empty() {
                return Err(EIO);
            }
            // Integers are tab-separated, as Linux prints them.
            let v = if numeric(&v) {
                v.split_whitespace().collect::<Vec<_>>().join("\t")
            } else {
                v
            };
            Ok(format!("{v}\n").into_bytes())
        }),
        put: Box::new(move |b| {
            if mode & 0o222 == 0 {
                return Err(EACCES);
            }
            if mode & 0o444 == 0 {
                // route/flush: any write flushes the (empty) route cache.
                return Ok(());
            }
            let t = core::str::from_utf8(b).map_err(|_| EINVAL)?.trim();
            let new = if numeric(&def) {
                // As many integers as the default has; fewer leave the
                // rest as they were.
                let mut cur: Vec<i64> = value(&path, &def)
                    .split_whitespace()
                    .map(|x| x.parse().unwrap_or(0))
                    .collect();
                let vals: Vec<&str> = t.split_whitespace().collect();
                if vals.is_empty() || vals.len() > cur.len() {
                    return Err(EINVAL);
                }
                for (i, x) in vals.iter().enumerate() {
                    cur[i] = x.parse().map_err(|_| EINVAL)?;
                }
                let cur = check(&path, cur)?;
                cur.iter()
                    .map(|x| format!("{x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                if path.ends_with("/stable_secret") {
                    // An IPv6 address, printed in full (%pI6).
                    let a: core::net::Ipv6Addr = t.parse().map_err(|_| EINVAL)?;
                    let g = a.segments().map(|x| format!("{x:04x}"));
                    let v = g.join(":");
                    crate::net::current().sysctl.lock().insert(path.clone(), v);
                    return Ok(());
                }
                match path.as_str() {
                    "ipv4/tcp_congestion_control" if !["reno", "cubic"].contains(&t) => {
                        return Err(ENOENT);
                    }
                    "ipv4/tcp_allowed_congestion_control"
                        if t.split_whitespace()
                            .any(|x| !["reno", "cubic"].contains(&x)) =>
                    {
                        return Err(ENOENT);
                    }
                    _ => {}
                }
                t.to_string()
            };
            store(&path, new);
            Ok(())
        }),
        put_len: None,
    })
}

/// The directory /proc/sys/net/`path` ("" for /proc/sys/net itself).
pub(super) fn dir(path: String) -> Arc<dyn Node> {
    let p2 = path.clone();
    let full = if path.is_empty() {
        "net".to_string()
    } else {
        format!("net/{path}")
    };
    Arc::new(Dir {
        order: DirOrder::Name,
        ino: ino_of(&full),
        mode: 0o555,
        owner: None,
        count_subdirs: false,
        self_access: false,
        parent: None,
        list: Box::new(move || children(&path)),
        get: Box::new(move |n| {
            let sub = if p2.is_empty() {
                n.to_string()
            } else {
                format!("{p2}/{n}")
            };
            if let Some((mode, def)) = entry(&sub) {
                return Ok(file(sub, mode, def));
            }
            if is_dir(&sub) {
                return Ok(dir(sub));
            }
            Err(ENOENT)
        }),
    })
}
