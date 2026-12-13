//! Linux key retention service (add_key, request_key, keyctl).
use crate::errno::*;
use crate::sync::SpinLock;
use crate::task::current;
use crate::uaccess;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const KEY_SPEC_THREAD_KEYRING: i32 = -1;
const KEY_SPEC_PROCESS_KEYRING: i32 = -2;
const KEY_SPEC_SESSION_KEYRING: i32 = -3;
const KEY_SPEC_USER_KEYRING: i32 = -4;
const KEY_SPEC_USER_SESSION_KEYRING: i32 = -5;

const KEYCTL_GET_KEYRING_ID: i32 = 0;
const KEYCTL_JOIN_SESSION_KEYRING: i32 = 1;
const KEYCTL_UPDATE: i32 = 2;
const KEYCTL_REVOKE: i32 = 3;
const KEYCTL_CHOWN: i32 = 4;
const KEYCTL_SETPERM: i32 = 5;
const KEYCTL_DESCRIBE: i32 = 6;
const KEYCTL_CLEAR: i32 = 7;
const KEYCTL_LINK: i32 = 8;
const KEYCTL_UNLINK: i32 = 9;
const KEYCTL_SEARCH: i32 = 10;
const KEYCTL_READ: i32 = 11;
const KEYCTL_SET_REQKEY_KEYRING: i32 = 14;
const KEYCTL_SET_TIMEOUT: i32 = 15;
const KEYCTL_SESSION_TO_PARENT: i32 = 18;
const KEYCTL_INVALIDATE: i32 = 21;
const KEYCTL_MOVE: i32 = 30;
const KEYCTL_CAPABILITIES: i32 = 31;

const KEYCTL_MOVE_EXCL: u32 = 1;

const DEFAULT_PERM: u32 = 0x3f01_0000;
const MAX_PAYLOAD: usize = 32767;
const MAX_SEARCH_DEPTH: usize = 8;

/// Per-process keyring attachments. `session` and `jit` are inherited across fork;
/// `process` is per-process and starts unset in forked children.
#[derive(Clone, Copy, Default)]
pub struct ProcKeys {
    pub process: Option<i32>,
    pub session: Option<i32>,
    pub jit: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyType {
    User,
    Logon,
    Keyring,
}

impl KeyType {
    fn parse(s: &str) -> KResult<Self> {
        match s {
            "user" => Ok(Self::User),
            "logon" => Ok(Self::Logon),
            "keyring" => Ok(Self::Keyring),
            _ => Err(ENODEV),
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Logon => "logon",
            Self::Keyring => "keyring",
        }
    }
}

struct Key {
    serial: i32,
    ty: KeyType,
    desc: String,
    uid: u32,
    gid: u32,
    perm: u32,
    revoked: bool,
    invalidated: bool,
    expiry_ns: Option<u64>,
    payload: Vec<u8>,
    children: Vec<i32>,
}

impl Key {
    fn check_valid(&self) -> KResult<()> {
        if self.invalidated {
            return Err(ENOKEY);
        }
        if self.revoked {
            return Err(EKEYREVOKED);
        }
        if let Some(exp) = self.expiry_ns {
            if crate::arch::time::monotonic_ns() >= exp {
                return Err(EKEYEXPIRED);
            }
        }
        Ok(())
    }
}

struct KeyStore {
    next_serial: i32,
    keys: BTreeMap<i32, Key>,
    /// Per-uid (user_keyring, user_session_keyring).
    user_rings: BTreeMap<u32, (i32, i32)>,
    /// Named session keyrings indexed by (uid, name).
    named_sessions: BTreeMap<(u32, String), i32>,
}

impl KeyStore {
    const fn new() -> Self {
        Self {
            next_serial: 1,
            keys: BTreeMap::new(),
            user_rings: BTreeMap::new(),
            named_sessions: BTreeMap::new(),
        }
    }

    fn alloc_key(
        &mut self,
        ty: KeyType,
        desc: String,
        uid: u32,
        gid: u32,
        payload: Vec<u8>,
    ) -> i32 {
        let serial = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        self.keys.insert(
            serial,
            Key {
                serial,
                ty,
                desc,
                uid,
                gid,
                perm: DEFAULT_PERM,
                revoked: false,
                invalidated: false,
                expiry_ns: None,
                payload,
                children: Vec::new(),
            },
        );
        serial
    }

    fn user_rings(&mut self, uid: u32, gid: u32) -> (i32, i32) {
        if let Some(&pair) = self.user_rings.get(&uid) {
            return pair;
        }
        let u = self.alloc_key(
            KeyType::Keyring,
            format!("_uid.{uid}"),
            uid,
            gid,
            Vec::new(),
        );
        let s = self.alloc_key(
            KeyType::Keyring,
            format!("_uid_ses.{uid}"),
            uid,
            gid,
            Vec::new(),
        );
        if let Some(sr) = self.keys.get_mut(&s) {
            sr.children.push(u);
        }
        self.user_rings.insert(uid, (u, s));
        (u, s)
    }

    fn get(&self, serial: i32) -> KResult<&Key> {
        let k = self.keys.get(&serial).ok_or(ENOKEY)?;
        k.check_valid()?;
        Ok(k)
    }

    fn would_cycle(&self, ring: i32, child: i32, depth: usize) -> bool {
        if ring == child {
            return true;
        }
        if depth >= MAX_SEARCH_DEPTH {
            return true;
        }
        let Some(k) = self.keys.get(&child) else {
            return false;
        };
        if k.ty != KeyType::Keyring {
            return false;
        }
        k.children
            .iter()
            .any(|&c| self.would_cycle(ring, c, depth + 1))
    }

    fn link_key(&mut self, ring: i32, key: i32) -> KResult<()> {
        let _ = self.get(key)?;
        {
            let r = self.get(ring)?;
            if r.ty != KeyType::Keyring {
                return Err(ENOTDIR);
            }
        }
        if self.would_cycle(ring, key, 0) {
            return Err(EDEADLK);
        }
        let (ty, desc) = {
            let k = self.keys.get(&key).unwrap();
            (k.ty, k.desc.clone())
        };
        // Displace any existing key in `ring` with the same (type, description).
        let replace = self
            .keys
            .get(&ring)
            .unwrap()
            .children
            .iter()
            .position(|&c| {
                c == key
                    || self
                        .keys
                        .get(&c)
                        .is_some_and(|ck| !ck.invalidated && ck.ty == ty && ck.desc == desc)
            });
        let r = self.keys.get_mut(&ring).unwrap();
        if let Some(pos) = replace {
            r.children[pos] = key;
        } else {
            r.children.push(key);
        }
        Ok(())
    }

    fn search_ring(&self, ring: i32, ty: KeyType, desc: &str, depth: usize) -> KResult<i32> {
        if depth > MAX_SEARCH_DEPTH {
            return Err(ENOKEY);
        }
        let r = self.get(ring)?;
        if r.ty != KeyType::Keyring {
            return Err(ENOTDIR);
        }
        let mut subrings = Vec::new();
        let mut stale_err = None;
        for &c in &r.children {
            let Some(k) = self.keys.get(&c) else {
                continue;
            };
            if k.invalidated {
                continue;
            }
            if k.ty == ty && k.desc == desc {
                match k.check_valid() {
                    Ok(()) => return Ok(k.serial),
                    Err(e) => {
                        stale_err = Some(e);
                        continue;
                    }
                }
            }
            if k.ty == KeyType::Keyring && k.check_valid().is_ok() {
                subrings.push(c);
            }
        }
        for sr in subrings {
            match self.search_ring(sr, ty, desc, depth + 1) {
                Ok(found) => return Ok(found),
                Err(e) if e != ENOKEY => stale_err = Some(e),
                Err(_) => {}
            }
        }
        Err(stale_err.unwrap_or(ENOKEY))
    }
}

static STORE: SpinLock<KeyStore> = SpinLock::new(KeyStore::new());

fn caller_uid_gid() -> (u32, u32) {
    let c = current().process.cred.lock();
    (c.euid, c.egid)
}

/// Resolve a key or special keyring ID (creating lazy special keyrings if `create`).
fn resolve_key(st: &mut KeyStore, id: i32, create: bool) -> KResult<i32> {
    let (uid, gid) = caller_uid_gid();
    let me = current();
    match id {
        KEY_SPEC_THREAD_KEYRING => {
            let mut inner = me.inner.lock();
            if let Some(s) = inner.thread_keyring {
                return Ok(s);
            }
            if !create {
                return Err(ENOKEY);
            }
            let s = st.alloc_key(KeyType::Keyring, "_tid".to_string(), uid, gid, Vec::new());
            inner.thread_keyring = Some(s);
            Ok(s)
        }
        KEY_SPEC_PROCESS_KEYRING => {
            let mut pk = me.process.keys.lock();
            if let Some(s) = pk.process {
                return Ok(s);
            }
            if !create {
                return Err(ENOKEY);
            }
            let s = st.alloc_key(KeyType::Keyring, "_pid".to_string(), uid, gid, Vec::new());
            pk.process = Some(s);
            Ok(s)
        }
        KEY_SPEC_SESSION_KEYRING => {
            let pk = me.process.keys.lock();
            if let Some(s) = pk.session {
                return Ok(s);
            }
            drop(pk);
            let (_, us) = st.user_rings(uid, gid);
            Ok(us)
        }
        KEY_SPEC_USER_KEYRING => {
            let (u, _) = st.user_rings(uid, gid);
            Ok(u)
        }
        KEY_SPEC_USER_SESSION_KEYRING => {
            let (_, us) = st.user_rings(uid, gid);
            Ok(us)
        }
        n if n > 0 => Ok(n),
        _ => Err(EINVAL),
    }
}

fn read_payload(ty: KeyType, payload: u64, plen: usize) -> KResult<Vec<u8>> {
    match ty {
        KeyType::Keyring => {
            if payload != 0 || plen != 0 {
                return Err(EINVAL);
            }
            Ok(Vec::new())
        }
        KeyType::User | KeyType::Logon => {
            if payload == 0 || plen == 0 || plen > MAX_PAYLOAD {
                return Err(EINVAL);
            }
            uaccess::read_vec(payload, plen)
        }
    }
}

/// add_key(2): create or update a key and link it into `keyring`.
pub fn sys_add_key(
    ty_ptr: u64,
    desc_ptr: u64,
    payload: u64,
    plen: usize,
    keyring: i32,
) -> KResult<u64> {
    let ty_str = uaccess::read_cstr(ty_ptr, 32)?;
    let desc = uaccess::read_cstr(desc_ptr, 4096)?;
    let ty = KeyType::parse(&ty_str)?;
    if desc.is_empty() || (ty == KeyType::Logon && !desc.contains(':')) {
        return Err(EINVAL);
    }
    let data = read_payload(ty, payload, plen)?;
    let (uid, gid) = caller_uid_gid();
    let mut st = STORE.lock();
    let dest = resolve_key(&mut st, keyring, true)?;
    {
        let r = st.get(dest)?;
        if r.ty != KeyType::Keyring {
            return Err(ENOTDIR);
        }
    }
    // Check if a matching non-revoked key already exists in `dest`.
    let existing = st
        .keys
        .get(&dest)
        .unwrap()
        .children
        .iter()
        .copied()
        .find(|&c| {
            st.keys
                .get(&c)
                .is_some_and(|k| k.check_valid().is_ok() && k.ty == ty && k.desc == desc)
        });
    if let Some(serial) = existing {
        if ty != KeyType::Keyring {
            st.keys.get_mut(&serial).unwrap().payload = data;
        }
        return Ok(serial as u64);
    }
    let serial = st.alloc_key(ty, desc, uid, gid, data);
    st.link_key(dest, serial)?;
    Ok(serial as u64)
}

/// request_key(2): search thread, process and session keyrings for a key.
pub fn sys_request_key(
    ty_ptr: u64,
    desc_ptr: u64,
    callout_ptr: u64,
    dest_keyring: i32,
) -> KResult<u64> {
    let ty_str = uaccess::read_cstr(ty_ptr, 32)?;
    let desc = uaccess::read_cstr(desc_ptr, 4096)?;
    if callout_ptr != 0 {
        let _ = uaccess::read_cstr(callout_ptr, 4096)?;
    }
    let ty = KeyType::parse(&ty_str)?;
    let mut st = STORE.lock();
    let me = current();
    let mut rings = Vec::new();
    if let Some(t) = me.inner.lock().thread_keyring {
        rings.push(t);
    }
    if let Some(p) = me.process.keys.lock().process {
        rings.push(p);
    }
    if let Ok(s) = resolve_key(&mut st, KEY_SPEC_SESSION_KEYRING, false) {
        rings.push(s);
    }
    let mut found = None;
    for r in rings {
        if let Ok(id) = st.search_ring(r, ty, &desc, 0) {
            found = Some(id);
            break;
        }
    }
    let serial = found.ok_or(ENOKEY)?;
    if dest_keyring != 0 {
        let dest = resolve_key(&mut st, dest_keyring, true)?;
        st.link_key(dest, serial)?;
    }
    Ok(serial as u64)
}

fn write_capped(buf: u64, buflen: usize, data: &[u8]) -> KResult<u64> {
    if buf != 0 && buflen > 0 {
        let n = buflen.min(data.len());
        uaccess::write_bytes(buf, &data[..n])?;
    }
    Ok(data.len() as u64)
}

/// keyctl(2): manipulate keyrings and keys.
pub fn sys_keyctl(cmd: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> KResult<u64> {
    let mut st = STORE.lock();
    match cmd {
        KEYCTL_GET_KEYRING_ID => {
            let id = resolve_key(&mut st, a2 as i32, a3 != 0)?;
            let _ = st.get(id)?;
            Ok(id as u64)
        }
        KEYCTL_JOIN_SESSION_KEYRING => {
            let (uid, gid) = caller_uid_gid();
            let id = if a2 == 0 {
                st.alloc_key(KeyType::Keyring, "_ses".to_string(), uid, gid, Vec::new())
            } else {
                drop(st);
                let name = uaccess::read_cstr(a2, 4096)?;
                if name.is_empty() {
                    return Err(EINVAL);
                }
                st = STORE.lock();
                if let Some(cur) = current().process.keys.lock().session {
                    if st
                        .keys
                        .get(&cur)
                        .is_some_and(|k| k.check_valid().is_ok() && k.desc == name)
                    {
                        return Ok(0);
                    }
                }
                if let Some(&existing) = st.named_sessions.get(&(uid, name.clone())) {
                    if st.get(existing).is_ok() {
                        existing
                    } else {
                        let s = st.alloc_key(KeyType::Keyring, name.clone(), uid, gid, Vec::new());
                        st.named_sessions.insert((uid, name), s);
                        s
                    }
                } else {
                    let s = st.alloc_key(KeyType::Keyring, name.clone(), uid, gid, Vec::new());
                    st.named_sessions.insert((uid, name), s);
                    s
                }
            };
            current().process.keys.lock().session = Some(id);
            Ok(id as u64)
        }
        KEYCTL_UPDATE => {
            let id = resolve_key(&mut st, a2 as i32, false)?;
            let ty = st.get(id)?.ty;
            if ty == KeyType::Keyring {
                return Err(EOPNOTSUPP);
            }
            drop(st);
            let data = read_payload(ty, a3, a4 as usize)?;
            let mut st = STORE.lock();
            let k = st.keys.get_mut(&id).ok_or(ENOKEY)?;
            k.check_valid()?;
            k.payload = data;
            Ok(0)
        }
        KEYCTL_REVOKE => {
            let id = resolve_key(&mut st, a2 as i32, false)?;
            let k = st.keys.get_mut(&id).ok_or(ENOKEY)?;
            if k.invalidated {
                return Err(ENOKEY);
            }
            k.revoked = true;
            Ok(0)
        }
        KEYCTL_CHOWN => {
            let id = resolve_key(&mut st, a2 as i32, false)?;
            let new_uid = a3 as i32;
            let new_gid = a4 as i32;
            let (euid, _) = caller_uid_gid();
            if new_uid != -1
                && new_uid as u32 != euid
                && !crate::task::cred::capable(crate::ns::CAP_SYS_ADMIN)
            {
                return Err(EACCES);
            }
            let k = st.keys.get_mut(&id).ok_or(ENOKEY)?;
            k.check_valid()?;
            if new_uid != -1 {
                k.uid = new_uid as u32;
            }
            if new_gid != -1 {
                k.gid = new_gid as u32;
            }
            Ok(0)
        }
        KEYCTL_SETPERM => {
            let id = resolve_key(&mut st, a2 as i32, false)?;
            let k = st.keys.get_mut(&id).ok_or(ENOKEY)?;
            k.check_valid()?;
            k.perm = a3 as u32;
            Ok(0)
        }
        KEYCTL_DESCRIBE => {
            let id = resolve_key(&mut st, a2 as i32, false)?;
            let k = st.get(id)?;
            let mut s = format!(
                "{};{};{};{:08x};{}",
                k.ty.as_str(),
                k.uid,
                k.gid,
                k.perm,
                k.desc
            );
            s.push('\0');
            drop(st);
            write_capped(a3, a4 as usize, s.as_bytes())
        }
        KEYCTL_CLEAR => {
            let id = resolve_key(&mut st, a2 as i32, false)?;
            let k = st.keys.get_mut(&id).ok_or(ENOKEY)?;
            k.check_valid()?;
            if k.ty != KeyType::Keyring {
                return Err(ENOTDIR);
            }
            k.children.clear();
            Ok(0)
        }
        KEYCTL_LINK => {
            let key = resolve_key(&mut st, a2 as i32, false)?;
            let ring = resolve_key(&mut st, a3 as i32, true)?;
            st.link_key(ring, key)?;
            Ok(0)
        }
        KEYCTL_UNLINK => {
            let key = resolve_key(&mut st, a2 as i32, false)?;
            let ring = resolve_key(&mut st, a3 as i32, false)?;
            let r = st.keys.get_mut(&ring).ok_or(ENOKEY)?;
            r.check_valid()?;
            if r.ty != KeyType::Keyring {
                return Err(ENOTDIR);
            }
            let pos = r.children.iter().position(|&c| c == key).ok_or(ENOENT)?;
            r.children.remove(pos);
            Ok(0)
        }
        KEYCTL_SEARCH => {
            let ring = resolve_key(&mut st, a2 as i32, false)?;
            drop(st);
            let ty_str = uaccess::read_cstr(a3, 32)?;
            let desc = uaccess::read_cstr(a4, 4096)?;
            let ty = KeyType::parse(&ty_str)?;
            let mut st = STORE.lock();
            let found = st.search_ring(ring, ty, &desc, 0)?;
            if a5 as i32 != 0 {
                let dest = resolve_key(&mut st, a5 as i32, true)?;
                st.link_key(dest, found)?;
            }
            Ok(found as u64)
        }
        KEYCTL_READ => {
            let id = resolve_key(&mut st, a2 as i32, false)?;
            let k = st.get(id)?;
            let (ty, data): (KeyType, Vec<u8>) = match k.ty {
                KeyType::User => (KeyType::User, k.payload.clone()),
                KeyType::Logon => return Err(EOPNOTSUPP),
                KeyType::Keyring => {
                    let mut out = Vec::with_capacity(k.children.len() * 4);
                    for &c in &k.children {
                        if st.keys.get(&c).is_some_and(|ck| !ck.invalidated) {
                            out.extend_from_slice(&c.to_le_bytes());
                        }
                    }
                    (KeyType::Keyring, out)
                }
            };
            drop(st);
            if ty == KeyType::User {
                // Linux user_read only copies when the buffer fits the full payload.
                if a3 != 0 && (a4 as usize) >= data.len() {
                    uaccess::write_bytes(a3, &data)?;
                }
                Ok(data.len() as u64)
            } else {
                write_capped(a3, a4 as usize, &data)
            }
        }
        KEYCTL_SET_REQKEY_KEYRING => {
            let req = a2 as i32;
            let mut pk = current().process.keys.lock();
            let old = pk.jit;
            if req != -1 {
                if !(0..=7).contains(&req) {
                    return Err(EINVAL);
                }
                pk.jit = req;
            }
            Ok(old as u64)
        }
        KEYCTL_SET_TIMEOUT => {
            let id = resolve_key(&mut st, a2 as i32, false)?;
            let secs = a3 as u32;
            let k = st.keys.get_mut(&id).ok_or(ENOKEY)?;
            k.check_valid()?;
            k.expiry_ns = if secs == 0 {
                None
            } else {
                Some(
                    crate::arch::time::monotonic_ns()
                        .saturating_add((secs as u64).saturating_mul(1_000_000_000)),
                )
            };
            Ok(0)
        }
        KEYCTL_SESSION_TO_PARENT => {
            let sess = current().process.keys.lock().session;
            let parent = current().process.parent.lock().upgrade();
            if let (Some(s), Some(p)) = (sess, parent) {
                p.keys.lock().session = Some(s);
            }
            Ok(0)
        }
        KEYCTL_INVALIDATE => {
            let id = resolve_key(&mut st, a2 as i32, false)?;
            let k = st.keys.get_mut(&id).ok_or(ENOKEY)?;
            k.check_valid()?;
            k.invalidated = true;
            Ok(0)
        }
        KEYCTL_MOVE => {
            let key = resolve_key(&mut st, a2 as i32, false)?;
            let from = resolve_key(&mut st, a3 as i32, false)?;
            let to = resolve_key(&mut st, a4 as i32, true)?;
            let flags = a5 as u32;
            if flags & !KEYCTL_MOVE_EXCL != 0 {
                return Err(EINVAL);
            }
            let (ty, desc) = {
                let k = st.get(key)?;
                (k.ty, k.desc.clone())
            };
            {
                let fr = st.get(from)?;
                if fr.ty != KeyType::Keyring {
                    return Err(ENOTDIR);
                }
                if !fr.children.contains(&key) {
                    return Err(ENOENT);
                }
            }
            {
                let tr = st.get(to)?;
                if tr.ty != KeyType::Keyring {
                    return Err(ENOTDIR);
                }
                if flags & KEYCTL_MOVE_EXCL != 0
                    && tr.children.iter().any(|&c| {
                        st.keys
                            .get(&c)
                            .is_some_and(|ck| !ck.invalidated && ck.ty == ty && ck.desc == desc)
                    })
                {
                    return Err(EEXIST);
                }
            }
            if from != to {
                st.link_key(to, key)?;
                if let Some(pos) = st
                    .keys
                    .get(&from)
                    .unwrap()
                    .children
                    .iter()
                    .position(|&c| c == key)
                {
                    st.keys.get_mut(&from).unwrap().children.remove(pos);
                }
            }
            Ok(0)
        }
        KEYCTL_CAPABILITIES => {
            drop(st);
            // CAPABILITIES (0x01) | INVALIDATE (0x20) | MOVE (0x80) = 0xa1
            let caps = [0xa1u8, 0x00];
            write_capped(a2, a3 as usize, &caps)
        }
        _ => Err(EOPNOTSUPP),
    }
}
