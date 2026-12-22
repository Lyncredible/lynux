//! Linux key retention service (add_key, request_key, keyctl), with the
//! kernel's permission model: per-key possessor/user/group/other masks,
//! possession by search from the caller's thread, process and session
//! keyrings, and lookup flags per operation (security/keys/keyctl.c).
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

// Permission bits (one byte each for possessor, user, group, other).
const VIEW: u32 = 0x01;
const READ: u32 = 0x02;
const WRITE: u32 = 0x04;
const SEARCH: u32 = 0x08;
const LINK: u32 = 0x10;
const SETATTR: u32 = 0x20;
const ALL: u32 = 0x3f;
/// No permission check (KEY_NEED_UNLINK, KEY_DEFER_PERM_CHECK).
const NO_CHECK: u32 = 0;
const POS: u32 = 24;
const USR: u32 = 16;
const GRP: u32 = 8;

/// A key with no group (user keyrings); described as the overflow gid.
const INVALID_ID: u32 = u32::MAX;

const MAX_PAYLOAD: usize = 32767;
/// KEYRING_SEARCH_MAX_DEPTH: nesting below the starting keyring.
const MAX_SEARCH_DEPTH: usize = 6;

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
    fn parse(s: &str) -> Option<Self> {
        match s {
            "user" => Some(Self::User),
            "logon" => Some(Self::Logon),
            "keyring" => Some(Self::Keyring),
            _ => None,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Logon => "logon",
            Self::Keyring => "keyring",
        }
    }
    /// key_create_or_update's default permissions for add_key.
    fn default_perm(self) -> u32 {
        let pos = VIEW | SEARCH | LINK | SETATTR | WRITE;
        let pos = if self == Self::Logon { pos } else { pos | READ };
        (pos << POS) | (VIEW << USR)
    }
}

struct Key {
    serial: i32,
    /// Creation order (the kernel's keyring name list is in this order).
    seq: u64,
    ty: KeyType,
    desc: String,
    uid: u32,
    gid: u32,
    perm: u32,
    revoked: bool,
    invalidated: bool,
    /// Negatively instantiated (KEY_FLAG_NEGATIVE): searches stop at it
    /// with ENOKEY.
    negative: bool,
    expiry_ns: Option<u64>,
    payload: Vec<u8>,
    children: Vec<i32>,
}

impl Key {
    fn expired(&self) -> bool {
        self.expiry_ns
            .is_some_and(|e| crate::arch::time::monotonic_ns() >= e)
    }

    /// key_validate.
    fn check_valid(&self) -> KResult<()> {
        if self.invalidated {
            return Err(ENOKEY);
        }
        if self.revoked {
            return Err(EKEYREVOKED);
        }
        if self.expired() {
            return Err(EKEYEXPIRED);
        }
        Ok(())
    }
}

/// The caller's credentials and keyrings.
struct Caller {
    uid: u32,
    gid: u32,
    fsuid: u32,
    fsgid: u32,
}

fn caller() -> Caller {
    let c = current().process.cred.lock();
    Caller {
        uid: c.uid,
        gid: c.gid,
        fsuid: c.fsuid,
        fsgid: c.fsgid,
    }
}

/// key_task_permission.
fn key_perm(k: &Key, c: &Caller, possessed: bool, need: u32) -> KResult<()> {
    if need == NO_CHECK {
        return Ok(());
    }
    let mut kperm = if k.uid == c.fsuid {
        k.perm >> USR
    } else if k.gid != INVALID_ID
        && k.perm & (ALL << GRP) != 0
        && (k.gid == c.fsgid || crate::fs::perm::in_group(k.gid))
    {
        k.perm >> GRP
    } else {
        k.perm
    };
    if possessed {
        kperm |= k.perm >> POS;
    }
    if kperm & need & ALL != need {
        return Err(EACCES);
    }
    Ok(())
}

/// One keyring search (struct keyring_search_context).
struct Search<'a> {
    c: &'a Caller,
    possessed: bool,
    matches: &'a dyn Fn(&Key) -> bool,
    /// KEYRING_SEARCH_NO_STATE_CHECK / NO_CHECK_PERM / DETECT_TOO_DEEP.
    no_state: bool,
    no_perm: bool,
    too_deep: bool,
    /// The reason the last matching key was skipped.
    skipped: Errno,
}

struct KeyStore {
    next_seq: u64,
    keys: BTreeMap<i32, Key>,
    /// Per-uid (user_keyring, user_session_keyring).
    user_rings: BTreeMap<u32, (i32, i32)>,
}

impl KeyStore {
    const fn new() -> Self {
        Self {
            next_seq: 0,
            keys: BTreeMap::new(),
            user_rings: BTreeMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn alloc_key(
        &mut self,
        ty: KeyType,
        desc: String,
        uid: u32,
        gid: u32,
        perm: u32,
        payload: Vec<u8>,
    ) -> i32 {
        // key_alloc_serial: random, at least 3, unique.
        let serial = loop {
            let s = (crate::dev::random_u64() & 0x7fff_ffff) as i32;
            if s >= 3 && !self.keys.contains_key(&s) {
                break s;
            }
        };
        self.next_seq += 1;
        self.keys.insert(
            serial,
            Key {
                serial,
                seq: self.next_seq,
                ty,
                desc,
                uid,
                gid,
                perm,
                revoked: false,
                invalidated: false,
                negative: false,
                expiry_ns: None,
                payload,
                children: Vec::new(),
            },
        );
        serial
    }

    /// look_up_user_keyrings: the user and user-session keyrings of `uid`.
    fn user_rings(&mut self, uid: u32) -> (i32, i32) {
        if let Some(&pair) = self.user_rings.get(&uid) {
            return pair;
        }
        let perm = ((ALL & !SETATTR) << POS) | (ALL << USR);
        let u = self.alloc_key(
            KeyType::Keyring,
            format!("_uid.{uid}"),
            uid,
            INVALID_ID,
            perm,
            Vec::new(),
        );
        let s = self.alloc_key(
            KeyType::Keyring,
            format!("_uid_ses.{uid}"),
            uid,
            INVALID_ID,
            perm,
            Vec::new(),
        );
        self.keys.get_mut(&s).unwrap().children.push(u);
        self.user_rings.insert(uid, (u, s));
        (u, s)
    }

    /// A live (not yet garbage-collected) key.
    fn live(&self, serial: i32) -> Option<&Key> {
        self.keys.get(&serial).filter(|k| !k.invalidated)
    }

    fn ring(&self, serial: i32) -> KResult<&Key> {
        let r = self.live(serial).ok_or(ENOKEY)?;
        if r.ty != KeyType::Keyring {
            return Err(ENOTDIR);
        }
        Ok(r)
    }

    /// keyring_search_iterator: whether `k` is the key searched for.
    fn take(&self, k: &Key, s: &mut Search) -> bool {
        if !(s.matches)(k) {
            return false;
        }
        if !s.no_state {
            if k.invalidated {
                return false;
            }
            if k.expired() {
                s.skipped = EKEYEXPIRED;
                return false;
            }
            if k.revoked {
                s.skipped = EKEYREVOKED;
                return false;
            }
        }
        if !s.no_perm && key_perm(k, s.c, s.possessed, SEARCH).is_err() {
            s.skipped = EACCES;
            return false;
        }
        if !s.no_state && k.negative {
            s.skipped = ENOKEY;
            return false;
        }
        true
    }

    /// search_nested_keyrings from `top`: Ok(None) when not found,
    /// Err(ELOOP) when too deep and asked to detect it.
    fn search(&self, top: i32, s: &mut Search) -> KResult<Option<i32>> {
        let Some(t) = self.keys.get(&top) else {
            return Ok(None);
        };
        if self.take(t, s) {
            return Ok(Some(top));
        }
        self.search_in(top, 0, s)
    }

    fn search_in(&self, ring: i32, sp: usize, s: &mut Search) -> KResult<Option<i32>> {
        let Some(r) = self.keys.get(&ring) else {
            return Ok(None);
        };
        for &c in &r.children {
            if let Some(k) = self.keys.get(&c)
                && self.take(k, s)
            {
                return Ok(Some(c));
            }
        }
        for &c in &r.children {
            let Some(k) = self.keys.get(&c) else {
                continue;
            };
            if k.ty != KeyType::Keyring || k.invalidated || k.revoked {
                continue;
            }
            if sp >= MAX_SEARCH_DEPTH {
                if s.too_deep {
                    return Err(ELOOP);
                }
                continue;
            }
            if !s.no_perm && key_perm(k, s.c, s.possessed, SEARCH).is_err() {
                continue;
            }
            if let Some(f) = self.search_in(c, sp + 1, s)? {
                return Ok(Some(f));
            }
        }
        Ok(None)
    }

    /// keyring_search_rcu: search a keyring the caller may search.
    fn search_ring(&self, top: i32, s: &mut Search) -> KResult<i32> {
        let t = self.live(top).ok_or(ENOKEY)?;
        if t.ty != KeyType::Keyring {
            return Err(ENOTDIR);
        }
        if !s.no_perm {
            key_perm(t, s.c, s.possessed, SEARCH)?;
        }
        s.skipped = ENOKEY;
        match self.search(top, s)? {
            Some(f) => Ok(f),
            None => Err(s.skipped),
        }
    }

    /// The caller's thread, process and session (or existing user-session)
    /// keyrings, in search order.
    fn proc_rings(&self) -> Vec<i32> {
        let me = current();
        let mut v = Vec::new();
        v.extend(me.inner.lock().thread_keyring);
        let pk = *me.process.keys.lock();
        v.extend(pk.process);
        match pk.session {
            Some(s) => v.push(s),
            None => {
                let uid = me.process.cred.lock().uid;
                v.extend(self.user_rings.get(&uid).map(|p| p.1));
            }
        }
        v
    }

    /// search_process_keyrings_rcu with `matches`; the first error other
    /// than "not found" wins when nothing is found.
    fn search_process(
        &self,
        c: &Caller,
        matches: &dyn Fn(&Key) -> bool,
        no_state: bool,
    ) -> KResult<i32> {
        let mut err = None;
        for r in self.proc_rings() {
            let mut s = Search {
                c,
                possessed: true,
                matches,
                no_state,
                no_perm: false,
                too_deep: false,
                skipped: ENOKEY,
            };
            match self.search_ring(r, &mut s) {
                Ok(f) => return Ok(f),
                Err(e) if e == ENOKEY => {}
                Err(e) => err = err.or(Some(e)),
            }
        }
        Err(err.unwrap_or(ENOKEY))
    }

    /// Whether the caller possesses `serial`.
    fn possessed(&self, c: &Caller, serial: i32) -> bool {
        self.search_process(c, &|k: &Key| k.serial == serial, true)
            .is_ok()
    }

    /// keyring_detect_cycle: linking `key` into `ring`.
    fn detect_cycle(&self, c: &Caller, ring: i32, key: i32) -> KResult<()> {
        let mut s = Search {
            c,
            possessed: false,
            matches: &|k: &Key| k.serial == ring,
            no_state: true,
            no_perm: true,
            too_deep: true,
            skipped: ENOKEY,
        };
        match self.search(key, &mut s)? {
            Some(_) => Err(EDEADLK),
            None => Ok(()),
        }
    }

    /// key_link: link `key` into `ring`, displacing a key of the same type
    /// and description.
    fn link_key(&mut self, c: &Caller, ring: i32, key: i32) -> KResult<()> {
        self.ring(ring)?;
        let k = self.keys.get(&key).ok_or(ENOKEY)?;
        let (ty, desc) = (k.ty, k.desc.clone());
        if ty == KeyType::Keyring {
            self.detect_cycle(c, ring, key)?;
        }
        let replace = self.keys[&ring].children.iter().position(|&ch| {
            ch == key
                || self
                    .keys
                    .get(&ch)
                    .is_some_and(|ck| ck.ty == ty && ck.desc == desc)
        });
        let r = self.keys.get_mut(&ring).unwrap();
        match replace {
            Some(pos) => r.children[pos] = key,
            None => r.children.push(key),
        }
        Ok(())
    }

    fn unlink_key(&mut self, ring: i32, key: i32) -> KResult<()> {
        let r = self.keys.get_mut(&ring).ok_or(ENOKEY)?;
        let pos = r.children.iter().position(|&c| c == key).ok_or(ENOENT)?;
        r.children.remove(pos);
        Ok(())
    }

    /// find_keyring_by_name: the oldest keyring called `name` the caller
    /// may search (without possession).
    fn named_ring(&self, c: &Caller, name: &str) -> Option<i32> {
        self.keys
            .values()
            .filter(|k| {
                k.ty == KeyType::Keyring
                    && !k.invalidated
                    && !k.revoked
                    && k.desc == name
                    && key_perm(k, c, false, SEARCH).is_ok()
            })
            .min_by_key(|k| k.seq)
            .map(|k| k.serial)
    }
}

static STORE: SpinLock<KeyStore> = SpinLock::new(KeyStore::new());

/// lookup_user_key flags.
const CREATE: u32 = 1;
const PARTIAL: u32 = 2;
/// A negative key is ENOKEY, before the permission check (Linux's
/// lookup without KEY_LOOKUP_PARTIAL: wait_for_key_construction).
const POSITIVE: u32 = 4;

/// lookup_user_key: resolve `id` (a serial or KEY_SPEC_*), checking
/// `need` permission. Returns the serial and whether it is possessed.
fn lookup(st: &mut KeyStore, c: &Caller, id: i32, lflags: u32, need: u32) -> KResult<(i32, bool)> {
    let me = current();
    let ring_perm = (ALL << POS) | (VIEW << USR);
    let (serial, possessed) = match id {
        KEY_SPEC_THREAD_KEYRING => {
            let mut inner = me.inner.lock();
            let s = match inner.thread_keyring {
                Some(s) => s,
                None if lflags & CREATE != 0 => {
                    let s = st.alloc_key(
                        KeyType::Keyring,
                        "_tid".to_string(),
                        c.uid,
                        c.gid,
                        ring_perm,
                        Vec::new(),
                    );
                    inner.thread_keyring = Some(s);
                    s
                }
                None => return Err(ENOKEY),
            };
            (s, true)
        }
        KEY_SPEC_PROCESS_KEYRING => {
            let mut pk = me.process.keys.lock();
            let s = match pk.process {
                Some(s) => s,
                None if lflags & CREATE != 0 => {
                    let s = st.alloc_key(
                        KeyType::Keyring,
                        "_pid".to_string(),
                        c.uid,
                        c.gid,
                        ring_perm,
                        Vec::new(),
                    );
                    pk.process = Some(s);
                    s
                }
                None => return Err(ENOKEY),
            };
            (s, true)
        }
        KEY_SPEC_SESSION_KEYRING => {
            let cur = me.process.keys.lock().session;
            let s = match cur {
                Some(s) => s,
                // Accessing a missing session keyring installs one: a new
                // anonymous one when creating, else the user-session one.
                None if lflags & CREATE != 0 => {
                    st.user_rings(c.uid);
                    st.alloc_key(
                        KeyType::Keyring,
                        "_ses".to_string(),
                        c.uid,
                        c.gid,
                        ring_perm | (READ << USR),
                        Vec::new(),
                    )
                }
                None => st.user_rings(c.uid).1,
            };
            me.process.keys.lock().session = Some(s);
            (s, true)
        }
        KEY_SPEC_USER_KEYRING => (st.user_rings(c.uid).0, true),
        KEY_SPEC_USER_SESSION_KEYRING => (st.user_rings(c.uid).1, true),
        n if n > 0 => {
            st.live(n).ok_or(ENOKEY)?;
            (n, st.possessed(c, n))
        }
        _ => return Err(EINVAL),
    };
    let k = st.live(serial).ok_or(ENOKEY)?;
    if lflags & PARTIAL != 0 && need != NO_CHECK {
        k.check_valid()?;
    }
    if (lflags & PARTIAL == 0 || lflags & POSITIVE != 0) && need != NO_CHECK && k.negative {
        return Err(ENOKEY);
    }
    key_perm(k, c, possessed, need)?;
    Ok((serial, possessed))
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
/// A key type, description or callout string: one too long for its
/// buffer is EINVAL, as Linux's key_get_type_from_user and strndup_user.
fn user_str(p: u64, max: usize) -> KResult<alloc::string::String> {
    match uaccess::read_cstr(p, max) {
        Err(ENAMETOOLONG) => Err(EINVAL),
        r => r,
    }
}

pub fn sys_add_key(
    ty_ptr: u64,
    desc_ptr: u64,
    payload: u64,
    plen: usize,
    keyring: i32,
) -> KResult<u64> {
    // Linux checks the payload length before reading anything.
    if plen > 1024 * 1024 - 1 {
        return Err(EINVAL);
    }
    let ty_str = user_str(ty_ptr, 32)?;
    let desc = user_str(desc_ptr, 4096)?;
    let ty = KeyType::parse(&ty_str).ok_or(ENODEV)?;
    if desc.is_empty() || (ty == KeyType::Logon && !desc.contains(':')) {
        return Err(EINVAL);
    }
    let data = read_payload(ty, payload, plen)?;
    let c = caller();
    let mut st = STORE.lock();
    let (dest, dposs) = lookup(&mut st, &c, keyring, CREATE | PARTIAL, WRITE)?;
    st.ring(dest)?;
    // Types with an update method update a matching key in place (keyrings
    // are always created anew, displacing the old link).
    if ty != KeyType::Keyring {
        let existing = st.keys[&dest].children.iter().copied().find(|&ch| {
            st.keys
                .get(&ch)
                .is_some_and(|k| !k.invalidated && !k.revoked && k.ty == ty && k.desc == desc)
        });
        if let Some(serial) = existing {
            key_perm(&st.keys[&serial], &c, dposs, WRITE)?;
            let k = st.keys.get_mut(&serial).unwrap();
            // __key_update: a successful update instantiates a negative
            // key, which drops its negative timeout.
            if k.negative {
                k.negative = false;
                k.expiry_ns = None;
            }
            k.payload = data;
            return Ok(serial as u64);
        }
    }
    let serial = st.alloc_key(ty, desc, c.fsuid, c.fsgid, ty.default_perm(), data);
    if let Err(e) = st.link_key(&c, dest, serial) {
        st.keys.remove(&serial);
        return Err(e);
    }
    Ok(serial as u64)
}

/// request_key(2): search the caller's keyrings. There is no upcall
/// (/sbin/request-key): a key that is not found is ENOKEY.
pub fn sys_request_key(
    ty_ptr: u64,
    desc_ptr: u64,
    callout_ptr: u64,
    dest_keyring: i32,
) -> KResult<u64> {
    let ty_str = user_str(ty_ptr, 32)?;
    let desc = user_str(desc_ptr, 4096)?;
    if callout_ptr != 0 {
        let _ = user_str(callout_ptr, 4096)?;
    }
    let c = caller();
    let mut st = STORE.lock();
    let dest = if dest_keyring != 0 {
        Some(lookup(&mut st, &c, dest_keyring, CREATE, WRITE)?.0)
    } else {
        None
    };
    let ty = KeyType::parse(&ty_str).ok_or(ENOKEY)?;
    let serial = match st.search_process(&c, &|k: &Key| k.ty == ty && k.desc == desc, false) {
        Ok(s) => s,
        Err(e) if e == ENOKEY && callout_ptr != 0 => {
            // A live negative key is the answer until it expires.
            let neg =
                |k: &Key| k.ty == ty && k.desc == desc && k.negative && !k.revoked && !k.expired();
            if st.search_process(&c, &neg, true).is_ok() {
                return Err(ENOKEY);
            }
            return construct(&mut st, &c, ty, desc, dest);
        }
        Err(e) => return Err(e),
    };
    if let Some(dest) = dest {
        key_perm(&st.keys[&serial], &c, true, LINK)?;
        st.link_key(&c, dest, serial)?;
    }
    Ok(serial as u64)
}

/// Seconds a key whose construction failed stays negative (Linux
/// key_negative_timeout).
const NEGATIVE_TIMEOUT_S: u64 = 60;

/// construct_key_and_link with no /sbin/request-key: the key is made and
/// linked into the destination, the upcall fails (exec's ENOENT), and the
/// key is negated for NEGATIVE_TIMEOUT_S.
fn construct(
    st: &mut KeyStore,
    c: &Caller,
    ty: KeyType,
    desc: String,
    dest: Option<i32>,
) -> KResult<u64> {
    if ty == KeyType::Keyring {
        return Err(EPERM);
    }
    let dest = match dest {
        Some(d) => d,
        None => {
            let d = default_dest(st, c);
            key_perm(&st.keys[&d], c, true, WRITE)?;
            d
        }
    };
    let s = st.alloc_key(ty, desc, c.fsuid, c.fsgid, ty.default_perm(), Vec::new());
    if let Err(e) = st.link_key(c, dest, s) {
        st.keys.remove(&s);
        return Err(e);
    }
    let k = st.keys.get_mut(&s).unwrap();
    k.negative = true;
    k.expiry_ns = Some(crate::arch::time::monotonic_ns() + NEGATIVE_TIMEOUT_S * 1_000_000_000);
    Err(ENOENT)
}

/// construct_get_dest_keyring for no destination: by the request-key
/// default (KEYCTL_SET_REQKEY_KEYRING), falling through the thread,
/// process and session keyrings to the user-session keyring.
fn default_dest(st: &mut KeyStore, c: &Caller) -> i32 {
    let me = current();
    let jit = me.process.keys.lock().jit;
    let thread = me.inner.lock().thread_keyring;
    let (process, session) = {
        let pk = me.process.keys.lock();
        (pk.process, pk.session)
    };
    let chain: [Option<i32>; 3] = match jit {
        0 | 1 | 7 => [thread, process, session],
        2 => [None, process, session],
        3 => [None, None, session],
        _ => [None, None, None],
    };
    if let Some(d) = chain.into_iter().flatten().next() {
        return d;
    }
    let (user, user_session) = st.user_rings(c.uid);
    if jit == 4 { user } else { user_session }
}

/// /proc/keys as Linux's proc_keys_show: the keys the reader may view
/// (with possession), by serial. Lynux keeps no use counts (shown as 1)
/// and charges every key to its owner's quota (flag Q).
pub fn proc_keys() -> String {
    let c = caller();
    let ns = crate::userns::current();
    let st = STORE.lock();
    let now = crate::arch::time::monotonic_ns();
    let mut out = String::new();
    for (&serial, k) in &st.keys {
        // Keys whose owner the reader's namespace can't map are skipped
        // (Linux key_serial_next), and ids show as mapped there.
        let Some(uid) = ns.up(k.uid, false) else {
            continue;
        };
        if k.invalidated || key_perm(k, &c, st.possessed(&c, serial), VIEW).is_err() {
            continue;
        }
        let timeout = match k.expiry_ns {
            _ if k.revoked || k.expired() => "expd".to_string(),
            None => "perm".to_string(),
            Some(e) => {
                // Linux keeps expiry in whole seconds.
                let t = e / 1_000_000_000 - now / 1_000_000_000;
                match t {
                    0..60 => format!("{t}s"),
                    60..3600 => format!("{}m", t / 60),
                    3600..86400 => format!("{}h", t / 3600),
                    86400..604800 => format!("{}d", t / 86400),
                    _ => format!("{}w", t / 604800),
                }
            }
        };
        // A negative user or logon key shows no length (user_describe).
        let detail = match k.ty {
            KeyType::Keyring if k.children.is_empty() => ": empty".to_string(),
            KeyType::Keyring => format!(": {}", k.children.len()),
            _ if k.negative => String::new(),
            _ if k.revoked => ": 0".to_string(),
            _ => format!(": {}", k.payload.len()),
        };
        out += &format!(
            "{:08x} I{}-Q-{}- {:>5} {:>4} {:08x} {:>5} {:>5} {:<9} {}{}\n",
            serial,
            if k.revoked { 'R' } else { '-' },
            if k.negative { 'N' } else { '-' },
            1,
            timeout,
            k.perm,
            uid as i32,
            ns.munge(k.gid, true) as i32,
            k.ty.as_str(),
            k.desc,
            detail
        );
    }
    out
}

/// /proc/key-users as Linux's proc_key_users_show: per owner, the keys
/// held (also the use count, as Linux's for a user's own keys) and the
/// quota used (description + NUL + payload bytes) against
/// kernel.keys.(root_)maxkeys and maxbytes.
pub fn proc_key_users() -> String {
    let ns = crate::userns::current();
    let st = STORE.lock();
    let mut users: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    for k in st.keys.values().filter(|k| !k.invalidated) {
        let u = users.entry(k.uid).or_default();
        u.0 += 1;
        u.1 += k.desc.len() + 1 + if k.revoked { 0 } else { k.payload.len() };
    }
    let mut out = String::new();
    for (kuid, (n, bytes)) in users {
        // Only owners mapped in the reader's namespace, as it sees them
        // (Linux proc_key_users_next); root's limits go by the kernel uid.
        let Some(uid) = ns.up(kuid, false) else {
            continue;
        };
        let (maxkeys, maxbytes) = if kuid == 0 {
            (1000000, 25000000)
        } else {
            (200, 20000)
        };
        out += &format!(
            "{:>5}: {:>5} {n}/{n} {n}/{maxkeys} {bytes}/{maxbytes}\n",
            uid, n
        );
    }
    out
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
    let c = caller();
    let id = a2 as i32;
    match cmd {
        KEYCTL_GET_KEYRING_ID => {
            let mut st = STORE.lock();
            let fl = if a3 != 0 { CREATE } else { 0 };
            Ok(lookup(&mut st, &c, id, fl, SEARCH)?.0 as u64)
        }
        KEYCTL_JOIN_SESSION_KEYRING => {
            let me = current();
            if a2 == 0 {
                let mut st = STORE.lock();
                let perm = (ALL << POS) | ((VIEW | READ) << USR);
                let s = st.alloc_key(
                    KeyType::Keyring,
                    "_ses".into(),
                    c.uid,
                    c.gid,
                    perm,
                    Vec::new(),
                );
                me.process.keys.lock().session = Some(s);
                return Ok(s as u64);
            }
            let name = uaccess::read_cstr(a2, 4096)?;
            let mut st = STORE.lock();
            let s = match st.named_ring(&c, &name) {
                Some(s) if me.process.keys.lock().session == Some(s) => return Ok(0),
                Some(s) => s,
                None => {
                    let perm = (ALL << POS) | ((VIEW | READ | LINK) << USR);
                    st.alloc_key(KeyType::Keyring, name, c.uid, c.gid, perm, Vec::new())
                }
            };
            me.process.keys.lock().session = Some(s);
            Ok(s as u64)
        }
        KEYCTL_UPDATE => {
            let data_ptr = a3;
            let len = a4 as usize;
            // The payload is copied before the key is looked up.
            if len > 4096 {
                return Err(EINVAL);
            }
            let data = if len > 0 {
                Some(uaccess::read_vec(data_ptr, len)?)
            } else {
                None
            };
            let mut st = STORE.lock();
            let (k, _) = lookup(&mut st, &c, id, PARTIAL | POSITIVE, WRITE)?;
            let ty = st.keys[&k].ty;
            if ty == KeyType::Keyring {
                return Err(EOPNOTSUPP);
            }
            let data = match data {
                Some(d) if d.len() <= MAX_PAYLOAD => d,
                _ => return Err(EINVAL),
            };
            st.keys.get_mut(&k).unwrap().payload = data;
            Ok(0)
        }
        KEYCTL_REVOKE => {
            let mut st = STORE.lock();
            let k = match lookup(&mut st, &c, id, 0, WRITE) {
                Err(e) if e == EACCES => lookup(&mut st, &c, id, 0, SETATTR)?.0,
                r => r?.0,
            };
            st.keys.get_mut(&k).unwrap().revoked = true;
            Ok(0)
        }
        KEYCTL_CHOWN => {
            let (uid, gid) = (a3 as u32, a4 as u32);
            if uid == u32::MAX && gid == u32::MAX {
                return Ok(0);
            }
            // Ids in the caller's namespace (Linux make_kuid; EINVAL unmapped).
            let uid = crate::userns::arg(uid, false, u32::MAX)?;
            let gid = crate::userns::arg(gid, true, u32::MAX)?;
            let mut st = STORE.lock();
            let (k, _) = lookup(&mut st, &c, id, CREATE | PARTIAL, SETATTR)?;
            let key = &st.keys[&k];
            let privileged = (uid != u32::MAX && uid != key.uid)
                || (gid != u32::MAX
                    && gid != key.gid
                    && gid != c.fsgid
                    && !crate::fs::perm::in_group(gid));
            if privileged && !crate::task::cred::capable(crate::ns::CAP_SYS_ADMIN) {
                return Err(EACCES);
            }
            let key = st.keys.get_mut(&k).unwrap();
            if uid != u32::MAX {
                key.uid = uid;
            }
            if gid != u32::MAX {
                key.gid = gid;
            }
            Ok(0)
        }
        KEYCTL_SETPERM => {
            let perm = a3 as u32;
            if perm & !0x3f3f_3f3f != 0 {
                return Err(EINVAL);
            }
            let mut st = STORE.lock();
            let (k, _) = lookup(&mut st, &c, id, CREATE | PARTIAL, SETATTR)?;
            let key = st.keys.get_mut(&k).unwrap();
            if key.uid != c.fsuid && !crate::task::cred::capable(crate::ns::CAP_SYS_ADMIN) {
                return Err(EACCES);
            }
            key.perm = perm;
            Ok(0)
        }
        KEYCTL_DESCRIBE => {
            let mut st = STORE.lock();
            let (k, _) = lookup(&mut st, &c, id, CREATE | PARTIAL, VIEW)?;
            let k = &st.keys[&k];
            let mut s = format!(
                "{};{};{};{:08x};{}",
                k.ty.as_str(),
                crate::userns::munge(k.uid, false),
                crate::userns::munge(k.gid, true),
                k.perm,
                k.desc
            );
            s.push('\0');
            drop(st);
            write_capped(a3, a4 as usize, s.as_bytes())
        }
        KEYCTL_CLEAR => {
            let mut st = STORE.lock();
            let (k, _) = lookup(&mut st, &c, id, CREATE, WRITE)?;
            st.ring(k)?;
            st.keys.get_mut(&k).unwrap().children.clear();
            Ok(0)
        }
        KEYCTL_LINK => {
            let mut st = STORE.lock();
            let (ring, _) = lookup(&mut st, &c, a3 as i32, CREATE, WRITE)?;
            let (key, _) = lookup(&mut st, &c, id, CREATE, LINK)?;
            st.link_key(&c, ring, key)?;
            Ok(0)
        }
        KEYCTL_UNLINK => {
            let mut st = STORE.lock();
            let (ring, _) = lookup(&mut st, &c, a3 as i32, 0, WRITE)?;
            let (key, _) = lookup(&mut st, &c, id, PARTIAL, NO_CHECK)?;
            st.ring(ring)?;
            st.unlink_key(ring, key)?;
            Ok(0)
        }
        KEYCTL_SEARCH => {
            let ty_str = uaccess::read_cstr(a3, 32)?;
            let desc = uaccess::read_cstr(a4, 4096)?;
            let mut st = STORE.lock();
            let (ring, possessed) = lookup(&mut st, &c, id, 0, SEARCH)?;
            let dest = if a5 as i32 != 0 {
                Some(lookup(&mut st, &c, a5 as i32, CREATE, WRITE)?.0)
            } else {
                None
            };
            let ty = KeyType::parse(&ty_str).ok_or(ENOKEY)?;
            let mut s = Search {
                c: &c,
                possessed,
                matches: &|k: &Key| k.ty == ty && k.desc == desc,
                no_state: false,
                no_perm: false,
                too_deep: false,
                skipped: ENOKEY,
            };
            let found = st.search_ring(ring, &mut s)?;
            if let Some(dest) = dest {
                key_perm(&st.keys[&found], &c, possessed, LINK)?;
                st.link_key(&c, dest, found)?;
            }
            Ok(found as u64)
        }
        KEYCTL_READ => {
            let mut st = STORE.lock();
            let (k, possessed) = lookup(&mut st, &c, id, 0, NO_CHECK).map_err(|_| ENOKEY)?;
            let key = &st.keys[&k];
            // key_read_state: a negative key's error, before permissions.
            if key.negative {
                return Err(ENOKEY);
            }
            // A possessed key is readable without READ permission.
            if key_perm(key, &c, possessed, READ).is_err() && !possessed {
                return Err(EACCES);
            }
            if key.ty == KeyType::Logon {
                return Err(EOPNOTSUPP);
            }
            key.check_valid()?;
            let data: Vec<u8> = match key.ty {
                KeyType::Keyring => key
                    .children
                    .iter()
                    .filter(|&&ch| st.live(ch).is_some())
                    .flat_map(|ch| ch.to_le_bytes())
                    .collect(),
                _ => key.payload.clone(),
            };
            let user = key.ty == KeyType::User;
            drop(st);
            if user {
                // user_read only copies when the buffer fits the payload.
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
            let mut st = STORE.lock();
            let (k, _) = lookup(&mut st, &c, id, CREATE | PARTIAL, SETATTR)?;
            let secs = a3 as u32;
            st.keys.get_mut(&k).unwrap().expiry_ns = (secs != 0).then(|| {
                crate::arch::time::monotonic_ns()
                    .saturating_add((secs as u64).saturating_mul(1_000_000_000))
            });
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
            let mut st = STORE.lock();
            let (k, _) = lookup(&mut st, &c, id, 0, SEARCH)?;
            st.keys.get_mut(&k).unwrap().invalidated = true;
            Ok(0)
        }
        KEYCTL_MOVE => {
            let flags = a5 as u32;
            if flags & !KEYCTL_MOVE_EXCL != 0 {
                return Err(EINVAL);
            }
            let mut st = STORE.lock();
            let (key, _) = lookup(&mut st, &c, id, CREATE, LINK)?;
            let (from, _) = lookup(&mut st, &c, a3 as i32, 0, WRITE)?;
            let (to, _) = lookup(&mut st, &c, a4 as i32, CREATE, WRITE)?;
            if from == to {
                return Ok(0);
            }
            let (ty, desc) = {
                let k = &st.keys[&key];
                (k.ty, k.desc.clone())
            };
            if !st.ring(from)?.children.contains(&key) {
                return Err(ENOENT);
            }
            let tr = st.ring(to)?;
            if flags & KEYCTL_MOVE_EXCL != 0
                && tr
                    .children
                    .iter()
                    .any(|&ch| st.live(ch).is_some_and(|ck| ck.ty == ty && ck.desc == desc))
            {
                return Err(EEXIST);
            }
            st.link_key(&c, to, key)?;
            st.unlink_key(from, key)?;
            Ok(0)
        }
        KEYCTL_CAPABILITIES => {
            // CAPS0: capabilities, persistent keyrings, DH, public key, big
            // key, invalidate, restrict keyring, move; CAPS1: namespaced
            // keyring names and key tags, notifications.
            let caps = [0xffu8, 0x07];
            write_capped(a2, a3 as usize, &caps)
        }
        _ => Err(EOPNOTSUPP),
    }
}
