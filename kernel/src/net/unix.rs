//! AF_UNIX sockets: SOCK_STREAM, SOCK_SEQPACKET and SOCK_DGRAM; socketpair,
//! filesystem and abstract ("@name") addresses, listen/accept, SCM_RIGHTS,
//! SCM_CREDENTIALS and SO_PEERCRED.
use super::socket::wait_on as wait;
use super::socket::{
    Ancillary, MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, MSG_WAITALL, SIOCATMARK, SIOCINQ, SIOCOUTQ,
    SockAddr, SocketOps, int_opt,
};
use super::sockopt::{INQ, PASSPIDFD};
use crate::epoll::PollHead;
use crate::errno::*;
use crate::fd::File;
use crate::fs::*;
use crate::pidfd::PidRef;
use crate::sync::SpinLock;
use crate::task::wait::{WaitQueue, poll_wake};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

const STREAM: u32 = 1;
const DGRAM: u32 = 2;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Cred {
    pid: u32,
    uid: u32,
    gid: u32,
}

/// The other end's opener: SO_PEERCRED (the process and its effective ids,
/// Linux's peer cred), SO_PEERGROUPS and SO_PEERPIDFD.
struct Peer {
    cred: Cred,
    groups: Vec<u32>,
    pid: PidRef,
}

fn my_cred() -> Arc<Peer> {
    let p = &crate::task::current().process;
    let c = *p.cred.lock();
    let mut groups = p.groups.lock().clone();
    groups.sort_unstable();
    Arc::new(Peer {
        cred: Cred {
            pid: p.pid,
            uid: c.euid,
            gid: c.egid,
        },
        groups,
        pid: PidRef::of(p),
    })
}

/// What a message carries: explicit SCM_CREDENTIALS, else the sender's
/// process and real ids (Linux's scm_send default).
fn scm_cred(anc: &Ancillary) -> (Cred, PidRef) {
    if let Some([pid, uid, gid]) = anc.cred {
        let p = crate::task::find_process(pid).map(|p| PidRef::of(&p));
        return (Cred { pid, uid, gid }, p.unwrap_or_default());
    }
    let p = &crate::task::current().process;
    let c = *p.cred.lock();
    let cred = Cred {
        pid: p.pid,
        uid: c.uid,
        gid: c.gid,
    };
    (cred, PidRef::of(p))
}

struct Msg {
    data: Vec<u8>,
    /// Stream: bytes of `data` already read.
    off: usize,
    /// Datagrams: empty and peeked at, so SO_PEEK_OFF is past it.
    peeked: bool,
    fds: Vec<Arc<File>>,
    from: String,
    cred: Cred,
    pid: PidRef,
    /// When it was queued (CLOCK_REALTIME ns), for receive timestamps.
    stamp: u64,
    /// Its memory, charged to the sender until it is freed.
    charge: Charge,
}

/// What a socket sent that nobody has read yet.
struct Sent {
    /// sk_wmem_alloc.
    used: AtomicUsize,
    /// Senders waiting for room.
    wq: WaitQueue,
    /// SO_SNDBUF, as it was when it last sent or was asked.
    sndbuf: AtomicUsize,
    head: Arc<PollHead>,
}

impl Sent {
    /// unix_writable.
    fn writable(&self) -> bool {
        self.used.load(Ordering::Relaxed) * 4 <= self.sndbuf.load(Ordering::Relaxed)
    }
}

/// Dropped with no queue locked: it wakes senders.
struct Charge(Arc<Sent>, usize);

impl Charge {
    fn new(wmem: &Arc<Sent>, n: usize) -> Charge {
        wmem.used.fetch_add(n, Ordering::Relaxed);
        Charge(wmem.clone(), n)
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.0.used.fetch_sub(self.1, Ordering::Relaxed);
        self.0.wq.wake_all();
        // unix_write_space.
        if self.0.writable() {
            self.0.head.wake(POLL_SEND);
        }
    }
}

#[derive(Default)]
struct QState {
    msgs: VecDeque<Msg>,
    /// The peer shut down writing or closed (EOF once drained).
    eof: bool,
    /// The owner closed: sends fail.
    closed: bool,
    /// The owner shut down reading: sends fail with EPIPE.
    no_read: bool,
    /// The peer closed with data unread: the owner's ECONNRESET, once.
    reset: bool,
}

/// Receive queue of one socket.
struct Queue {
    st: SpinLock<QState>,
    wq: WaitQueue,
    /// Who polls the socket.
    head: Arc<PollHead>,
    /// Who polls sockets that found this queue full (peer_wait).
    senders: SpinLock<Vec<Weak<PollHead>>>,
    /// The receiving socket's filter (datagrams only, as Linux).
    filter: super::filter::SockFilter,
}

impl Queue {
    fn new() -> Arc<Queue> {
        Arc::new(Queue {
            st: SpinLock::new(QState::default()),
            wq: WaitQueue::new(),
            head: Arc::new(PollHead::new()),
            senders: SpinLock::new(Vec::new()),
            filter: Default::default(),
        })
    }
    /// Something changed about the connection.
    fn wake(&self) {
        self.wq.wake_all();
        self.head.wake(0);
        self.room();
    }
    /// Something was read: senders may go on.
    fn room(&self) {
        self.wq.wake_all();
        let senders = core::mem::take(&mut *self.senders.lock());
        for h in senders.iter().filter_map(|h| h.upgrade()) {
            h.wake(POLL_WRITE);
        }
    }
    /// Take the pending ECONNRESET.
    fn take_reset(&self) -> bool {
        core::mem::take(&mut self.st.lock().reset)
    }
    /// The owning socket's fasync list.
    fn key(&self) -> usize {
        self as *const _ as usize
    }
    /// Data or a connection arrived (sk_data_ready).
    fn ready(&self) {
        self.wq.wake_all();
        self.head.wake(POLL_READ | POLLPRI | POLLRDBAND);
        crate::fasync::kill(self.key(), crate::fasync::POLL_IN);
    }
}

enum Conn {
    None,
    Listening {
        backlog: VecDeque<Arc<UnixSocket>>,
        max: usize,
    },
    Connected {
        tx: Arc<Queue>,
        peer: Weak<UnixSocket>,
        peer_cred: Arc<Peer>,
        peer_name: String,
    },
}

struct Inner {
    name: String,
    conn: Conn,
    /// Datagram default destination (connect on SOCK_DGRAM).
    dgram_peer: Option<(Weak<UnixSocket>, String)>,
    shut_rd: bool,
    shut_wr: bool,
    passcred: bool,
    listen_cred: Option<Arc<Peer>>,
    /// SO_PEERCRED of a datagram socketpair (set by socketpair only).
    pair_cred: Option<Arc<Peer>>,
    /// The (dev, ino) of the file a path name made, for sock_diag.
    vfs: Option<(u64, u64)>,
    /// A datagram socket another connected to: TCP_ESTABLISHED for
    /// sock_diag, as the one that connected (unix_dgram_connect).
    dgram_est: bool,
}

pub struct UnixSocket {
    /// Counted in /proc/slabinfo's sock_inode_cache.
    _live: super::SockLive,
    timeouts: super::timeout::Timeouts,
    wmem: Arc<Sent>,
    /// How many datagrams may wait here for those it is not connected to
    /// (sk_max_ack_backlog).
    qlen: usize,
    ty: u32,
    rx: Arc<Queue>,
    inner: SpinLock<Inner>,
    /// Woken when a connection is queued on a listener or the backlog shrinks.
    accept_wq: Arc<WaitQueue>,
    ino: u64,
    me: Weak<UnixSocket>,
    /// Abstract names are per network namespace.
    net: Arc<crate::net::NetNs>,
    /// Landlock domain of its creator (abstract socket scoping).
    ll: Option<Arc<crate::landlock::Domain>>,
}

/// Bound sockets: "<netns id>:@abstract" names and "#dev:ino" keys of
/// socket inodes.
static NAMES: SpinLock<BTreeMap<String, Weak<UnixSocket>>> = SpinLock::new(BTreeMap::new());

/// Every socket, for /proc/net/unix.
static ALL: SpinLock<Vec<Weak<UnixSocket>>> = SpinLock::new(Vec::new());

/// /proc/net/unix: the sockets of network namespace `net_id`, as Linux
/// (flags __SO_ACCEPTCON when listening; state 01 unconnected, 03 connected).
/// How many unix sockets namespace `net_id` has.
pub fn count(net_id: u64) -> usize {
    // Dropped once the list is free: a last drop closes the files it carries.
    let all: Vec<Arc<UnixSocket>> = ALL.lock().iter().filter_map(|w| w.upgrade()).collect();
    let n = all.iter().filter(|s| s.net.id == net_id).count();
    drop(all);
    n
}

/// How many stream (or other) unix sockets namespace `net_id` has: Linux
/// counts them under protocols UNIX-STREAM and UNIX.
pub fn count_type(net_id: u64, stream: bool) -> usize {
    let all: Vec<Arc<UnixSocket>> = ALL.lock().iter().filter_map(|w| w.upgrade()).collect();
    let n = (all.iter())
        .filter(|s| s.net.id == net_id && (s.ty == 1) == stream)
        .count();
    drop(all);
    n
}

pub fn proc_net(net_id: u64) -> String {
    let socks: Vec<Arc<UnixSocket>> = ALL
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .filter(|s| s.net.id == net_id)
        .collect();
    let mut out = String::from("Num       RefCount Protocol Flags    Type St Inode Path\n");
    for s in &socks {
        let (flags, st, name) = {
            let i = s.inner.lock();
            let (f, st) = match &i.conn {
                Conn::Listening { .. } => (0x10000, 1),
                Conn::Connected { .. } => (0, 3),
                Conn::None if i.dgram_peer.is_some() => (0, 3),
                Conn::None => (0, 1),
            };
            (f, st, i.name.clone())
        };
        out.push_str(&alloc::format!(
            "0000000000000000: 00000002 00000000 {:08X} {:04X} {:02X} {:5}{}{}\n",
            flags,
            s.ty,
            st,
            s.ino,
            if name.is_empty() { "" } else { " " },
            name
        ));
    }
    drop(socks);
    out
}

/// What sock_diag tells of a unix socket (unix_diag's sk_diag_fill).
pub struct Diag {
    pub ty: u8,
    /// TCP_LISTEN, TCP_ESTABLISHED or TCP_CLOSE.
    pub state: u8,
    pub ino: u64,
    /// As bound: a path with its NUL, or an abstract name after its NUL.
    pub name: Option<Vec<u8>>,
    pub vfs: Option<(u64, u64)>,
    /// The peer's inode, 0 if it has none (closed, or not yet accepted).
    pub peer: Option<u64>,
    /// A listener's waiting connections: their clients' inodes.
    pub icons: Option<Vec<u64>>,
    /// Queued to read and written but not yet read; for a listener, the
    /// waiting connections and the backlog.
    pub rq: (u32, u32),
    /// sk_shutdown: RCV_SHUTDOWN 1, SEND_SHUTDOWN 2.
    pub shutdown: u8,
    pub uid: u32,
}

/// The unix sockets of namespace `net_id` that sock_diag lists: not the
/// server ends of connections still to be accepted, which have no inode on
/// Linux. With the addresses of those, which also stand for no inode.
pub fn diag_socks(net_id: u64) -> (Vec<Arc<UnixSocket>>, Vec<usize>) {
    // Dropped once the list is free: the last reference may be among them.
    let all: Vec<Arc<UnixSocket>> = ALL.lock().iter().filter_map(|w| w.upgrade()).collect();
    // Of listeners in any namespace: one there takes connections from here.
    let mut embryos = Vec::new();
    for s in &all {
        if let Conn::Listening { backlog, .. } = &s.inner.lock().conn {
            embryos.extend(backlog.iter().map(|e| Arc::as_ptr(e) as usize));
        }
    }
    let socks = (all.iter())
        .filter(|s| s.net.id == net_id && !embryos.contains(&(Arc::as_ptr(s) as usize)))
        .cloned()
        .collect();
    (socks, embryos)
}

impl UnixSocket {
    pub fn diag_ino(&self) -> u64 {
        self.ino
    }

    /// sk_diag_fill's view; `embryos` from diag_socks.
    pub fn diag(&self, embryos: &[usize]) -> Diag {
        // Dropped after the locks: the last reference may be among them.
        let keep = SpinLock::new(Vec::new());
        let ino_of = |w: &Weak<UnixSocket>| match w.upgrade() {
            Some(p) => {
                let ino = match embryos.contains(&(Arc::as_ptr(&p) as usize)) {
                    true => 0,
                    false => p.ino,
                };
                keep.lock().push(p);
                ino
            }
            None => 0,
        };
        let i = self.inner.lock();
        let name = match i.name.strip_prefix('@') {
            _ if i.name.is_empty() => None,
            Some(a) => Some([&[0u8][..], a.as_bytes()].concat()),
            None => Some([i.name.as_bytes(), &[0]].concat()),
        };
        let (state, peer, icons, rq) = match &i.conn {
            Conn::Listening { backlog, max } => {
                let icons = backlog.iter().map(|e| match &e.inner.lock().conn {
                    Conn::Connected { peer, .. } => ino_of(peer),
                    _ => 0,
                });
                let icons = icons.collect();
                (10, None, Some(icons), (backlog.len() as u32, *max as u32))
            }
            Conn::Connected { peer, .. } => (1, Some(ino_of(peer)), None, (0, 0)),
            Conn::None => match &i.dgram_peer {
                Some((p, _)) => (1, Some(ino_of(p)), None, (0, 0)),
                None if i.dgram_est => (1, None, None, (0, 0)),
                None => (7, None, None, (0, 0)),
            },
        };
        let (rx_eof, peer_gone, peer_no_read) = match &i.conn {
            Conn::Connected { tx, .. } => {
                // One at a time: two ends looked at at once would deadlock.
                let eof = self.rx.st.lock().eof;
                let t = tx.st.lock();
                (eof, t.closed, t.no_read)
            }
            _ => (false, false, false),
        };
        let mut shutdown = (i.shut_rd || rx_eof) as u8 | ((i.shut_wr || peer_no_read) as u8) << 1;
        if peer_gone && self.ty != DGRAM {
            shutdown = 3;
        }
        let vfs = i.vfs;
        drop(i);
        drop(keep);
        let rq = match state {
            10 => rq,
            _ => {
                let n = |c| self.queue_ioctl(c).unwrap_or(0) as u32;
                (n(SIOCINQ), n(SIOCOUTQ))
            }
        };
        Diag {
            ty: self.ty as u8,
            state,
            ino: self.ino,
            name,
            vfs,
            peer,
            icons,
            rq,
            shutdown,
            uid: self.timeouts.opts.owner().0,
        }
    }
}

fn inode_key(st: &Stat) -> String {
    alloc::format!("#{}:{}", st.dev, st.ino)
}

impl UnixSocket {
    pub fn new(ty: u32) -> Arc<UnixSocket> {
        Self::new_in(ty, crate::net::current())
    }

    /// A socket in network namespace `net`.
    fn new_in(ty: u32, net: Arc<crate::net::NetNs>) -> Arc<UnixSocket> {
        let s = Self::make(ty, net);
        let mut all = ALL.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&s));
        s
    }

    fn make(ty: u32, net: Arc<crate::net::NetNs>) -> Arc<UnixSocket> {
        let rx = Queue::new();
        Arc::new_cyclic(|me| UnixSocket {
            _live: super::SockLive::new(),
            timeouts: Default::default(),
            wmem: Arc::new(Sent {
                used: AtomicUsize::new(0),
                wq: WaitQueue::new(),
                sndbuf: AtomicUsize::new(usize::MAX),
                head: rx.head.clone(),
            }),
            qlen: net.sysctl_ints("unix/max_dgram_qlen", [10])[0] as usize,
            ty,
            rx,
            inner: SpinLock::new(Inner {
                name: String::new(),
                conn: Conn::None,
                dgram_peer: None,
                shut_rd: false,
                shut_wr: false,
                passcred: false,
                listen_cred: None,
                pair_cred: None,
                vfs: None,
                dgram_est: false,
            }),
            accept_wq: Arc::new(WaitQueue::new()),
            ino: crate::fs::procfs_ino(),
            me: me.clone(),
            net,
            ll: crate::landlock::domain(),
        })
    }

    /// The NAMES key of abstract name `name` in this socket's namespace.
    fn abstract_key(&self, name: &str) -> String {
        alloc::format!("{:x}:{}", self.net.id, name)
    }

    /// A datagram socket's peer `old` was left for `new`: with no peer of
    /// its own, it is TCP_CLOSE again (unix_dgram_connect).
    fn dgram_left(old: &Weak<UnixSocket>, new: Option<&Arc<UnixSocket>>) {
        let Some(old) = old.upgrade() else { return };
        if new.is_some_and(|n| Arc::ptr_eq(n, &old)) {
            return;
        }
        let mut o = old.inner.lock();
        if o.dgram_peer.is_none() {
            o.dgram_est = false;
        }
    }

    fn connect_to(a: &Arc<UnixSocket>, b: &Arc<UnixSocket>, a_cred: Arc<Peer>, b_cred: Arc<Peer>) {
        let bn = b.inner.lock().name.clone();
        let an = a.inner.lock().name.clone();
        a.inner.lock().conn = Conn::Connected {
            tx: b.rx.clone(),
            peer: Arc::downgrade(b),
            peer_cred: b_cred,
            peer_name: bn,
        };
        b.inner.lock().conn = Conn::Connected {
            tx: a.rx.clone(),
            peer: Arc::downgrade(a),
            peer_cred: a_cred,
            peer_name: an,
        };
    }

    pub fn pair(ty: u32) -> (Arc<UnixSocket>, Arc<UnixSocket>) {
        let (a, b) = (Self::new(ty), Self::new(ty));
        let c = my_cred();
        if ty == DGRAM {
            // Datagram pairs are just default destinations (no EOF on close, as on Linux).
            for (x, y) in [(&a, &b), (&b, &a)] {
                let mut i = x.inner.lock();
                i.dgram_peer = Some((Arc::downgrade(y), String::new()));
                i.pair_cred = Some(c.clone());
            }
        } else {
            Self::connect_to(&a, &b, c.clone(), c);
        }
        (a, b)
    }

    /// Socket bound to `name` (path or "@abstract").
    fn resolve(&self, name: &str) -> KResult<Arc<UnixSocket>> {
        let key = if name.starts_with('@') {
            self.abstract_key(name)
        } else {
            let r = crate::syscall::fs::lookup_at(crate::syscall::fs::AT_FDCWD, name, true)?;
            // Connecting or sending needs write permission on the file.
            crate::fs::perm::check(&*r.node, crate::fs::perm::MAY_WRITE)?;
            let st = r.node.stat();
            if Kind::from_mode(st.mode) != Kind::Socket {
                return Err(ECONNREFUSED);
            }
            inode_key(&st)
        };
        let dst = NAMES
            .lock()
            .get(&key)
            .and_then(|w| w.upgrade())
            .ok_or(ECONNREFUSED)?;
        if name.starts_with('@') && !crate::landlock::may_reach_abstract(dst.ll.as_ref()) {
            return Err(EPERM);
        }
        Ok(dst)
    }

    fn autobind(&self) -> KResult<()> {
        let mut names = NAMES.lock();
        names.retain(|_, w| w.strong_count() > 0);
        for _ in 0..0x100000 {
            let mut b = [0u8; 4];
            crate::dev::fill_random(&mut b);
            let n = alloc::format!("@{:05x}", u32::from_le_bytes(b) & 0xfffff);
            let k = self.abstract_key(&n);
            if let alloc::collections::btree_map::Entry::Vacant(e) = names.entry(k) {
                e.insert(self.me.clone());
                self.inner.lock().name = n;
                return Ok(());
            }
        }
        Err(EADDRINUSE)
    }

    fn peer_of(&self) -> Option<Arc<Peer>> {
        let i = self.inner.lock();
        match &i.conn {
            Conn::Connected { peer_cred, .. } => Some(peer_cred.clone()),
            Conn::Listening { .. } => i.listen_cred.clone(),
            Conn::None => i.pair_cred.clone(),
        }
    }

    /// A send found the datagram peer dead: no longer connected, and what
    /// it sent is dropped (unix_dgram_disconnected).
    fn peer_gone(&self) {
        let mut i = self.inner.lock();
        if i.dgram_peer
            .as_ref()
            .is_none_or(|(w, _)| w.strong_count() > 0)
        {
            return;
        }
        i.dgram_peer = None;
        i.dgram_est = false;
        let mut q = self.rx.st.lock();
        let old = core::mem::take(&mut q.msgs);
        drop(q);
        drop(i);
        drop(old);
        self.rx.wake();
    }

    /// The length `d`'s queue may pass by one for our datagrams: none if it
    /// is connected to us, or us (unix_dgram_sendmsg).
    fn qlen_of(&self, d: &UnixSocket) -> Option<usize> {
        let ours = |w: &Weak<UnixSocket>| core::ptr::eq(w.as_ptr(), self);
        let limited = self.ty == DGRAM
            && !core::ptr::eq(d, self)
            && !(d.inner.lock().dgram_peer.as_ref()).is_some_and(|(w, _)| ours(w));
        limited.then_some(d.qlen)
    }

    /// unix_writable.
    fn writable(&self) -> bool {
        let n = self.timeouts.opts.sndbuf();
        self.wmem.sndbuf.store(n, Ordering::Relaxed);
        self.wmem.writable()
    }

    /// Destination queue and our name for a send.
    fn target(&self, to: Option<SockAddr>) -> KResult<(Arc<Queue>, Option<Arc<UnixSocket>>)> {
        let i = self.inner.lock();
        if self.ty != DGRAM {
            if i.shut_wr {
                return Err(EPIPE);
            }
            return match &i.conn {
                Conn::Connected { tx, peer, .. } => Ok((tx.clone(), peer.upgrade())),
                _ => Err(if to.is_some() { EOPNOTSUPP } else { ENOTCONN }),
            };
        }
        if i.shut_wr {
            return Err(EPIPE);
        }
        let dst = match to {
            Some(SockAddr::Unix(n)) => {
                drop(i);
                self.resolve(&n)?
            }
            Some(_) => return Err(EINVAL),
            None => match &i.dgram_peer {
                Some((w, _)) => match w.upgrade() {
                    Some(d) => d,
                    // Gone: refused once, then no longer connected.
                    None => {
                        drop(i);
                        self.peer_gone();
                        return Err(ECONNREFUSED);
                    }
                },
                None => return Err(ENOTCONN),
            },
        };
        if dst.ty != DGRAM {
            return Err(EPROTOTYPE);
        }
        Ok((dst.rx.clone(), Some(dst)))
    }
}

impl Drop for UnixSocket {
    fn drop(&mut self) {
        let me = self as *const UnixSocket;
        let unread = !self.rx.st.lock().msgs.is_empty();
        let i = self.inner.get_mut();
        // The peer first: a sender waiting for room looks for its reset
        // once it sees `closed`.
        if let Conn::Connected { tx, .. } = &i.conn {
            let mut t = tx.st.lock();
            t.eof = true;
            t.reset |= unread;
            drop(t);
            tx.wake();
            crate::fasync::kill(tx.key(), crate::fasync::POLL_HUP);
        }
        let mut q = self.rx.st.lock();
        q.closed = true;
        let dropped: Vec<Msg> = q.msgs.drain(..).collect();
        drop(q);
        if !unread && !dropped.is_empty() {
            // Queued since the look above.
            if let Conn::Connected { tx, .. } = &i.conn {
                tx.st.lock().reset = true;
            }
        }
        drop(dropped); // in-flight fds closed here
        self.accept_wq.wake_all();
        if let Conn::Listening { backlog, .. } = &mut i.conn {
            // Connections never accepted are reset.
            for s in backlog.drain(..) {
                if let Conn::Connected { tx, .. } = &s.inner.lock().conn {
                    tx.st.lock().reset = true;
                }
            }
        }
        if i.name.starts_with('@') {
            let k = alloc::format!("{:x}:{}", self.net.id, i.name);
            let mut n = NAMES.lock();
            if n.get(&k).is_some_and(|w| core::ptr::eq(w.as_ptr(), me)) {
                n.remove(&k);
            }
        }
        self.rx.wake();
    }
}

/// The memory Linux charges the sender for a message, or a piece of a
/// stream (skb truesize): an sk_buff, the linear head with skb_shared_info
/// rounded to its kmalloc size, and page fragments for what is past the head.
fn truesize(len: usize, stream: bool) -> usize {
    const PAGE: usize = 4096;
    const SHINFO: usize = 320;
    // SKB_MAX_HEAD(0), SKB_MAX_ALLOC.
    let head = if stream { PAGE } else { 4 * PAGE } - SHINFO;
    // MAX_SKB_FRAGS pages.
    let frags = len
        .saturating_sub(head)
        .next_multiple_of(PAGE)
        .min(17 * PAGE);
    let linear = len - len.min(frags);
    256 + (linear + SHINFO).next_power_of_two() + frags
}

impl SocketOps for UnixSocket {
    fn inq(&self) -> Option<usize> {
        if self.ty != STREAM {
            return None;
        }
        let q = self.rx.st.lock();
        Some(q.msgs.iter().map(|m| m.data.len() - m.off).sum())
    }
    fn stamps(&self) -> bool {
        false
    }
    /// SO_SNDBUF: senders may go on (sk_write_space).
    fn options_changed(&self) {
        self.wmem.wq.wake_all();
        if self.writable() {
            self.wmem.head.wake(POLL_SEND);
        }
    }
    /// unix_ioctl.
    fn queue_ioctl(&self, cmd: u32) -> KResult<usize> {
        match cmd {
            SIOCINQ => {
                if matches!(self.inner.lock().conn, Conn::Listening { .. }) {
                    return Err(EINVAL);
                }
                let q = self.rx.st.lock();
                let mut left = q.msgs.iter().map(|m| m.data.len() - m.off);
                Ok(if self.ty == DGRAM {
                    left.next().unwrap_or(0)
                } else {
                    left.sum()
                })
            }
            SIOCOUTQ => Ok(self.wmem.used.load(Ordering::Relaxed)),
            // No out-of-band mark is kept.
            SIOCATMARK if self.ty == STREAM => Ok(0),
            SIOCATMARK => Err(EOPNOTSUPP),
            _ => Err(ENOTTY),
        }
    }
    fn timeouts(&self) -> &super::timeout::Timeouts {
        &self.timeouts
    }
    fn netns(&self) -> Arc<crate::net::NetNs> {
        self.net.clone()
    }

    fn bind(&self, addr: SockAddr) -> KResult<()> {
        let SockAddr::Unix(name) = addr else {
            return Err(EINVAL);
        };
        if !self.inner.lock().name.is_empty() {
            return Err(EINVAL);
        }
        if name.is_empty() {
            return self.autobind();
        }
        let mut vfs = None;
        let key = if name.starts_with('@') {
            self.abstract_key(&name)
        } else {
            let at = crate::syscall::fs::AT_FDCWD;
            let used = |e| if e == EEXIST { EADDRINUSE } else { e };
            // As mknod: an existing name first, then write+search on the
            // directory; owned like any new file.
            let (dir, dpath, base, _) =
                crate::syscall::fs::new_name(at, &name, false).map_err(used)?;
            crate::landlock::check_path(&dpath, Some(&dir), crate::landlock::FS_MAKE_SOCK)?;
            let umask = crate::task::current().fs().lock().umask;
            use crate::fs::perm;
            perm::may_create(&*dir)?;
            let (m, inh) = crate::fs::acl::create_mode(&*dir, Kind::Socket, 0o777, umask);
            let n = dir.create(&base, Kind::Socket, m, 0).map_err(used)?;
            perm::init_owner(&*dir, &*n);
            crate::fs::acl::apply(&*n, inh);
            crate::inotify::dir_event(&*dir, &base, Some(&*n), crate::inotify::IN_CREATE, 0);
            let st = n.stat();
            vfs = Some((st.dev, st.ino));
            inode_key(&st)
        };
        let mut names = NAMES.lock();
        if names.get(&key).is_some_and(|w| w.strong_count() > 0) {
            return Err(EADDRINUSE);
        }
        names.insert(key, self.me.clone());
        let mut i = self.inner.lock();
        i.name = name;
        i.vfs = vfs;
        Ok(())
    }

    fn connect(&self, addr: SockAddr, nonblock: bool) -> KResult<()> {
        let SockAddr::Unix(name) = addr else {
            if self.ty == DGRAM && addr == SockAddr::Unspec {
                let had = {
                    let mut i = self.inner.lock();
                    let had = i.dgram_peer.take();
                    // TCP_CLOSE again, if it had a peer.
                    i.dgram_est &= had.is_none();
                    had
                };
                if let Some((old, _)) = had {
                    Self::dgram_left(&old, None);
                    self.rx.head.wake(POLL_SEND);
                }
                return Ok(());
            }
            return Err(EINVAL);
        };
        if name.is_empty() {
            return Err(EINVAL);
        }
        let dst = self.resolve(&name)?;
        if dst.ty != self.ty {
            return Err(EPROTOTYPE);
        }
        if self.ty == DGRAM {
            // unix_dgram_connect: not to one connected elsewhere
            // (unix_may_send); both ends TCP_ESTABLISHED.
            {
                let mut d = dst.inner.lock();
                if d.dgram_peer
                    .as_ref()
                    .is_some_and(|(p, _)| !Weak::ptr_eq(p, &self.me))
                {
                    return Err(EPERM);
                }
                d.dgram_est = true;
            }
            let new = Some((Arc::downgrade(&dst), name));
            let had = {
                let mut i = self.inner.lock();
                i.dgram_est = true;
                core::mem::replace(&mut i.dgram_peer, new)
            };
            // The one before may have been full.
            if let Some((old, _)) = had {
                Self::dgram_left(&old, Some(&dst));
                self.rx.head.wake(POLL_SEND);
            }
            return Ok(());
        }
        match self.inner.lock().conn {
            Conn::None => {}
            Conn::Connected { .. } => return Err(EISCONN),
            Conn::Listening { .. } => return Err(EINVAL),
        }
        let me = self.me.upgrade().ok_or(EINVAL)?;
        let dl = self.timeouts.send.deadline();
        // Not kept while waiting for room: the listener's close ends it.
        let wq = dst.accept_wq.clone();
        let listener = Arc::downgrade(&dst);
        drop(dst);
        wait(&[&wq], dl, || {
            let Some(dst) = listener.upgrade() else {
                return Some(Err(ECONNREFUSED));
            };
            let mut di = dst.inner.lock();
            let lcred = di.listen_cred.clone();
            let passcred = di.passcred;
            let dname = di.name.clone();
            let dvfs = di.vfs;
            match &mut di.conn {
                Conn::Listening { backlog, max } => {
                    let lcred = lcred.unwrap_or_else(my_cred);
                    // unix_recvq_full: one past the backlog.
                    if backlog.len() > *max {
                        return if nonblock { Some(Err(EAGAIN)) } else { None };
                    }
                    // Server-side endpoint, handed out by accept(): connected
                    // before it is queued, so accept() never sees it
                    // half set up (SO_PEERCRED would fail).
                    let s = UnixSocket::new_in(self.ty, self.net.clone());
                    s.inner.lock().name = dname.clone();
                    s.inner.lock().vfs = dvfs;
                    s.inner.lock().passcred = passcred;
                    s.timeouts.opts.take_scm(&dst.timeouts.opts);
                    Self::connect_to(&me, &s, my_cred(), lcred);
                    if let Conn::Connected { peer_name, .. } = &mut me.inner.lock().conn {
                        *peer_name = dname;
                    }
                    backlog.push_back(s);
                    drop(di);
                    dst.rx.ready();
                    Some(Ok(()))
                }
                _ => Some(Err(ECONNREFUSED)),
            }
        })?;
        wq.wake_all();
        poll_wake();
        Ok(())
    }

    fn listen(&self, backlog: usize) -> KResult<()> {
        if self.ty == DGRAM {
            return Err(EOPNOTSUPP);
        }
        // unix_listen: no listens on an unbound socket.
        if self.inner.lock().name.is_empty() {
            return Err(EINVAL);
        }
        let mut i = self.inner.lock();
        // sk_max_ack_backlog, at most somaxconn.
        let max = backlog.min(self.net.somaxconn());
        match &mut i.conn {
            Conn::None => {
                i.conn = Conn::Listening {
                    backlog: VecDeque::new(),
                    max,
                };
                i.listen_cred = Some(my_cred());
            }
            Conn::Listening { max: m, .. } => *m = max,
            Conn::Connected { .. } => return Err(EINVAL),
        }
        drop(i);
        self.accept_wq.wake_all();
        Ok(())
    }

    fn accept(&self, nonblock: bool) -> KResult<(Arc<dyn Node>, SockAddr)> {
        let dl = self.timeouts.recv.deadline();
        let s = wait(&[&self.accept_wq], dl, || {
            let mut i = self.inner.lock();
            match &mut i.conn {
                Conn::Listening { backlog, .. } => match backlog.pop_front() {
                    Some(s) => Some(Ok(s)),
                    None if nonblock => Some(Err(EAGAIN)),
                    None => None,
                },
                _ => Some(Err(EINVAL)),
            }
        })?;
        self.accept_wq.wake_all(); // blocked connectors: space in the backlog
        // sock_graft: owned by who accepted it.
        let c = crate::task::cred::current_cred();
        s.timeouts.opts.set_owner(Some(c.0.fsuid), Some(c.0.fsgid));
        let peer = match &s.inner.lock().conn {
            Conn::Connected { peer_name, .. } => peer_name.clone(),
            _ => String::new(),
        };
        Ok((s, SockAddr::Unix(peer)))
    }

    fn sendto(&self, buf: &[u8], flags: u32, to: Option<SockAddr>, nb: bool) -> KResult<usize> {
        self.sendmsg(buf, flags, to, nb, Ancillary::default())
    }

    fn sendmsg(
        &self,
        buf: &[u8],
        flags: u32,
        to: Option<SockAddr>,
        nb: bool,
        anc: Ancillary,
    ) -> KResult<usize> {
        let nb = nb || flags & MSG_DONTWAIT != 0;
        if self.ty != STREAM && self.rx.take_reset() {
            return Err(ECONNRESET);
        }
        let named = to.is_some();
        let (q, dst) = self.target(to)?;
        // A stream has no empty messages, not even for descriptors.
        if self.ty == STREAM && buf.is_empty() {
            let s = q.st.lock();
            return if s.closed || s.no_read {
                Err(EPIPE)
            } else {
                Ok(0)
            };
        }
        let (from, (cred, pid)) = (self.inner.lock().name.clone(), scm_cred(&anc));
        // SO_PASSRIGHTS off: it takes no descriptors.
        let no_rights = !anc.fds.is_empty()
            && dst
                .as_ref()
                .is_some_and(|d| !d.timeouts.opts.passes_rights());
        if no_rights {
            return Err(EPERM);
        }
        let qlen = dst.as_ref().and_then(|d| self.qlen_of(d));
        // Not kept while waiting: its closing ends the wait.
        drop(dst);
        let sndbuf = self.timeouts.opts.sndbuf();
        // A sender that found none waits until it is writable, by reads or a
        // larger SO_SNDBUF (sock_alloc_send_pskb, unix_write_space).
        let mut full = false;
        let mut room = || {
            let ok = match full {
                true => self.writable(),
                false => self.wmem.used.load(Ordering::Relaxed) < self.timeouts.opts.sndbuf(),
            };
            full = !ok;
            ok
        };
        let dl = self.timeouts.send.deadline();
        if self.ty != STREAM {
            if buf.len() > sndbuf - 32 {
                return Err(EMSGSIZE);
            }
            // The receiver's filter: a dropped datagram still counts as
            // sent; a kept one may be trimmed.
            let sent = buf.len();
            let buf = match q.filter.accept(&super::filter::Packet::plain(buf), 1) {
                None => return Ok(sent),
                Some(k) => &buf[..k],
            };
            let mut anc = Some(anc);
            let r = wait(&[&q.wq, &self.wmem.wq], dl, || {
                let mut s = q.st.lock();
                if s.closed {
                    drop(s);
                    return Some(Err(if self.ty == DGRAM {
                        ECONNREFUSED
                    } else if self.rx.take_reset() {
                        ECONNRESET
                    } else {
                        EPIPE
                    }));
                }
                if s.no_read {
                    return Some(Err(EPIPE));
                }
                if !room() || qlen.is_some_and(|n| s.msgs.len() > n) {
                    return if nb { Some(Err(EAGAIN)) } else { None };
                }
                s.msgs.push_back(Msg {
                    data: buf.to_vec(),
                    off: 0,
                    peeked: false,
                    fds: anc.take().unwrap().fds,
                    from: from.clone(),
                    cred,
                    pid: pid.clone(),
                    stamp: crate::arch::time::realtime_ns(),
                    charge: Charge::new(&self.wmem, truesize(buf.len(), false)),
                });
                drop(s);
                q.ready();
                Some(Ok(sent))
            });
            if r == Err(ECONNREFUSED) && !named {
                self.peer_gone();
            }
            return r;
        }
        // Stream: queue as much as fits, blocking for the rest unless non-blocking.
        let mut done = 0;
        let mut fds = Some(anc.fds);
        // Past the start, a reset is reported before EPIPE.
        let mut waited = false;
        loop {
            let r = wait(&[&q.wq, &self.wmem.wq], dl, || {
                let shut_wr = self.inner.lock().shut_wr;
                let mut s = q.st.lock();
                if s.closed || s.no_read || shut_wr {
                    drop(s);
                    let reset = (waited || done > 0) && self.rx.take_reset();
                    return Some(Err(if reset { ECONNRESET } else { EPIPE }));
                }
                // With any room left a whole piece goes in, as large as
                // Linux's buffers (SKB_MAX_HEAD and UNIX_SKB_FRAGS_SZ).
                const PIECE: usize = 4096 - 320 + 32768;
                if !room() {
                    waited = true;
                    return if nb { Some(Err(EAGAIN)) } else { None };
                }
                let k = PIECE.min(sndbuf / 2 - 64).min(buf.len() - done);
                s.msgs.push_back(Msg {
                    data: buf[done..done + k].to_vec(),
                    off: 0,
                    peeked: false,
                    fds: fds.take().unwrap_or_default(),
                    from: String::new(),
                    cred,
                    pid: pid.clone(),
                    stamp: crate::arch::time::realtime_ns(),
                    charge: Charge::new(&self.wmem, truesize(k, true)),
                });
                drop(s);
                q.ready();
                Some(Ok(k))
            });
            match r {
                Ok(k) => done += k,
                Err(e) if done == 0 => return Err(e),
                Err(_) => return Ok(done),
            }
            if done == buf.len() {
                return Ok(done);
            }
        }
    }

    fn recvfrom(&self, buf: &mut [u8], flags: u32, nb: bool) -> KResult<(usize, SockAddr, u32)> {
        let (n, a, f, _) = self.recvmsg(buf, flags, nb)?;
        Ok((n, a, f))
    }

    fn recvmsg(
        &self,
        buf: &mut [u8],
        flags: u32,
        nb: bool,
    ) -> KResult<(usize, SockAddr, u32, Ancillary)> {
        let nb = nb || flags & MSG_DONTWAIT != 0;
        let peek = flags & MSG_PEEK != 0;
        let (listening, connected, passcred) = {
            let i = self.inner.lock();
            (
                matches!(i.conn, Conn::Listening { .. }),
                matches!(i.conn, Conn::Connected { .. }),
                i.passcred,
            )
        };
        if listening || (self.ty != DGRAM && !connected) {
            return Err(EINVAL);
        }
        let q = &self.rx;
        let dl = self.timeouts.recv.deadline();
        let mut anc = Ancillary::default();
        let opts = &self.timeouts.opts;
        let passpidfd = opts.on(PASSPIDFD);
        if self.ty != STREAM {
            let mut freed = None;
            let r = wait(&[&q.wq], dl, || {
                // `inner` before the queue, as poll (lock order).
                let shut_rd = self.inner.lock().shut_rd;
                let mut s = q.st.lock();
                if core::mem::take(&mut s.reset) {
                    return Some(Err(ECONNRESET));
                }
                // SO_PEEK_OFF: past what earlier peeks saw.
                let from_off = opts.peek_off().filter(|_| peek);
                let mut skip = from_off.unwrap_or(0);
                let mut at = 0;
                while let Some(m) = s.msgs.get(at).filter(|m| {
                    skip >= m.data.len() && (skip > 0 || from_off.is_some() && m.peeked)
                }) {
                    skip -= m.data.len();
                    at += 1;
                }
                let Some(m) = s.msgs.get(at) else {
                    // A datagram socket shut down only ends a wait.
                    if (s.eof || shut_rd) && !(nb && self.ty == DGRAM) {
                        return Some(Ok((0, SockAddr::Unix(String::new()), 0)));
                    }
                    return if nb { Some(Err(EAGAIN)) } else { None };
                };
                let full = m.data.len() - skip;
                let n = full.min(buf.len());
                buf[..n].copy_from_slice(&m.data[skip..skip + n]);
                let from = SockAddr::Unix(m.from.clone());
                let mut mflags = 0;
                if full > buf.len() {
                    mflags |= MSG_TRUNC;
                }
                if passcred {
                    anc.cred = Some([m.cred.pid, m.cred.uid, m.cred.gid]);
                }
                anc.pidfd = passpidfd.then(|| m.pid.clone());
                anc.stamp = Some(m.stamp);
                if peek {
                    // Each peek installs new descriptors for the files in
                    // flight, leaving them queued (Linux's unix_peek_fds).
                    anc.fds = m.fds.clone();
                    opts.peeked(n);
                    if full == 0 {
                        s.msgs[at].peeked = true;
                    }
                } else {
                    let m = s.msgs.pop_front().unwrap();
                    opts.consumed(m.data.len());
                    anc.fds = m.fds;
                    freed = Some(m.charge);
                }
                let ret = if flags & MSG_TRUNC != 0 { full } else { n };
                Some(Ok((ret, from, mflags)))
            })?;
            drop(freed);
            q.room();
            return Ok((r.0, r.1, r.2, anc));
        }
        let waitall = flags & MSG_WAITALL != 0 && !peek;
        let mut sender: Option<Cred> = None;
        let mut done = 0;
        loop {
            let mut freed = Vec::new();
            let r = wait(&[&q.wq], dl, || {
                let shut_rd = self.inner.lock().shut_rd;
                let mut s = q.st.lock();
                let mut skip = opts.peek_off().filter(|_| peek).unwrap_or(0);
                let mut i = 0;
                while let Some(m) = s
                    .msgs
                    .get(i)
                    .filter(|m| skip > 0 && skip >= m.data.len() - m.off)
                {
                    skip -= m.data.len() - m.off;
                    i += 1;
                }
                if i == s.msgs.len() {
                    if done == 0 && core::mem::take(&mut s.reset) {
                        return Some(Err(ECONNRESET));
                    }
                    if s.eof || shut_rd || done > 0 && !waitall {
                        return Some(Ok(true));
                    }
                    return if nb { Some(Err(EAGAIN)) } else { None };
                }
                // Copy across queued chunks, up to one that carried
                // descriptors, or before one of another sender if the
                // receiver asked who sent it.
                while done < buf.len() && i < s.msgs.len() {
                    let m = &s.msgs[i];
                    if passcred || passpidfd {
                        if sender.is_some_and(|c| c != m.cred) {
                            return Some(Ok(true));
                        }
                        if sender.is_none() {
                            sender = Some(m.cred);
                            anc.cred = passcred.then_some([m.cred.pid, m.cred.uid, m.cred.gid]);
                            anc.pidfd = passpidfd.then(|| m.pid.clone());
                        }
                    }
                    anc.stamp.get_or_insert(m.stamp);
                    let avail = &m.data[m.off + skip..];
                    skip = 0;
                    let k = avail.len().min(buf.len() - done);
                    buf[done..done + k].copy_from_slice(&avail[..k]);
                    done += k;
                    if peek {
                        anc.fds.extend(m.fds.iter().cloned());
                        opts.peeked(k);
                        i += 1;
                    } else {
                        let m = &mut s.msgs[i];
                        m.off += k;
                        anc.fds.append(&mut m.fds);
                        if m.off == m.data.len() {
                            freed.extend(s.msgs.pop_front());
                        }
                        opts.consumed(k);
                    }
                    if !anc.fds.is_empty() {
                        return Some(Ok(true));
                    }
                }
                Some(Ok(!waitall || done == buf.len()))
            });
            drop(freed);
            match r {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            }
            q.room();
            if peek {
                break;
            }
        }
        q.room();
        if opts.on(INQ) {
            anc.inq = self.inq().map(|n| n as u32);
        }
        Ok((done, SockAddr::Unix(String::new()), 0, anc))
    }

    fn shutdown(&self, how: u32) -> KResult<()> {
        let mut i = self.inner.lock();
        if self.ty != DGRAM && !matches!(i.conn, Conn::Connected { .. }) {
            return Err(ENOTCONN);
        }
        if how == 0 || how == 2 {
            i.shut_rd = true;
            self.rx.st.lock().no_read = true;
        }
        if how == 1 || how == 2 {
            i.shut_wr = true;
            if let Conn::Connected { tx, .. } = &i.conn {
                tx.st.lock().eof = true;
            }
        }
        // Both ends' sk_state_change.
        self.rx.wake();
        if let Conn::Connected { tx, .. } = &i.conn {
            tx.wake();
        }
        // The peer of a connected socket hears of it (unix_shutdown):
        // POLL_HUP if shut both ways, POLL_IN if it can no longer receive.
        if let Conn::Connected { tx, .. } = &i.conn
            && how != 0
        {
            let key = tx.key();
            drop(i);
            let why = if how == 2 {
                crate::fasync::POLL_HUP
            } else {
                crate::fasync::POLL_IN
            };
            crate::fasync::kill(key, why);
        }
        Ok(())
    }

    fn sockname(&self) -> KResult<SockAddr> {
        Ok(SockAddr::Unix(self.inner.lock().name.clone()))
    }

    fn peername(&self) -> KResult<SockAddr> {
        let i = self.inner.lock();
        match (&i.conn, &i.dgram_peer) {
            (Conn::Connected { peer_name, .. }, _) => Ok(SockAddr::Unix(peer_name.clone())),
            (_, Some((_, n))) => Ok(SockAddr::Unix(n.clone())),
            _ => Err(ENOTCONN),
        }
    }

    fn peer(&self) -> Option<(Vec<u32>, PidRef)> {
        let p = self.peer_of()?;
        Some((p.groups.clone(), p.pid.clone()))
    }

    fn filter(&self) -> Option<&super::filter::SockFilter> {
        Some(&self.rx.filter)
    }

    fn setsockopt(&self, level: i32, name: i32, v: &[u8]) -> KResult<()> {
        let iv = v
            .get(..4)
            .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
            .unwrap_or(0);
        if (level, name) == (1, 16) {
            self.inner.lock().passcred = iv != 0; // SO_PASSCRED
        }
        Ok(())
    }

    fn getsockopt(&self, level: i32, name: i32) -> KResult<Vec<u8>> {
        let peer = self.peer_of();
        let i = self.inner.lock();
        Ok(match (level, name) {
            (1, 3) => int_opt(self.ty as i32), // SO_TYPE
            // SO_ERROR
            (1, 4) if self.rx.take_reset() => int_opt(ECONNRESET.0),
            (1, 4) => int_opt(0),
            (1, 16) => int_opt(i.passcred as i32), // SO_PASSCRED
            (1, 17) => {
                // SO_PEERCRED
                let Some(c) = peer.map(|p| p.cred) else {
                    // No peer: pid 0, ids -1 (Linux's cred_to_ucred).
                    let mut v = 0i32.to_le_bytes().to_vec();
                    v.extend_from_slice(&[0xff; 8]);
                    return Ok(v);
                };
                let mut v = (crate::pidns::vnr(c.pid) as i32).to_le_bytes().to_vec();
                v.extend_from_slice(&crate::userns::munge(c.uid, false).to_le_bytes());
                v.extend_from_slice(&crate::userns::munge(c.gid, true).to_le_bytes());
                v
            }
            (1, 30) => int_opt(matches!(i.conn, Conn::Listening { .. }) as i32), // SO_ACCEPTCONN
            (1, 39) => int_opt(1),                                               // SO_DOMAIN
            (1, 38) => int_opt(0),                                               // SO_PROTOCOL
            (1, 31) => return Err(ENOPROTOOPT),                                  // SO_PEERSEC
            _ => int_opt(0),
        })
    }
}

impl Node for UnixSocket {
    fn fasync_keys(&self) -> Vec<usize> {
        alloc::vec![self.rx.key()]
    }
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        match w {
            crate::fs::Wait::Read if self.ty == 1 => Some("unix_stream_read_generic"),
            crate::fs::Wait::Read | crate::fs::Wait::Accept => Some("__skb_wait_for_more_packets"),
            crate::fs::Wait::Write => None,
        }
    }
    /// Descriptors in flight to this socket (to its pending connections
    /// when listening).
    fn fdinfo(&self) -> alloc::string::String {
        let count = |q: &Queue| q.st.lock().msgs.iter().map(|m| m.fds.len()).sum::<usize>();
        let n = match &self.inner.lock().conn {
            Conn::Listening { backlog, .. } => backlog.iter().map(|s| count(&s.rx)).sum(),
            _ => count(&self.rx),
        };
        alloc::format!("scm_fds: {n}\n")
    }
    fn stat(&self) -> Stat {
        Stat {
            dev: 8,
            ino: self.ino,
            mode: S_IFSOCK | 0o777,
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
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        self.recvfrom(buf, 0, nb).map(|r| r.0)
    }
    fn write_at(&self, _off: u64, buf: &[u8], nb: bool) -> KResult<usize> {
        self.sendto(buf, 0, None, nb)
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&PollHead)) {
        f(&self.rx.head)
    }
    fn poll(&self) -> u16 {
        let i = self.inner.lock();
        // Our receive queue is the peer's send queue (`tx` there): never hold
        // both, or two ends polling at once on two CPUs deadlock.
        // `no_rd`: Linux's RCV_SHUTDOWN. As SEND_SHUTDOWN, the peer's
        // shutdown sets it too, the other way round, on a connection.
        let (readable, no_rd, reset) = {
            let rx = self.rx.st.lock();
            let no_rd = rx.eof || i.shut_rd;
            (!rx.msgs.is_empty() || no_rd, no_rd, rx.reset)
        };
        let mut ev = if reset { POLLERR } else { 0 };
        match &i.conn {
            Conn::Listening { backlog, .. } => {
                if !backlog.is_empty() {
                    ev |= POLL_READ;
                }
            }
            Conn::Connected { tx, .. } => {
                if readable {
                    ev |= POLL_READ;
                }
                if no_rd {
                    ev |= POLLRDHUP;
                }
                let t = tx.st.lock();
                if t.closed {
                    ev |= POLLHUP;
                }
                if self.writable() {
                    ev |= POLL_SEND;
                }
                if no_rd && (i.shut_wr || t.no_read) {
                    ev |= POLLHUP;
                }
            }
            Conn::None if self.ty == DGRAM => {
                if readable {
                    ev |= POLL_READ;
                }
                if no_rd {
                    ev |= POLLRDHUP;
                }
                if no_rd && i.shut_wr {
                    ev |= POLLHUP;
                }
                let peer = i.dgram_peer.as_ref().and_then(|(w, _)| w.upgrade());
                // Its locks without ours: it may be polling us.
                drop(i);
                let full = peer.is_some_and(|d| {
                    (self.qlen_of(&d)).is_some_and(|n| {
                        let q = d.rx.st.lock();
                        let full = q.msgs.len() > n;
                        // Told once there is room.
                        let me = Arc::as_ptr(&self.rx.head);
                        let mut s = d.rx.senders.lock();
                        if full && !s.iter().any(|h| core::ptr::eq(h.as_ptr(), me)) {
                            s.retain(|h| h.strong_count() > 0);
                            s.push(Arc::downgrade(&self.rx.head));
                        }
                        full
                    })
                });
                if !full && self.writable() {
                    ev |= POLL_SEND;
                }
            }
            Conn::None => ev |= POLL_SEND | POLLHUP,
        }
        ev
    }
    fn as_socket(&self) -> Option<&dyn SocketOps> {
        Some(self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
