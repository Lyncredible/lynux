//! epoll(7). Files that can say what changed have `PollHead`s, on which each
//! interest entry is hung; a change puts the entry on its epoll file's ready
//! list, in the order they came, and epoll_wait asks only what is listed
//! (Linux's ep_poll_callback and rdllist). Other files are asked each time,
//! and their edge-triggered entries after any poll wakeup in the system, so
//! an unrelated change may repeat an event.
//!
//! Entries are keyed by (fd, open file) and hold the file weakly: closing
//! its last descriptor drops them.
use crate::errno::*;
use crate::fd::File;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{POLL_WAIT, WaitError, WaitQueue, poll_generation, poll_wake, wait_event};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const EPOLLIN: u32 = 0x1;
pub const EPOLLOUT: u32 = 0x4;
pub const EPOLLERR: u32 = 0x8;
pub const EPOLLHUP: u32 = 0x10;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLEXCLUSIVE: u32 = 1 << 28;
pub const EPOLLWAKEUP: u32 = 1 << 29;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;
/// EP_PRIVATE_BITS.
const FLAGS: u32 = EPOLLEXCLUSIVE | EPOLLWAKEUP | EPOLLONESHOT | EPOLLET;

pub const CTL_ADD: i32 = 1;
pub const CTL_DEL: i32 = 2;
pub const CTL_MOD: i32 = 3;

/// What a file's pollers are told of: the entries that watch it.
pub struct PollHead {
    watch: SpinLock<Vec<Weak<Item>>>,
}

impl PollHead {
    pub const fn new() -> PollHead {
        PollHead {
            watch: SpinLock::new(Vec::new()),
        }
    }

    /// The newest first and the EXCLUSIVE last, as Linux's wait queues.
    fn add(&self, i: &Arc<Item>) {
        let mut w = self.watch.lock();
        w.retain(|w| w.strong_count() > 0);
        if i.events.load(Ordering::Relaxed) & EPOLLEXCLUSIVE != 0 {
            w.push(Arc::downgrade(i));
        } else {
            w.insert(0, Arc::downgrade(i));
        }
    }

    /// Something changed: `key` has the events it may have made, or 0 for
    /// any. Files may be locked, as this asks none.
    pub fn tell(&self, key: u16) {
        self.tell_all(key, false);
    }

    /// The same, by a ring's completion.
    pub fn tell_by_ring(&self, key: u16) {
        self.tell_all(key, true);
    }

    fn tell_all(&self, key: u16, by_ring: bool) {
        let watch: Vec<Arc<Item>> = {
            let w = self.watch.lock();
            if w.is_empty() {
                return;
            }
            w.iter().filter_map(|w| w.upgrade()).collect()
        };
        for i in watch {
            // One that waits for an EXCLUSIVE entry is enough.
            if i.changed(key as u32, by_ring)
                && i.events.load(Ordering::Relaxed) & EPOLLEXCLUSIVE != 0
            {
                break;
            }
        }
    }

    /// The live entries here.
    fn items(&self) -> Vec<Arc<Item>> {
        let w = self.watch.lock();
        w.iter()
            .filter_map(|w| w.upgrade())
            .filter(|i| i.file.strong_count() > 0 && !i.gone.load(Ordering::Relaxed))
            .filter(|i| i.fd != Watch::FD)
            .collect()
    }

    /// How far up epoll files watch the one this is of.
    fn height(&self, depth: usize) -> usize {
        if depth > MAX_NESTS {
            return 0;
        }
        let up = |i: Arc<Item>| i.ep.upgrade().map_or(0, |e| e.head.height(depth + 1) + 1);
        self.items().into_iter().map(up).max().unwrap_or(0)
    }

    /// Whether there aren't too many ways up from here, by length: each is
    /// told of every change (reverse_path_check).
    fn few_paths(&self, depth: usize, count: &mut [usize; MAX_NESTS + 1]) -> bool {
        const LIMITS: [usize; MAX_NESTS + 1] = [usize::MAX, 500, 100, 50, 10];
        let items = self.items();
        if items.is_empty() && depth > 0 {
            count[depth - 1] += 1;
            return count[depth - 1] <= LIMITS[depth - 1];
        }
        depth <= MAX_NESTS
            && items
                .iter()
                .all(|i| (i.ep.upgrade()).is_none_or(|e| e.head.few_paths(depth + 1, count)))
    }

    /// `tell`, and wake everyone who polls.
    pub fn wake(&self, key: u16) {
        self.tell(key);
        poll_wake();
    }
}

/// EP_MAX_NESTS: how many epoll files may be above one.
const MAX_NESTS: usize = 4;
/// Held to add entries that lead to more epoll files (epnested_mutex).
static NESTED: SpinLock<()> = SpinLock::new(());

/// The epoll files below one.
#[derive(Default)]
struct Tree {
    /// How deep each goes, by its node's address.
    seen: BTreeMap<usize, usize>,
    files: Vec<Arc<File>>,
    /// Met again, kept only to be dropped with no lock held.
    again: Vec<Arc<File>>,
}

/// How an entry hears of changes.
#[derive(PartialEq)]
enum Hook {
    /// From the file's `PollHead`s.
    Hung,
    /// The same, if the epoll file it is of hears of all of its own.
    Nested,
    /// From them, but the file does some of its work as it is asked
    /// (io_uring's rings).
    Asked,
    /// Not at all: the file is asked.
    None,
}

/// An interest entry. `events`, `data` and `queued` change with the ready
/// list locked.
struct Item {
    fd: i32,
    file: Weak<File>,
    ep: Weak<Epoll>,
    /// Without the ones asked for: a ONESHOT one that was reported, until
    /// EPOLL_CTL_MOD.
    events: AtomicU32,
    data: AtomicU64,
    /// On the ready list.
    queued: AtomicBool,
    /// Deleted: never listed again.
    gone: AtomicBool,
    /// Counts changes, to see one that comes while the file is asked.
    seq: AtomicU64,
    hook: Hook,
    /// Not hung: the poll generation when last asked.
    seen: AtomicU64,
    /// Told by an io_uring ring, for `Watch::take`.
    by_ring: AtomicBool,
}

impl Item {
    fn same(&self, fd: i32, f: &Arc<File>) -> bool {
        self.fd == fd && core::ptr::eq(self.file.as_ptr(), Arc::as_ptr(f))
    }

    fn hung(&self) -> bool {
        match self.hook {
            Hook::Hung => true,
            Hook::Asked | Hook::None => false,
            Hook::Nested => self.file.upgrade().is_some_and(|f| {
                let ep = f.node.as_any().downcast_ref::<Epoll>();
                ep.is_some_and(|e| !e.asks())
            }),
        }
    }

    /// Not hung, but listed as it is asked, if that changes something.
    fn tells(&self) -> bool {
        match self.hook {
            Hook::Asked => true,
            Hook::Hung | Hook::None => false,
            Hook::Nested => self.file.upgrade().is_some_and(|f| {
                let ep = f.node.as_any().downcast_ref::<Epoll>();
                ep.is_some_and(|e| e.loose_items().iter().all(|i| i.hung() || i.tells()))
            }),
        }
    }

    /// ep_poll_callback. Whether an EXCLUSIVE entry's epoll file took it.
    fn changed(self: &Arc<Self>, key: u32, by_ring: bool) -> bool {
        let events = self.events.load(Ordering::Relaxed);
        if events & !FLAGS == 0 || key != 0 && key & (events | EPOLLERR | EPOLLHUP) == 0 {
            return false;
        }
        let Some(ep) = self.ep.upgrade() else {
            return false;
        };
        if self.file.strong_count() == 0 {
            return false;
        }
        if by_ring {
            self.by_ring.store(true, Ordering::Relaxed);
        }
        ep.queue(self);
        ep.head.tell(key as u16 | POLLIN);
        let both = EPOLLIN | EPOLLOUT;
        ep.waiting.load(Ordering::SeqCst) > 0
            && (key & both == 0 || key & both != both && key & both & events != 0)
    }

    /// The events it has, of those asked for. With no lock held.
    fn ready(&self) -> u32 {
        let events = self.events.load(Ordering::Relaxed);
        if events & !FLAGS == 0 {
            return 0;
        }
        (self.file.upgrade()).map_or(0, |f| f.poll() as u32 & (events | EPOLLERR | EPOLLHUP))
    }
}

/// An edge-triggered entry of its own, for io_uring's multishot polls.
pub struct Watch {
    ep: Arc<Epoll>,
    item: Arc<Item>,
}

impl Watch {
    /// Epoll files' limits don't count these.
    const FD: i32 = -1;

    /// None if `f` doesn't say when it changes. It fires at first, too.
    pub fn new(f: &Arc<File>, events: u16) -> Option<Watch> {
        let mut heads = false;
        f.poll_heads(&mut |_| heads = true);
        let any = f.node.as_any();
        if !heads || any.is::<Epoll>() || any.is::<crate::io_uring::Ring>() {
            return None;
        }
        let ep = Epoll::new();
        let item = Arc::new(Item {
            fd: Self::FD,
            file: Arc::downgrade(f),
            ep: Arc::downgrade(&ep),
            events: AtomicU32::new(events as u32 | EPOLLET),
            data: AtomicU64::new(0),
            queued: AtomicBool::new(false),
            gone: AtomicBool::new(false),
            seq: AtomicU64::new(0),
            hook: Hook::Hung,
            seen: AtomicU64::new(u64::MAX),
            by_ring: AtomicBool::new(false),
        });
        f.poll_heads(&mut |h| h.add(&item));
        ep.queue(&item);
        Some(Watch { ep, item })
    }

    /// What `ask` finds on the file, if that changed.
    pub fn fired(&self, ask: impl FnOnce() -> u16) -> u16 {
        if !self.item.queued.load(Ordering::Relaxed) {
            return 0;
        }
        let seq = self.item.seq.load(Ordering::Relaxed);
        let m = ask();
        if m == 0 {
            self.take(Some(seq));
        }
        m
    }

    /// Before the file is asked: later changes fire again. `seq`: unless
    /// there was one since. Whether a ring told of one.
    pub fn take(&self, seq: Option<u64>) -> bool {
        let mut l = self.ep.list.lock();
        if seq.is_none_or(|s| s == self.item.seq.load(Ordering::Relaxed)) {
            l.clear();
            self.item.queued.store(false, Ordering::Relaxed);
            return self.item.by_ring.swap(false, Ordering::Relaxed);
        }
        false
    }
}

pub struct Epoll {
    items: SpinLock<Vec<Arc<Item>>>,
    /// Entries that may have events (rdllist).
    list: SpinLock<VecDeque<Arc<Item>>>,
    /// Entries that aren't simply hung.
    loose: AtomicUsize,
    /// Who watches this file.
    head: PollHead,
    /// Tasks in `wait`, and what tells them of events that one left.
    waiting: AtomicUsize,
    wq: WaitQueue,
    ino: u64,
    /// EPIOCSPARAMS: kept, but there is no busy polling.
    params: SpinLock<[u8; 8]>,
}

impl Epoll {
    /// The address of the `off`-th file registered under descriptor `fd`,
    /// in Linux's (file, fd) order (kcmp KCMP_EPOLL_TFD).
    pub fn target(&self, fd: i32, off: usize) -> Option<usize> {
        let mut v: Vec<usize> = self
            .items
            .lock()
            .iter()
            .filter(|i| i.fd == fd && i.file.strong_count() > 0)
            .map(|i| i.file.as_ptr() as usize)
            .collect();
        v.sort_unstable();
        v.get(off).copied()
    }
}

impl Epoll {
    pub fn new() -> Arc<Epoll> {
        Arc::new(Epoll {
            items: SpinLock::new(Vec::new()),
            list: SpinLock::new(VecDeque::new()),
            loose: AtomicUsize::new(0),
            head: PollHead::new(),
            waiting: AtomicUsize::new(0),
            wq: WaitQueue::new(),
            params: SpinLock::new([0; 8]),
            ino: procfs_ino(),
        })
    }

    pub fn ctl(
        self: &Arc<Self>,
        op: i32,
        fd: i32,
        f: &Arc<File>,
        ev: u32,
        data: u64,
    ) -> KResult<()> {
        if core::ptr::eq(
            Arc::as_ptr(&f.node) as *const u8,
            Arc::as_ptr(self) as *const u8,
        ) {
            return Err(EINVAL);
        }
        if !f.can_poll() {
            return Err(EPERM);
        }
        let watched = || {
            let mut w = false;
            f.poll_heads(&mut |h| w |= !h.items().is_empty());
            w
        };
        // Files to drop once unlocked.
        let mut tree = Tree::default();
        let nested = f.node.as_any().downcast_ref::<Epoll>();
        let guard = (op == CTL_ADD && (nested.is_some() || watched())).then(|| NESTED.lock());
        if op == CTL_ADD
            && let Some(e) = nested
        {
            // Neither a loop nor too deep.
            let down = e.depth(self, 0, &mut tree).ok_or(ELOOP);
            if down.map_or(true, |d| d + 1 + self.head.height(0) > MAX_NESTS) {
                drop(guard);
                return Err(ELOOP);
            }
        }
        let mut v = self.items.lock();
        // Dropped once unlocked.
        let mut gone: Vec<Arc<Item>> = Vec::new();
        v.retain(|i| {
            let open = i.file.strong_count() > 0;
            if !open {
                gone.push(i.clone());
            }
            open
        });
        let pos = v.iter().position(|i| i.same(fd, f));
        let item = match op {
            CTL_ADD => {
                if pos.is_some() {
                    return Err(EEXIST);
                }
                let mut hook = Hook::None;
                f.poll_heads(&mut |_| hook = Hook::Hung);
                if f.node.as_any().is::<Epoll>() {
                    hook = Hook::Nested;
                } else if f.node.as_any().is::<crate::io_uring::Ring>() {
                    hook = Hook::Asked;
                }
                let i = Arc::new(Item {
                    fd,
                    file: Arc::downgrade(f),
                    ep: Arc::downgrade(self),
                    events: AtomicU32::new(ev),
                    data: AtomicU64::new(data),
                    queued: AtomicBool::new(false),
                    gone: AtomicBool::new(false),
                    seq: AtomicU64::new(0),
                    hook,
                    seen: AtomicU64::new(u64::MAX),
                    by_ring: AtomicBool::new(false),
                });
                v.push(i.clone());
                Some(i)
            }
            CTL_MOD => {
                let i = v[pos.ok_or(ENOENT)?].clone();
                // EPOLLEXCLUSIVE can only be set at ADD.
                if (i.events.load(Ordering::Relaxed) | ev) & EPOLLEXCLUSIVE != 0 {
                    return Err(EINVAL);
                }
                let l = self.list.lock();
                i.events.store(ev, Ordering::Relaxed);
                i.data.store(data, Ordering::Relaxed);
                i.seen.store(u64::MAX, Ordering::Relaxed);
                drop(l);
                Some(i)
            }
            CTL_DEL => {
                gone.push(v.remove(pos.ok_or(ENOENT)?));
                None
            }
            _ => return Err(EINVAL),
        };
        let loose = v.iter().filter(|i| i.hook != Hook::Hung).count();
        self.loose.store(loose, Ordering::Relaxed);
        drop(v);
        self.forget(&gone);
        if let Some(i) = item {
            if op == CTL_ADD {
                f.poll_heads(&mut |h| h.add(&i));
            }
            if guard.is_some() {
                let few = |e: &Epoll| e.head.few_paths(1, &mut [0; MAX_NESTS + 1]);
                let mut ok =
                    nested.is_none_or(few) && tree.files.iter().all(|f| of(f).is_none_or(few));
                if nested.is_none() {
                    let mut its = BTreeMap::new();
                    f.poll_heads(&mut |h| {
                        for x in h.items() {
                            if core::ptr::eq(x.file.as_ptr(), Arc::as_ptr(f)) {
                                its.insert(Arc::as_ptr(&x) as usize, x);
                            }
                        }
                    });
                    let mut count = [0; MAX_NESTS + 1];
                    ok = (its.values())
                        .all(|i| (i.ep.upgrade()).is_none_or(|e| e.head.few_paths(1, &mut count)));
                }
                if !ok {
                    self.items.lock().retain(|x| !Arc::ptr_eq(x, &i));
                    self.forget(&[i]);
                    drop(guard);
                    return Err(EINVAL);
                }
            }
            drop(guard);
            // Ready already? Those that are asked are, by who waits.
            if (i.hung() || i.tells()) && i.ready() != 0 {
                self.queue(&i);
                self.head.tell(POLLIN);
            }
            poll_wake();
        }
        Ok(())
    }

    /// Entries no longer in `items` leave the ready list for good.
    fn forget(&self, gone: &[Arc<Item>]) {
        if gone.is_empty() {
            return;
        }
        let mut l = self.list.lock();
        for i in gone {
            i.gone.store(true, Ordering::Relaxed);
        }
        l.retain(|i| !i.gone.load(Ordering::Relaxed));
    }

    /// Put `i` on the ready list.
    fn queue(&self, i: &Arc<Item>) {
        let mut l = self.list.lock();
        i.seq.fetch_add(1, Ordering::Relaxed);
        if !i.gone.load(Ordering::Relaxed) && !i.queued.swap(true, Ordering::Relaxed) {
            l.push_back(i.clone());
        }
    }

    /// Whether some entries' files must be asked.
    fn asks(&self) -> bool {
        self.loose.load(Ordering::Relaxed) != 0 && {
            let v = self.loose_items();
            v.iter().any(|i| !i.hung())
        }
    }

    fn loose_items(&self) -> Vec<Arc<Item>> {
        let v = self.items.lock();
        v.iter().filter(|i| i.hook != Hook::Hung).cloned().collect()
    }

    /// List the entries whose files don't say when they change, for `collect`
    /// to ask: once only, as some files tell of a change once. The poll
    /// generation, for `seen`.
    fn ask(&self) -> u64 {
        let now = poll_generation();
        if self.loose.load(Ordering::Relaxed) != 0 {
            for i in self.loose_items() {
                let edge = i.events.load(Ordering::Relaxed) & EPOLLET != 0;
                let told = edge && i.seen.load(Ordering::Relaxed) == now;
                if told || i.queued.load(Ordering::Relaxed) || i.hung() {
                    continue;
                }
                if edge && i.tells() {
                    i.ready();
                } else {
                    self.queue(&i);
                }
            }
        }
        now
    }

    /// How deep the epoll files below go; each is added to `tree` with that.
    /// None if too deep, or if `not` is one.
    fn depth(&self, not: &Epoll, level: usize, tree: &mut Tree) -> Option<usize> {
        if core::ptr::eq(self, not) || level > MAX_NESTS {
            return None;
        }
        let mut below: Vec<Arc<File>> = {
            let v = self.items.lock();
            (v.iter().filter(|i| i.hook == Hook::Nested))
                .filter_map(|i| i.file.upgrade())
                .collect()
        };
        let mut deepest = 0;
        // Taken off only once in `tree`, so that none is dropped here.
        while let Some(f) = below.last() {
            let key = Arc::as_ptr(&f.node) as *const u8 as usize;
            let d = match (tree.seen.get(&key).copied(), of(f)) {
                (Some(d), _) => Some(d),
                (None, Some(e)) => e.depth(not, level + 1, tree),
                (None, None) => Some(0),
            };
            let f = below.pop()?;
            match tree.seen.insert(key, d.unwrap_or(0)) {
                None => tree.files.push(f),
                Some(_) => tree.again.push(f),
            }
            let Some(d) = d else {
                tree.again.append(&mut below);
                return None;
            };
            deepest = deepest.max(d + 1);
        }
        Some(deepest)
    }

    /// Up to `max` events, in the ready list's order. Level-triggered entries
    /// go to its end, so they can't starve others; the rest leave it
    /// (ep_send_events).
    fn collect(&self, max: usize) -> Vec<Hit> {
        let now = self.ask();
        let listed: Vec<(Arc<Item>, u64)> = {
            let l = self.list.lock();
            l.iter()
                .map(|i| (i.clone(), i.seq.load(Ordering::Relaxed)))
                .collect()
        };
        let mut hits = Vec::new();
        for (i, seq) in listed {
            if hits.len() >= max {
                break;
            }
            let r = i.ready();
            let mut l = self.list.lock();
            // Another took it, or it is deleted.
            let Some(k) = l.iter().position(|x| Arc::ptr_eq(x, &i)) else {
                continue;
            };
            l.remove(k);
            // Another may have disarmed it, or EPOLL_CTL_MOD come, since.
            let events = i.events.load(Ordering::Relaxed);
            let armed = events & !FLAGS != 0;
            let r = r & if armed {
                events | EPOLLERR | EPOLLHUP
            } else {
                0
            };
            let oneshot = events & EPOLLONESHOT != 0;
            // Changed since it was asked.
            let mut stay = armed && i.seq.load(Ordering::Relaxed) != seq;
            if r != 0 {
                if oneshot {
                    i.events.store(events & FLAGS, Ordering::Relaxed);
                }
                i.seen.store(now, Ordering::Relaxed);
                stay = !oneshot && (stay || events & EPOLLET == 0);
                hits.push(Hit {
                    events: r,
                    data: i.data.load(Ordering::Relaxed),
                    asked: events,
                    item: i.clone(),
                });
            }
            i.queued.store(stay, Ordering::Relaxed);
            if stay {
                l.push_back(i);
            }
        }
        if !hits.is_empty()
            && self.waiting.load(Ordering::SeqCst) > 1
            && !self.list.lock().is_empty()
        {
            self.wq.wake_all();
        }
        hits
    }

    /// Put back events that never reached the caller (failed copy-out): the
    /// next wait reports them first.
    pub fn rollback(&self, hits: &[Hit]) {
        let mut l = self.list.lock();
        for h in hits.iter().rev() {
            let i = &h.item;
            if i.gone.load(Ordering::Relaxed) {
                continue;
            }
            if h.asked & EPOLLONESHOT != 0 {
                // Unless EPOLL_CTL_MOD came meanwhile.
                let was = h.asked & FLAGS;
                let _ =
                    (i.events).compare_exchange(was, h.asked, Ordering::Relaxed, Ordering::Relaxed);
            }
            if i.queued.swap(true, Ordering::Relaxed)
                && let Some(k) = l.iter().position(|x| Arc::ptr_eq(x, i))
            {
                l.remove(k);
            }
            l.push_front(i.clone());
        }
        drop(l);
        self.wq.wake_all();
        self.head.wake(POLLIN);
    }

    pub fn wait(&self, max: usize, timeout_ns: Option<u64>) -> KResult<Vec<Hit>> {
        let deadline = timeout_ns.map(|t| crate::arch::time::monotonic_ns() + t);
        let sleeps = timeout_ns != Some(0);
        if sleeps {
            self.waiting.fetch_add(1, Ordering::SeqCst);
        }
        let r = wait_event(&[&POLL_WAIT, &self.wq], deadline, true, || {
            let out = self.collect(max);
            if !out.is_empty()
                || timeout_ns == Some(0)
                || deadline.is_some_and(|d| d <= crate::arch::time::monotonic_ns())
            {
                Some(out)
            } else {
                None
            }
        });
        if sleeps {
            self.waiting.fetch_sub(1, Ordering::SeqCst);
        }
        if sleeps && r.as_ref().map_or(true, |v| v.is_empty()) {
            // One that told only us, of an EXCLUSIVE entry.
            let v = self.collect(max);
            if !v.is_empty() {
                return Ok(v);
            }
        }
        match r {
            Ok(v) => Ok(v),
            Err(WaitError::TimedOut) => Ok(Vec::new()),
            Err(_) => Err(EINTR),
        }
    }
}

/// One reported event, with what's needed to undo its delivery marks.
pub struct Hit {
    pub events: u32,
    pub data: u64,
    asked: u32,
    item: Arc<Item>,
}

impl Node for Epoll {
    /// One line per registration, in Linux's (file, fd) order.
    fn fdinfo(&self) -> alloc::string::String {
        let mut v: Vec<(usize, i32, Arc<File>, u32, u64)> = self
            .items
            .lock()
            .iter()
            .filter_map(|i| {
                let f = i.file.upgrade()?;
                let (ev, data) = (
                    i.events.load(Ordering::Relaxed),
                    i.data.load(Ordering::Relaxed),
                );
                Some((i.file.as_ptr() as usize, i.fd, f, ev, data))
            })
            .collect();
        v.sort_unstable_by_key(|x| (x.0, x.1));
        let mut out = alloc::string::String::new();
        for (_, fd, f, events, data) in v {
            let s = f.node.stat();
            out += &alloc::format!(
                "tfd: {:8} events: {:8x} data: {:16x}  pos:{} ino:{:x} sdev:{:x}\n",
                fd,
                events | EPOLLERR | EPOLLHUP,
                data,
                *f.pos.lock(),
                s.ino,
                crate::fs::kdev(s.dev)
            );
        }
        out
    }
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
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        const EPIOCSPARAMS: u32 = 0x4008_8a01;
        const EPIOCGPARAMS: u32 = 0x8008_8a02;
        match cmd {
            EPIOCSPARAMS => {
                // busy_poll_usecs, busy_poll_budget, prefer_busy_poll, pad.
                let p: [u8; 8] = crate::uaccess::read(arg)?;
                let budget = u16::from_le_bytes([p[4], p[5]]);
                if p[7] != 0 || p[3] & 0x80 != 0 || p[6] > 1 {
                    return Err(EINVAL);
                }
                // NAPI_POLL_WEIGHT.
                if budget > 64 && !crate::task::cred::capable(crate::task::cred::CAP_NET_ADMIN) {
                    return Err(EPERM);
                }
                *self.params.lock() = p;
            }
            EPIOCGPARAMS => {
                let p = *self.params.lock();
                crate::uaccess::write(arg, p)?;
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
    fn is_stream(&self) -> bool {
        true
    }
    /// Readable when some entry is ready; those on the ready list that
    /// aren't leave it (__ep_eventpoll_poll).
    fn poll(&self) -> u16 {
        self.ask();
        let listed: Vec<(Arc<Item>, u64)> = {
            let l = self.list.lock();
            l.iter()
                .map(|i| (i.clone(), i.seq.load(Ordering::Relaxed)))
                .collect()
        };
        for (i, seq) in listed {
            if i.ready() != 0 {
                return POLL_READ;
            }
            let mut l = self.list.lock();
            if i.seq.load(Ordering::Relaxed) == seq
                && let Some(k) = l.iter().position(|x| Arc::ptr_eq(x, &i))
            {
                l.remove(k);
                i.queued.store(false, Ordering::Relaxed);
            }
        }
        0
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&PollHead)) {
        f(&self.head)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn of(f: &Arc<File>) -> Option<&Epoll> {
    f.node.as_any().downcast_ref()
}

pub fn valid_events(ev: u32) -> u32 {
    ev & (0xffff | FLAGS)
}
