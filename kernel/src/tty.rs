//! TTYs (serial console, virtual terminals, pty slaves) with a
//! Linux-compatible line discipline.
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::signal::{
    SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU, SIGWINCH, kill_pid,
};
use crate::task::wait::{WaitError, WaitQueue, poll_wake, wait_event};
use crate::task::{Process, current};
use crate::uaccess;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

// c_iflag
const ICRNL: u32 = 0o400;
const INLCR: u32 = 0o100;
const IGNCR: u32 = 0o200;
const ISTRIP: u32 = 0o40;
// c_oflag
const OPOST: u32 = 1;
const ONLCR: u32 = 4;
// c_lflag
const ISIG: u32 = 1;
const ICANON: u32 = 2;
const ECHO: u32 = 0o10;
const ECHOE: u32 = 0o20;
const ECHOK: u32 = 0o40;
const ECHONL: u32 = 0o100;
const NOFLSH: u32 = 0o200;
const TOSTOP: u32 = 0o400;
const ECHOCTL: u32 = 0o1000;
const ECHOKE: u32 = 0o4000;
const IEXTEN: u32 = 0o100000;

const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VTIME: usize = 5;
const VMIN: usize = 6;
const VSUSP: usize = 10;
const VEOL: usize = 11;
const VWERASE: usize = 14;
const VLNEXT: usize = 15;
const VEOL2: usize = 16;

#[derive(Clone, Copy)]
struct Termios {
    iflag: u32,
    oflag: u32,
    cflag: u32,
    lflag: u32,
    line: u8,
    cc: [u8; 19],
    ispeed: u32,
    ospeed: u32,
}

impl Termios {
    fn default() -> Termios {
        let mut cc = [0u8; 19];
        let init = [
            3, 0x1c, 0x7f, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0,
        ];
        cc[..17].copy_from_slice(&init);
        Termios {
            iflag: ICRNL | 0o2000 | 0o40000, // ICRNL | IXON | IUTF8
            oflag: OPOST | ONLCR,
            cflag: 0o2277, // B38400 | CS8 | CREAD | HUPCL
            lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
            line: 0,
            cc,
            ispeed: 38400,
            ospeed: 38400,
        }
    }
    fn to_bytes(self, v2: bool) -> Vec<u8> {
        let mut b = Vec::with_capacity(44);
        for f in [self.iflag, self.oflag, self.cflag, self.lflag] {
            b.extend_from_slice(&f.to_le_bytes());
        }
        b.push(self.line);
        b.extend_from_slice(&self.cc);
        if v2 {
            b.extend_from_slice(&self.ispeed.to_le_bytes());
            b.extend_from_slice(&self.ospeed.to_le_bytes());
        }
        b
    }
    fn from_bytes(b: &[u8], v2: bool) -> Termios {
        let u = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let mut cc = [0u8; 19];
        cc.copy_from_slice(&b[17..36]);
        Termios {
            iflag: u(0),
            oflag: u(4),
            cflag: u(8),
            lflag: u(12),
            line: b[16],
            cc,
            ispeed: if v2 { u(36) } else { 38400 },
            ospeed: if v2 { u(40) } else { 38400 },
        }
    }
}

struct State {
    termios: Termios,
    rows: u16,
    cols: u16,
    /// Bytes ready for read().
    ready: VecDeque<u8>,
    /// Canonical line being edited.
    line: Vec<u8>,
    /// Number of complete lines (or EOF markers) in `ready` for canonical reads.
    eof_pending: usize,
    lnext: bool,
    /// Time of the last received byte (VTIME interbyte timer).
    last_rx: u64,
    session: u32,
    pgrp: u32,
}

/// Pseudo-terminal state; the master side reads `out` and writes input.
pub struct Pty {
    /// st_dev of the devpts instance it was allocated in.
    pub fs: u64,
    pub index: u32,
    /// Slave output (after OPOST) waiting for the master.
    pub out: SpinLock<VecDeque<u8>>,
    pub locked: AtomicBool,
    pub master_open: AtomicBool,
    pub slaves: AtomicUsize,
    pub slave_opened: AtomicBool,
    /// Owner and permissions of /dev/pts/N: (uid, gid, mode bits), set from
    /// the instance's uid=/gid=/mode= options (else the ptmx opener's
    /// fsuid/fsgid); chown/chmod change them (sshd, login).
    pub owner: SpinLock<(u32, u32, u32)>,
}

/// Slave indices per devpts instance: majors 136..143, 256 minors each.
pub const PTY_MAX: u32 = 8 * 256;

/// Queue limit for pty output and input.
pub const PTY_CAP: usize = 64 * 1024;

pub struct Tty {
    st: SpinLock<State>,
    /// Woken on any state change (input, output, open/close).
    pub wq: WaitQueue,
    pub pty: Option<Pty>,
    /// A virtual terminal: its number (1-based); 0: not one.
    pub vt: u8,
    /// Input batches in progress: a pty master hears of their echoes once,
    /// at the end (Linux flushes echoes per receive).
    batch: core::sync::atomic::AtomicU32,
    echoed: core::sync::atomic::AtomicBool,
    /// atomic_write_lock: one write(2) at a time reaches the terminal.
    writing: core::sync::atomic::AtomicBool,
    write_wq: WaitQueue,
}

/// A terminal (not a pty) with zeroed settings (`init` sets them).
const fn fixed_tty(vt: u8, rows: u16) -> Tty {
    Tty {
        st: SpinLock::new(State {
            termios: Termios {
                iflag: 0,
                oflag: 0,
                cflag: 0,
                lflag: 0,
                line: 0,
                cc: [0; 19],
                ispeed: 0,
                ospeed: 0,
            },
            rows,
            cols: 80,
            ready: VecDeque::new(),
            line: Vec::new(),
            eof_pending: 0,
            lnext: false,
            last_rx: 0,
            session: 0,
            pgrp: 0,
        }),
        wq: WaitQueue::new(),
        pty: None,
        vt,
        batch: core::sync::atomic::AtomicU32::new(0),
        echoed: core::sync::atomic::AtomicBool::new(false),
        writing: core::sync::atomic::AtomicBool::new(false),
        write_wq: WaitQueue::new(),
    }
}

pub static CONSOLE: Tty = fixed_tty(0, 24);

/// Virtual terminals tty1..tty6 (vt.rs draws them).
pub static VTS: [Tty; crate::vt::NVT] = [
    fixed_tty(1, 25),
    fixed_tty(2, 25),
    fixed_tty(3, 25),
    fixed_tty(4, 25),
    fixed_tty(5, 25),
    fixed_tty(6, 25),
];

/// Keyboard input for VT `n`.
pub fn vt_input(n: usize, b: &[u8]) {
    for &c in b {
        VTS[n - 1].input(c);
    }
}

/// Live pseudo-terminals.
static PTYS: SpinLock<Vec<Weak<Tty>>> = SpinLock::new(Vec::new());

/// Create a pty pair's terminal in devpts instance `fs`: the lowest free
/// index there below `max` (ENOSPC when none), owned as `owner`.
pub fn new_pty(fs: u64, max: u32, owner: (u32, u32, u32)) -> KResult<Arc<Tty>> {
    let mut v = PTYS.lock();
    v.retain(|w| w.strong_count() > 0);
    let used: Vec<u32> = v
        .iter()
        .filter_map(|w| w.upgrade())
        .filter_map(|t| t.pty.as_ref().filter(|p| p.fs == fs).map(|p| p.index))
        .collect();
    let index = (0..max.min(PTY_MAX))
        .find(|i| !used.contains(i))
        .ok_or(ENOSPC)?;
    let mut st = State {
        termios: Termios::default(),
        rows: 0,
        cols: 0,
        ready: VecDeque::new(),
        line: Vec::new(),
        eof_pending: 0,
        lnext: false,
        last_rx: 0,
        session: 0,
        pgrp: 0,
    };
    st.termios.ispeed = 38400;
    st.termios.ospeed = 38400;
    let t = Arc::new(Tty {
        st: SpinLock::new(st),
        wq: WaitQueue::new(),
        pty: Some(Pty {
            fs,
            index,
            out: SpinLock::new(VecDeque::new()),
            locked: AtomicBool::new(true),
            master_open: AtomicBool::new(true),
            slaves: AtomicUsize::new(0),
            slave_opened: AtomicBool::new(false),
            owner: SpinLock::new(owner),
        }),
        vt: 0,
        batch: core::sync::atomic::AtomicU32::new(0),
        echoed: core::sync::atomic::AtomicBool::new(false),
        writing: core::sync::atomic::AtomicBool::new(false),
        write_wq: WaitQueue::new(),
    });
    v.push(Arc::downgrade(&t));
    Ok(t)
}

/// The live pty with `index` in devpts instance `fs` (master still open).
pub fn pty(fs: u64, index: u32) -> Option<Arc<Tty>> {
    PTYS.lock().iter().filter_map(|w| w.upgrade()).find(|t| {
        t.pty
            .as_ref()
            .is_some_and(|p| p.fs == fs && p.index == index && p.master_open.load(Ordering::SeqCst))
    })
}

pub fn ptys() -> Vec<Arc<Tty>> {
    PTYS.lock().iter().filter_map(|w| w.upgrade()).collect()
}

pub fn init(cmdline: &str) {
    for v in VTS.iter() {
        v.st.lock().termios = Termios::default();
    }
    let mut s = CONSOLE.st.lock();
    s.termios = Termios::default();
    // The serial console as Linux's 8250 driver sets it up with no
    // console= options: 9600 baud, CLOCAL, no IUTF8, and no window size
    // (a serial line has none) unless tty.rows= and tty.cols= give one.
    s.termios.cflag = 0o6275; // B9600 | CS8 | CREAD | HUPCL | CLOCAL
    s.termios.iflag &= !0o40000;
    s.termios.ispeed = 9600;
    s.termios.ospeed = 9600;
    s.rows = 0;
    s.cols = 0;
    for a in cmdline.split(' ') {
        if let Some(v) = a.strip_prefix("tty.rows=") {
            s.rows = v.parse().unwrap_or(0);
        }
        if let Some(v) = a.strip_prefix("tty.cols=") {
            s.cols = v.parse().unwrap_or(0);
        }
    }
}

impl Tty {
    fn out_raw(&self, b: &[u8]) {
        if self.vt != 0 {
            crate::vt::write(self.vt as usize, b);
            return;
        }
        match &self.pty {
            Some(p) => {
                p.out.lock().extend(b);
                use core::sync::atomic::Ordering::{Acquire, Release};
                if self.batch.load(Acquire) > 0 {
                    self.echoed.store(true, Release);
                } else {
                    crate::fasync::kill(self.key() + 1, crate::fasync::POLL_IN);
                }
            }
            None => {
                for &c in b {
                    crate::serial::write_byte(c);
                }
            }
        }
    }

    fn out_post(&self, t: &Termios, b: &[u8]) {
        let post = t.oflag & OPOST != 0;
        if post && t.oflag & ONLCR != 0 && b.contains(&b'\n') {
            let mut v = Vec::with_capacity(b.len() + 8);
            for &c in b {
                if c == b'\n' {
                    v.push(b'\r');
                }
                v.push(c);
            }
            self.out_raw(&v);
        } else {
            self.out_raw(b);
        }
    }

    fn echo_char(&self, t: &Termios, c: u8) {
        if c < 0x20 && c != b'\n' && c != b'\t' && t.lflag & ECHOCTL != 0 {
            self.out_raw(&[b'^', c + 0x40]);
        } else if c == 0x7f && t.lflag & ECHOCTL != 0 {
            self.out_raw(b"^?");
        } else {
            self.out_post(t, &[c]);
        }
    }
}

/// Linux tiocsti's checks: dev.tty.legacy_tiocsti or CAP_SYS_ADMIN (EIO),
/// then the caller's controlling tty (`own`) or CAP_SYS_ADMIN (EPERM).
pub fn sti_check(own: bool) -> KResult<()> {
    let admin = crate::task::cred::capable(crate::task::cred::CAP_SYS_ADMIN);
    if !crate::fs::procfs::legacy_tiocsti() && !admin {
        return Err(EIO);
    }
    if !own && !admin {
        return Err(EPERM);
    }
    Ok(())
}

fn signal_pgrp(pgrp: u32, sig: u32) {
    if pgrp != 0 {
        let _ = kill_pid(-(pgrp as i32), sig);
    }
}

/// Feed one received byte through the line discipline (interrupt context).
pub fn serial_input(c: u8) {
    CONSOLE.input(c);
}

impl Tty {
    /// Feed one input byte through the line discipline.
    /// Line-discipline input of one byte; readers with O_ASYNC hear when
    /// input becomes readable (a byte in raw mode, a line in canonical).
    pub fn input(&self, c: u8) {
        let before = self.input_level();
        self.input_quiet(c);
        self.input_notify(before);
    }

    /// Start an input batch: the readable input so far, for `input_notify`.
    pub fn input_level(&self) -> usize {
        self.batch
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        let s = self.st.lock();
        s.ready.len() + s.eof_pending
    }

    /// End an input batch: signal O_ASYNC readers if readable input grew
    /// past `before`, and a pty master once if anything was echoed.
    pub fn input_notify(&self, before: usize) {
        use core::sync::atomic::Ordering::AcqRel;
        let grew = {
            let s = self.st.lock();
            s.ready.len() + s.eof_pending > before
        };
        self.batch.fetch_sub(1, AcqRel);
        if self.echoed.swap(false, AcqRel) {
            crate::fasync::kill(self.key() + 1, crate::fasync::POLL_IN);
        }
        if grew {
            crate::fasync::kill(self.key(), crate::fasync::POLL_IN);
        }
    }

    /// fasync list of this terminal's readers; a pty master's is +1.
    pub fn key(&self) -> usize {
        self as *const _ as usize
    }

    /// `input` without signalling (batched by the caller).
    pub fn input_quiet(&self, mut c: u8) {
        let mut sig = None;
        {
            let mut s = self.st.lock();
            s.last_rx = crate::arch::time::monotonic_ns();
            let t = s.termios;
            if t.iflag & ISTRIP != 0 {
                c &= 0x7f;
            }
            if c == b'\r' {
                if t.iflag & IGNCR != 0 {
                    return;
                }
                if t.iflag & ICRNL != 0 {
                    c = b'\n';
                }
            } else if c == b'\n' && t.iflag & INLCR != 0 {
                c = b'\r';
            }
            let lnext = core::mem::take(&mut s.lnext);
            if !lnext && t.lflag & ISIG != 0 {
                let s_ = if c == t.cc[VINTR] && c != 0 {
                    Some(SIGINT)
                } else if c == t.cc[VQUIT] && c != 0 {
                    Some(SIGQUIT)
                } else if c == t.cc[VSUSP] && c != 0 {
                    Some(SIGTSTP)
                } else {
                    None
                };
                if let Some(sg) = s_ {
                    if t.lflag & NOFLSH == 0 {
                        s.ready.clear();
                        s.line.clear();
                        s.eof_pending = 0;
                    }
                    if t.lflag & ECHO != 0 {
                        self.echo_char(&t, c);
                    }
                    sig = Some((s.pgrp, sg));
                }
            }
            if sig.is_none() {
                if t.lflag & ICANON != 0 {
                    if !lnext && t.lflag & IEXTEN != 0 && c == t.cc[VLNEXT] && c != 0 {
                        s.lnext = true;
                    } else if !lnext && c == t.cc[VERASE] && c != 0 || !lnext && c == 0x08 {
                        if s.line.pop().is_some() && t.lflag & ECHO != 0 && t.lflag & ECHOE != 0 {
                            self.out_raw(b"\x08 \x08");
                        }
                    } else if !lnext && c == t.cc[VWERASE] && c != 0 && t.lflag & IEXTEN != 0 {
                        while s.line.last() == Some(&b' ') {
                            s.line.pop();
                            if t.lflag & ECHO != 0 {
                                self.out_raw(b"\x08 \x08");
                            }
                        }
                        while s.line.last().is_some_and(|&x| x != b' ') {
                            s.line.pop();
                            if t.lflag & ECHO != 0 {
                                self.out_raw(b"\x08 \x08");
                            }
                        }
                    } else if !lnext && c == t.cc[VKILL] && c != 0 {
                        while s.line.pop().is_some() {
                            if t.lflag & ECHO != 0 && t.lflag & ECHOKE != 0 {
                                self.out_raw(b"\x08 \x08");
                            }
                        }
                    } else if !lnext && c == t.cc[VEOF] && c != 0 {
                        let l = core::mem::take(&mut s.line);
                        if l.is_empty() {
                            s.eof_pending += 1;
                        }
                        s.ready.extend(l);
                    } else {
                        let eol = c == b'\n'
                            || (!lnext && c != 0 && (c == t.cc[VEOL] || c == t.cc[VEOL2]));
                        s.line.push(c);
                        if t.lflag & ECHO != 0 || (c == b'\n' && t.lflag & ECHONL != 0) {
                            self.echo_char(&t, c);
                        }
                        if eol {
                            let l = core::mem::take(&mut s.line);
                            s.ready.extend(l);
                        }
                    }
                } else {
                    s.ready.push_back(c);
                    if t.lflag & ECHO != 0 {
                        self.echo_char(&t, c);
                    }
                }
            }
        }
        if let Some((pgrp, sg)) = sig {
            signal_pgrp(pgrp, sg);
        }
        self.wq.wake_all();
        poll_wake();
    }
}

impl Tty {
    pub fn readable(&self) -> bool {
        let s = self.st.lock();
        !s.ready.is_empty() || s.eof_pending > 0 || self.hung_up()
    }

    /// Pty slave whose master has closed.
    pub fn hung_up(&self) -> bool {
        self.pty
            .as_ref()
            .is_some_and(|p| !p.master_open.load(Ordering::SeqCst))
    }

    /// Bytes queued for reading (FIONREAD) and whether input has room.
    pub fn input_room(&self) -> bool {
        self.st.lock().ready.len() < PTY_CAP
    }

    pub fn set_winsize(&self, r: u16, c: u16) {
        let pg = {
            let mut s = self.st.lock();
            let changed = s.rows != r || s.cols != c;
            s.rows = r;
            s.cols = c;
            if changed { s.pgrp } else { 0 }
        };
        signal_pgrp(pg, SIGWINCH);
    }

    pub fn session(&self) -> u32 {
        self.st.lock().session
    }

    pub fn fg_pgrp(&self) -> u32 {
        self.st.lock().pgrp
    }

    /// Master closed (or vhangup): SIGHUP+SIGCONT to the session leader and
    /// foreground group, which lose the terminal.
    pub fn hangup(&self) {
        let (sid, pg) = {
            let mut s = self.st.lock();
            let r = (s.session, s.pgrp);
            s.session = 0;
            s.pgrp = 0;
            r
        };
        for target in [pg as i32, sid as i32] {
            if target > 0 {
                let _ = kill_pid(-target, SIGHUP);
                let _ = kill_pid(-target, SIGCONT);
            }
        }
        self.wq.wake_all();
        poll_wake();
    }

    /// Job control check for background processes.
    fn job_check(&self, sig: u32) -> KResult<()> {
        self.job_check_inner(sig, false)
    }

    /// Terminal-control operations (tcsetattr, tcsetpgrp, tcflush): SIGTTOU
    /// for background callers regardless of TOSTOP.
    fn ctl_check(&self) -> KResult<()> {
        self.job_check_inner(SIGTTOU, true)
    }

    fn job_check_inner(&self, sig: u32, ctl: bool) -> KResult<()> {
        let p = &current().process;
        let (session, pgrp, tostop) = {
            let s = self.st.lock();
            (s.session, s.pgrp, s.termios.lflag & TOSTOP != 0)
        };
        if session == 0 || p.sid() != session || pgrp == 0 || p.pgid() == pgrp {
            return Ok(());
        }
        if sig == SIGTTOU && !tostop && !ctl {
            return Ok(());
        }
        // Ignored or blocked SIGTTOU: allow; SIGTTIN: EIO.
        let blocked = current().inner.lock().sigmask & crate::task::signal::bit(sig) != 0;
        let ignored = p.sig.lock().actions[sig as usize].handler == crate::task::signal::SIG_IGN;
        if blocked || ignored {
            return if sig == SIGTTIN { Err(EIO) } else { Ok(()) };
        }
        signal_pgrp(p.pgid(), sig);
        Err(ERESTARTSYS)
    }

    fn read(&self, buf: &mut [u8], nonblock: bool) -> KResult<usize> {
        self.job_check(SIGTTIN)?;
        let (canon, vmin, vtime) = {
            let s = self.st.lock();
            (
                s.termios.lflag & ICANON != 0,
                s.termios.cc[VMIN] as usize,
                s.termios.cc[VTIME] as u64,
            )
        };
        let vtime_ns = vtime * 100_000_000;
        let start = crate::arch::time::monotonic_ns();
        loop {
            // Noncanonical timers: VMIN=0 counts from the start of the read;
            // VMIN>0 is an interbyte timer that starts with the first byte
            // (input queued before the read counts as arriving at its start).
            let deadline = if canon || vtime == 0 {
                None
            } else if vmin == 0 {
                Some(start + vtime_ns)
            } else {
                let s = self.st.lock();
                (!s.ready.is_empty()).then(|| s.last_rx.max(start) + vtime_ns)
            };
            let r = wait_event(&[&self.wq], deadline, true, || {
                let mut s = self.st.lock();
                if s.ready.is_empty() && s.eof_pending == 0 && self.hung_up() {
                    return Some(Some(Ok(0)));
                }
                if canon {
                    if s.ready.is_empty() {
                        if s.eof_pending > 0 {
                            s.eof_pending -= 1;
                            return Some(Some(Ok(0)));
                        }
                        return if nonblock {
                            Some(Some(Err(EAGAIN)))
                        } else {
                            None
                        };
                    }
                    // Deliver up to and including one newline.
                    let mut n = 0;
                    while n < buf.len() {
                        let Some(c) = s.ready.pop_front() else { break };
                        buf[n] = c;
                        n += 1;
                        if c == b'\n' {
                            break;
                        }
                    }
                    return Some(Some(Ok(n)));
                }
                let now = crate::arch::time::monotonic_ns();
                let want = vmin.max(1).min(buf.len());
                let expired = vtime > 0
                    && if vmin == 0 {
                        now >= start + vtime_ns
                    } else {
                        now >= s.last_rx.max(start) + vtime_ns
                    };
                let enough = s.ready.len() >= want || (vmin == 0 && !s.ready.is_empty());
                if enough || (expired && !s.ready.is_empty()) {
                    let n = buf.len().min(s.ready.len());
                    for b in buf.iter_mut().take(n) {
                        *b = s.ready.pop_front().unwrap();
                    }
                    Some(Some(Ok(n)))
                } else if vmin == 0 && (vtime == 0 || expired) {
                    Some(Some(Ok(0)))
                } else if nonblock {
                    Some(Some(Err(EAGAIN)))
                } else if vmin > 0 && vtime > 0 && !s.ready.is_empty() && deadline.is_none() {
                    Some(None) // first byte arrived: start the interbyte timer
                } else {
                    None
                }
            });
            match r {
                Ok(Some(v)) => {
                    if self.pty.is_some() {
                        // Room for the master's blocked writes.
                        self.wq.wake_all();
                        poll_wake();
                    }
                    return v;
                }
                Ok(None) => continue,
                Err(WaitError::TimedOut) => continue, // re-evaluate with the new time
                Err(WaitError::Interrupted) => return Err(ERESTARTSYS),
            }
        }
    }

    pub fn write(&self, buf: &[u8], nonblock: bool) -> KResult<usize> {
        self.job_check(SIGTTOU)?;
        // tty_write_lock: EAGAIN if busy and O_NONBLOCK, else wait.
        use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
        let take = || {
            self.writing
                .compare_exchange(false, true, Acquire, Relaxed)
                .ok()
                .map(|_| ())
        };
        if take().is_none() {
            if nonblock {
                return Err(EAGAIN);
            }
            if wait_event(&[&self.write_wq], None, true, take).is_err() {
                return Err(ERESTARTSYS);
            }
        }
        let r = self.write_locked(buf, nonblock);
        self.writing.store(false, Release);
        self.write_wq.wake_all();
        r
    }

    fn write_locked(&self, buf: &[u8], nonblock: bool) -> KResult<usize> {
        let Some(p) = &self.pty else {
            let t = self.st.lock().termios;
            self.out_post(&t, buf);
            return Ok(buf.len());
        };
        let mut done = 0;
        while done < buf.len() {
            if self.hung_up() {
                return if done > 0 { Ok(done) } else { Err(EIO) };
            }
            let room = PTY_CAP.saturating_sub(p.out.lock().len());
            if room == 0 {
                if done > 0 || nonblock {
                    return if done > 0 { Ok(done) } else { Err(EAGAIN) };
                }
                let r = wait_event(&[&self.wq], None, true, || {
                    (p.out.lock().len() < PTY_CAP || self.hung_up()).then_some(())
                });
                if r.is_err() {
                    return Err(ERESTARTSYS);
                }
                continue;
            }
            let n = room.min(buf.len() - done);
            let t = self.st.lock().termios;
            self.out_post(&t, &buf[done..done + n]);
            done += n;
            self.wq.wake_all();
            poll_wake();
        }
        Ok(done)
    }

    pub fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        let p = current().process.clone();
        match cmd {
            0x5401 | 0x802c542a => {
                let t = self.st.lock().termios;
                uaccess::write_bytes(arg, &t.to_bytes(cmd != 0x5401))?;
                Ok(0)
            }
            0x5402..=0x5404 | 0x402c542b..=0x402c542d => {
                let v2 = cmd > 0x5404;
                let mut b = [0u8; 44];
                uaccess::read_bytes(arg, &mut b[..if v2 { 44 } else { 36 }])?;
                self.ctl_check()?;
                let mut s = self.st.lock();
                let old_canon = s.termios.lflag & ICANON != 0;
                s.termios = Termios::from_bytes(&b, v2);
                if cmd == 0x5404 || cmd == 0x402c542d {
                    s.ready.clear();
                    s.line.clear();
                }
                // Leaving canonical mode: pending partial line becomes readable.
                if old_canon && s.termios.lflag & ICANON == 0 {
                    let l = core::mem::take(&mut s.line);
                    s.ready.extend(l);
                }
                drop(s);
                self.wq.wake_all();
                Ok(0)
            }
            0x5412 => {
                // TIOCSTI: as if the byte were typed.
                let own = {
                    let s = self.st.lock();
                    s.session != 0 && s.session == p.sid()
                };
                sti_check(own)?;
                let c: u8 = uaccess::read(arg)?;
                self.input(c);
                Ok(0)
            }
            0x5413 => {
                let s = self.st.lock();
                uaccess::write::<[u16; 4]>(arg, [s.rows, s.cols, 0, 0])?;
                Ok(0)
            }
            0x5414 => {
                let [r, c, _, _]: [u16; 4] = uaccess::read(arg)?;
                self.set_winsize(r, c);
                Ok(0)
            }
            0x540f => {
                let s = self.st.lock();
                if s.session == 0 || s.session != p.sid() {
                    return Err(ENOTTY);
                }
                // Process group and session ids in the caller's PID namespace.
                uaccess::write::<i32>(arg, crate::pidns::vnr(s.pgrp) as i32)?;
                Ok(0)
            }
            0x5410 => {
                let pg: i32 = uaccess::read(arg)?;
                if pg <= 0 {
                    return Err(EINVAL);
                }
                let pg = crate::pidns::global_id(pg as u32) as i32;
                let s = self.st.lock().session;
                if s == 0 || s != p.sid() {
                    return Err(ENOTTY);
                }
                self.ctl_check()?;
                if !crate::task::all_processes()
                    .iter()
                    .any(|q| q.pgid() == pg as u32 && q.sid() == p.sid())
                {
                    return Err(EPERM);
                }
                self.st.lock().pgrp = pg as u32;
                Ok(0)
            }
            0x5429 => {
                let s = self.st.lock().session;
                if s == 0 || s != p.sid() {
                    return Err(ENOTTY);
                }
                uaccess::write::<i32>(arg, crate::pidns::vnr(s) as i32)?;
                Ok(0)
            }
            0x540e => {
                // TIOCSCTTY
                if p.sid() != p.pid {
                    return Err(EPERM);
                }
                if self.st.lock().session == p.sid() {
                    return Ok(0);
                }
                if self.pty.is_some() && ctty(p.sid()).is_some() {
                    return Err(EPERM);
                }
                let mut s = self.st.lock();
                if self.pty.is_some() && s.session != 0 && arg != 1 {
                    return Err(EPERM);
                }
                s.session = p.sid();
                s.pgrp = p.pgid();
                Ok(0)
            }
            0x5422 => {
                // TIOCNOTTY
                let mut s = self.st.lock();
                if s.session == p.sid() && p.sid() == p.pid {
                    let pg = s.pgrp;
                    s.session = 0;
                    s.pgrp = 0;
                    drop(s);
                    signal_pgrp(pg, SIGHUP);
                    signal_pgrp(pg, SIGCONT);
                }
                Ok(0)
            }
            0x541b => {
                let s = self.st.lock();
                uaccess::write::<i32>(arg, s.ready.len() as i32)?;
                Ok(0)
            }
            0x5411 => {
                uaccess::write::<i32>(arg, 0)?;
                Ok(0)
            } // TIOCOUTQ
            0x540b => {
                // TCFLSH
                self.ctl_check()?;
                if arg != 1 {
                    let mut s = self.st.lock();
                    s.ready.clear();
                    s.line.clear();
                }
                Ok(0)
            }
            0x5409 | 0x540a | 0x5425 | 0x5427 | 0x5428 => Ok(0), // TCSBRK, TCXONC, TCSBRKP, TIOCSBRK, TIOCCBRK
            0x5415..=0x5418 => {
                // modem control
                if cmd == 0x5415 {
                    uaccess::write::<i32>(arg, 0x002 | 0x004 | 0x020 | 0x100)?;
                }
                Ok(0)
            }
            0x5437 | 0x5432 => Err(EINVAL), // TIOCVHANGUP, TIOCGLCKTRMIOS
            _ => Err(ENOTTY),
        }
    }
}

/// Console and VT ioctls (KD*, VT_*) on VT `n`; None: not one of them.
fn vt_ioctl(n: usize, cmd: u32, arg: u64) -> Option<KResult<u64>> {
    use crate::vt;
    const CMDS: [u32; 18] = [
        0x4b33, 0x4b3a, 0x4b3b, 0x4b44, 0x4b45, 0x4b31, 0x4b64, 0x4b32, 0x4b65, 0x5600, 0x5601,
        0x5602, 0x5603, 0x5606, 0x5607, 0x5608, 0x5605, 0x4b46,
    ];
    if !CMDS.contains(&cmd) {
        return None;
    }
    Some((|| -> KResult<u64> {
        match cmd {
            0x4b33 => uaccess::write::<u8>(arg, 2)?, // KDGKBTYPE: KB_101
            0x4b3a => vt::set_kd_mode(n, arg as i32), // KDSETMODE
            0x4b3b => uaccess::write::<i32>(arg, vt::kd_mode(n))?, // KDGETMODE
            0x4b44 => uaccess::write::<i32>(arg, vt::kb_mode(n))?, // KDGKBMODE
            0x4b45 => vt::set_kb_mode(n, arg as i32), // KDSKBMODE
            0x4b31 | 0x4b64 => uaccess::write::<u8>(arg, 0)?, // KDGETLED, KDGKBLED
            0x4b32 | 0x4b65 => {}                    // KDSETLED, KDSKBLED
            0x5600 => {
                // VT_OPENQRY: the first VT without a session.
                let free = VTS.iter().position(|v| v.session() == 0).ok_or(ENOSPC)?;
                uaccess::write::<i32>(arg, free as i32 + 1)?;
            }
            0x5601 => uaccess::write::<[u8; 8]>(arg, [0; 8])?, // VT_GETMODE: VT_AUTO
            0x5602 => {}                                       // VT_SETMODE
            0x5603 => {
                // VT_GETSTATE: v_active, v_signal, v_state (VTs in use).
                let mut used = 1u16;
                for (i, v) in VTS.iter().enumerate() {
                    if v.session() != 0 {
                        used |= 1 << (i + 1);
                    }
                }
                let a = vt::active() as u16;
                uaccess::write::<[u16; 3]>(arg, [a, 0, used | 1 << a])?;
            }
            0x5606 => vt::activate(arg as usize)?, // VT_ACTIVATE
            0x5607 => vt::wait_active(arg as usize)?, // VT_WAITACTIVE
            0x5608 | 0x5605 => {}                  // VT_DISALLOCATE, VT_RELDISP
            _ => return Err(ENOTTY),
        }
        Ok(0)
    })())
}

/// A terminal: the serial console, a virtual terminal (1-based) or a pty.
#[derive(Clone)]
pub enum TtyRef {
    Console,
    Vt(usize),
    Pty(Arc<Tty>),
}

impl TtyRef {
    pub fn get(&self) -> &Tty {
        match self {
            TtyRef::Console => &CONSOLE,
            TtyRef::Vt(n) => &VTS[n - 1],
            TtyRef::Pty(t) => t,
        }
    }
}

/// The controlling terminal of session `sid`.
pub fn ctty(sid: u32) -> Option<TtyRef> {
    if sid == 0 {
        return None;
    }
    if CONSOLE.session() == sid {
        return Some(TtyRef::Console);
    }
    if let Some(i) = VTS.iter().position(|v| v.session() == sid) {
        return Some(TtyRef::Vt(i + 1));
    }
    ptys()
        .into_iter()
        .find(|t| t.session() == sid)
        .map(TtyRef::Pty)
}

/// Foreground process group of session `sid`'s terminal (-1: none).
pub fn ctty_pgrp(sid: u32) -> i32 {
    ctty(sid).map(|t| t.get().fg_pgrp() as i32).unwrap_or(-1)
}

/// tty_nr for /proc/PID/stat (0: none).
pub fn ctty_nr(sid: u32) -> u32 {
    match ctty(sid) {
        // The serial line /dev/console stands for: ttyS0 (4:64), as Linux.
        Some(TtyRef::Console) => 0x440,
        Some(TtyRef::Vt(n)) => 0x400 | n as u32,
        Some(TtyRef::Pty(t)) => crate::pty::slave_rdev(t.pty.as_ref().unwrap().index) as u32,
        None => 0,
    }
}

/// File node for a terminal's tty side (/dev/console, /dev/ttyS0, /dev/tty, /dev/pts/N).
pub struct TtyNode {
    tty: TtyRef,
    inode: Arc<dyn Node>,
}

impl TtyNode {
    pub fn new(tty: TtyRef, inode: Arc<dyn Node>) -> Arc<TtyNode> {
        if let TtyRef::Pty(t) = &tty {
            let p = t.pty.as_ref().unwrap();
            p.slaves.fetch_add(1, Ordering::SeqCst);
            p.slave_opened.store(true, Ordering::SeqCst);
        }
        Arc::new(TtyNode { tty, inode })
    }
}

impl Drop for TtyNode {
    fn drop(&mut self) {
        if let TtyRef::Pty(t) = &self.tty {
            t.pty
                .as_ref()
                .unwrap()
                .slaves
                .fetch_sub(1, Ordering::SeqCst);
            t.wq.wake_all();
            poll_wake();
        }
    }
}

impl Node for TtyNode {
    crate::forward_inode_attrs!();
    fn fasync_keys(&self) -> Vec<usize> {
        alloc::vec![self.tty.get().key()]
    }
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        (w == crate::fs::Wait::Read).then_some("wait_woken")
    }
    fn stat(&self) -> Stat {
        self.inode.stat()
    }
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        self.tty.get().read(buf, nb)
    }
    fn write_at(&self, _off: u64, buf: &[u8], nb: bool) -> KResult<usize> {
        let r = self.tty.get().write(buf, nb);
        if let TtyRef::Vt(n) = self.tty {
            // Answers to queries (cursor position, device attributes).
            let reply = crate::vt::take_replies(n);
            vt_input(n, &reply);
        }
        r
    }
    fn poll(&self) -> u16 {
        let t = self.tty.get();
        let mut m = 0;
        if t.readable() {
            m |= POLLIN;
        }
        match &t.pty {
            None => m |= POLLOUT,
            Some(p) => {
                if t.hung_up() {
                    m |= POLLHUP;
                } else if p.out.lock().len() < PTY_CAP {
                    m |= POLLOUT;
                }
            }
        }
        m
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        let t = self.tty.get();
        if t.hung_up() && cmd != 0x5401 && cmd != 0x5413 {
            return Err(EIO);
        }
        if let TtyRef::Vt(n) = self.tty
            && let Some(r) = vt_ioctl(n, cmd, arg)
        {
            return r;
        }
        match cmd {
            0x5430 if t.pty.is_none() => Err(ENOTTY), // TIOCGPTN
            _ => t.ioctl(cmd, arg),
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl Tty {
    /// Open of the tty side: a session leader without a terminal acquires it.
    fn acquire_on_open(&self, flags: u32) {
        let p = &current().process;
        if flags & crate::fd::O_NOCTTY != 0 || p.sid() != p.pid || ctty(p.sid()).is_some() {
            return;
        }
        let mut s = self.st.lock();
        if s.session == 0 {
            s.session = p.sid();
            s.pgrp = p.pgid();
        }
    }
}

pub fn open(inode: Arc<dyn Node>, rdev: u64, flags: u32) -> KResult<Arc<dyn Node>> {
    match rdev {
        0x500 => {
            // /dev/tty: the controlling terminal.
            let t = ctty(current().process.sid()).ok_or(ENXIO)?;
            Ok(TtyNode::new(t, inode))
        }
        // /dev/console and /dev/tty0 never become a controlling terminal
        // on open (Linux tty_open's noctty); TIOCSCTTY still works on them.
        0x501 if crate::vt::CONSOLE_VT.load(Ordering::Relaxed) != 0 => {
            let n = crate::vt::CONSOLE_VT.load(Ordering::Relaxed);
            Ok(TtyNode::new(TtyRef::Vt(n), inode))
        }
        0x501 => Ok(TtyNode::new(TtyRef::Console, inode)),
        0x440 => {
            CONSOLE.acquire_on_open(flags);
            Ok(TtyNode::new(TtyRef::Console, inode))
        }
        0x400..=0x406 => {
            let n = match (rdev & 0xff) as usize {
                0 => crate::vt::active(),
                n => {
                    VTS[n - 1].acquire_on_open(flags);
                    n
                }
            };
            Ok(TtyNode::new(TtyRef::Vt(n), inode))
        }
        0x502 => crate::pty::open_master(&crate::pty::initial(), inode),
        // A slave is opened through its devpts inode (open_slave); a node
        // made elsewhere with its number names no pty (Linux: EIO).
        r if (136..144).contains(&(r >> 8)) => Err(EIO),
        _ => Err(ENXIO),
    }
}

/// Open pty slave `t` through its devpts inode.
pub fn open_slave(inode: Arc<dyn Node>, t: Arc<Tty>, flags: u32) -> KResult<Arc<dyn Node>> {
    if t.pty.as_ref().unwrap().locked.load(Ordering::SeqCst) {
        return Err(EIO);
    }
    t.acquire_on_open(flags);
    Ok(TtyNode::new(TtyRef::Pty(t), inode))
}

/// Session owning the console (0 if none).
pub fn console_session() -> u32 {
    CONSOLE.st.lock().session
}

pub fn process_exited(p: &Arc<Process>) {
    let mut all: Vec<TtyRef> = ptys().into_iter().map(TtyRef::Pty).collect();
    all.push(TtyRef::Console);
    all.extend((1..=crate::vt::NVT).map(TtyRef::Vt));
    for t in all {
        let mut s = t.get().st.lock();
        if s.session == p.pid {
            let pg = s.pgrp;
            s.session = 0;
            s.pgrp = 0;
            drop(s);
            signal_pgrp(pg, SIGHUP);
            signal_pgrp(pg, SIGCONT);
        }
    }
}

pub fn process_forked(_parent: &Arc<Process>, _child: &Arc<Process>) {}
