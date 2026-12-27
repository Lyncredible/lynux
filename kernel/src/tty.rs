//! TTYs (serial console, virtual terminals, pty slaves) with a
//! Linux-compatible line discipline.
use crate::epoll::PollHead;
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
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

// c_iflag
const ICRNL: u32 = 0o400;
const INLCR: u32 = 0o100;
const IGNCR: u32 = 0o200;
const ISTRIP: u32 = 0o40;
const IUCLC: u32 = 0o1000;
const IXON: u32 = 0o2000;
const IXANY: u32 = 0o4000;
const IUTF8: u32 = 0o40000;
// c_cflag
const CS8: u32 = 0o60;
const CREAD: u32 = 0o200;
const PARENB: u32 = 0o400;
const CLOCAL: u32 = 0o4000;
const CBAUD: u32 = 0o10017;
const BOTHER: u32 = 0o10000;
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
const EXTPROC: u32 = 0o200000;

const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VTIME: usize = 5;
const VMIN: usize = 6;
const VSTART: usize = 8;
const VSTOP: usize = 9;
const VSUSP: usize = 10;
const VEOL: usize = 11;
const VWERASE: usize = 14;
const VLNEXT: usize = 15;
const VEOL2: usize = 16;

// TIOCPKT status bits.
const PKT_FLUSHREAD: u8 = 1;
const PKT_FLUSHWRITE: u8 = 2;
const PKT_STOP: u8 = 4;
const PKT_START: u8 = 8;
const PKT_NOSTOP: u8 = 16;
const PKT_DOSTOP: u8 = 32;
const PKT_IOCTL: u8 = 64;

/// The speed a CBAUD code stands for.
fn baud(code: u32) -> u32 {
    const LOW: [u32; 16] = [
        0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400,
    ];
    const HIGH: [u32; 16] = [
        0, 57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000,
        2000000, 2500000, 3000000, 3500000, 4000000,
    ];
    let t = if code & BOTHER != 0 { HIGH } else { LOW };
    t[(code & 15) as usize]
}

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
    const ZERO: Termios = Termios {
        iflag: 0,
        oflag: 0,
        cflag: 0,
        lflag: 0,
        line: 0,
        cc: [0; 19],
        ispeed: 0,
        ospeed: 0,
    };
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
    /// The struct termios (or termios2) in `b`, on top of `self`.
    fn with_bytes(self, b: &[u8], v2: bool) -> Termios {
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
            ispeed: if v2 { u(36) } else { self.ispeed },
            ospeed: if v2 { u(40) } else { self.ospeed },
        }
    }
    /// The old struct termio: 16-bit flags and 8 characters.
    fn to_termio(self) -> [u8; 18] {
        let mut b = [0u8; 18]; // the last is padding
        for (i, f) in [self.iflag, self.oflag, self.cflag, self.lflag]
            .iter()
            .enumerate()
        {
            b[i * 2..i * 2 + 2].copy_from_slice(&(*f as u16).to_le_bytes());
        }
        b[8] = self.line;
        b[9..17].copy_from_slice(&self.cc[..8]);
        b
    }
    fn with_termio(mut self, b: &[u8; 17]) -> Termios {
        let f = [
            &mut self.iflag,
            &mut self.oflag,
            &mut self.cflag,
            &mut self.lflag,
        ];
        for (i, f) in f.into_iter().enumerate() {
            *f = *f & 0xffff_0000 | u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]) as u32;
        }
        self.line = b[8];
        self.cc[..8].copy_from_slice(&b[9..]);
        self
    }
    /// The speeds the cflag asks for (BOTHER: the numbers given).
    fn set_speeds(&mut self) {
        let (o, i) = (self.cflag & CBAUD, self.cflag >> 16 & CBAUD);
        if o != BOTHER {
            self.ospeed = baud(o);
        }
        if i == 0 {
            self.ispeed = self.ospeed;
        } else if i != BOTHER {
            self.ispeed = baud(i);
        }
    }
    /// Keep `old`'s value where `lock` has a bit (or character) set.
    fn keep_locked(&mut self, old: &Termios, lock: &Termios) {
        let mix = |new: u32, old: u32, l: u32| new & !l | old & l;
        self.iflag = mix(self.iflag, old.iflag, lock.iflag);
        self.oflag = mix(self.oflag, old.oflag, lock.oflag);
        self.cflag = mix(self.cflag, old.cflag, lock.cflag);
        self.lflag = mix(self.lflag, old.lflag, lock.lflag);
        if lock.line != 0 {
            self.line = old.line;
        }
        for i in 0..self.cc.len() {
            if lock.cc[i] != 0 {
                self.cc[i] = old.cc[i];
            }
        }
    }
    /// Input is edited by lines (EXTPROC leaves that to the master).
    fn canon(&self) -> bool {
        self.lflag & (ICANON | EXTPROC) == ICANON
    }
    /// ^S and ^Q, as packet mode reports it.
    fn std_flow(&self) -> bool {
        self.iflag & IXON != 0 && self.cc[VSTOP] == 0x13 && self.cc[VSTART] == 0x11
    }
}

struct State {
    termios: Termios,
    /// TIOCSLCKTRMIOS: bits and characters that keep their value.
    locks: Termios,
    rows: u16,
    cols: u16,
    /// Window size in pixels.
    pixels: [u16; 2],
    /// Bytes ready for read().
    ready: VecDeque<u8>,
    /// Canonical line being edited.
    line: Vec<u8>,
    /// Number of complete lines (or EOF markers) in `ready` for canonical reads.
    eof_pending: usize,
    /// Counts bytes and lines that became readable.
    arrived: usize,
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
    /// TIOCPKT on the master, and the status byte waiting for it.
    pub packet: AtomicBool,
    pub pktstatus: AtomicU8,
    /// TCOOFF on the master: its writes stop.
    pub master_stopped: AtomicBool,
}

/// Slave indices per devpts instance: majors 136..143, 256 minors each.
pub const PTY_MAX: u32 = 8 * 256;

/// Queue limit for pty output and input.
pub const PTY_CAP: usize = 64 * 1024;

pub struct Tty {
    st: SpinLock<State>,
    /// Woken on any state change (input, output, open/close).
    pub wq: WaitQueue,
    /// Who polls the terminal, and a pty's master.
    pub head: PollHead,
    pub master_head: PollHead,
    pub pty: Option<Pty>,
    /// A virtual terminal: its number (1-based); 0: not one.
    pub vt: u8,
    /// Input batches in progress: a pty master hears of their echoes once,
    /// at the end (Linux flushes echoes per receive).
    batch: core::sync::atomic::AtomicU32,
    echoed: core::sync::atomic::AtomicBool,
    /// atomic_write_lock: one write(2) at a time reaches the terminal.
    writing: core::sync::atomic::AtomicBool,
    /// Another writer found it so.
    write_wanted: AtomicBool,
    write_wq: WaitQueue,
    /// Output stopped (^S or TCOOFF), and whether by TCOOFF, which ^Q does
    /// not undo.
    stopped: AtomicBool,
    tco_stopped: AtomicBool,
    /// Echoes (and racing writes) held back while stopped.
    held: SpinLock<Vec<u8>>,
    /// TIOCEXCL on the tty side and on a pty's master.
    excl: [AtomicBool; 2],
    /// Open files of a terminal that is not a pty.
    opens: AtomicUsize,
}

/// A terminal (not a pty) with zeroed settings (`init` sets them).
const fn fixed_tty(vt: u8, rows: u16) -> Tty {
    Tty {
        st: SpinLock::new(State {
            termios: Termios::ZERO,
            locks: Termios::ZERO,
            rows,
            cols: 80,
            pixels: [0; 2],
            ready: VecDeque::new(),
            line: Vec::new(),
            eof_pending: 0,
            arrived: 0,
            lnext: false,
            last_rx: 0,
            session: 0,
            pgrp: 0,
        }),
        wq: WaitQueue::new(),
        head: PollHead::new(),
        master_head: PollHead::new(),
        pty: None,
        vt,
        batch: core::sync::atomic::AtomicU32::new(0),
        echoed: core::sync::atomic::AtomicBool::new(false),
        writing: core::sync::atomic::AtomicBool::new(false),
        write_wanted: core::sync::atomic::AtomicBool::new(false),
        write_wq: WaitQueue::new(),
        stopped: AtomicBool::new(false),
        tco_stopped: AtomicBool::new(false),
        held: SpinLock::new(Vec::new()),
        excl: [const { AtomicBool::new(false) }; 2],
        opens: AtomicUsize::new(0),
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
        locks: Termios::ZERO,
        rows: 0,
        cols: 0,
        pixels: [0; 2],
        ready: VecDeque::new(),
        line: Vec::new(),
        eof_pending: 0,
        arrived: 0,
        lnext: false,
        last_rx: 0,
        session: 0,
        pgrp: 0,
    };
    st.termios.iflag &= !IUTF8;
    st.termios.cflag = 0o277; // B38400 | CS8 | CREAD
    let t = Arc::new(Tty {
        st: SpinLock::new(st),
        wq: WaitQueue::new(),
        head: PollHead::new(),
        master_head: PollHead::new(),
        pty: Some(Pty {
            fs,
            index,
            out: SpinLock::new(VecDeque::new()),
            locked: AtomicBool::new(true),
            master_open: AtomicBool::new(true),
            slaves: AtomicUsize::new(0),
            slave_opened: AtomicBool::new(false),
            owner: SpinLock::new(owner),
            packet: AtomicBool::new(false),
            pktstatus: AtomicU8::new(0),
            master_stopped: AtomicBool::new(false),
        }),
        vt: 0,
        batch: core::sync::atomic::AtomicU32::new(0),
        echoed: core::sync::atomic::AtomicBool::new(false),
        writing: core::sync::atomic::AtomicBool::new(false),
        write_wanted: core::sync::atomic::AtomicBool::new(false),
        write_wq: WaitQueue::new(),
        stopped: AtomicBool::new(false),
        tco_stopped: AtomicBool::new(false),
        held: SpinLock::new(Vec::new()),
        excl: [const { AtomicBool::new(false) }; 2],
        opens: AtomicUsize::new(0),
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

/// The most held back while output is stopped; later echoes are lost.
const HELD_MAX: usize = 64 * 1024;

impl Tty {
    fn out_raw(&self, b: &[u8]) {
        if self.stopped.load(Ordering::SeqCst) {
            let mut h = self.held.lock();
            if h.len() + b.len() <= HELD_MAX {
                h.extend_from_slice(b);
            }
            drop(h);
            // Restarted meanwhile: out_held may have come too early.
            self.out_held();
        } else {
            self.out_held();
            self.out_now(b);
        }
    }

    /// Output the held echoes (Linux process_echoes), unless stopped.
    fn out_held(&self) {
        if self.stopped.load(Ordering::SeqCst) {
            return;
        }
        let held = core::mem::take(&mut *self.held.lock());
        if !held.is_empty() {
            self.out_now(&held);
        }
    }

    /// Stop output (^S, TCOOFF). The caller wakes `wq`.
    fn stop(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            self.packet_status(PKT_START, PKT_STOP);
        }
    }

    /// Restart output, unless TCOOFF stopped it. The caller wakes `wq`;
    /// held echoes go out with `out_held` or the next output.
    fn start(&self) {
        if self.tco_stopped.load(Ordering::SeqCst) || !self.stopped.load(Ordering::SeqCst) {
            return;
        }
        self.stopped.store(false, Ordering::SeqCst);
        self.packet_status(PKT_STOP, PKT_START);
        self.head.tell(POLL_WRITE);
    }

    /// Change the status byte a master in packet mode reads next.
    fn packet_status(&self, clear: u8, set: u8) {
        if let Some(p) = &self.pty
            && p.packet.load(Ordering::SeqCst)
        {
            let _ = p
                .pktstatus
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                    Some(v & !clear | set)
                });
            self.master_head.tell(POLL_READ | POLLPRI);
        }
    }

    fn rouse(&self) {
        self.wq.wake_all();
        poll_wake();
    }

    /// An end closed or hung up.
    pub fn wake(&self) {
        self.wq.wake_all();
        self.head.tell(0);
        self.master_head.tell(0);
        poll_wake();
    }

    fn out_now(&self, b: &[u8]) {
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
                    self.master_head.tell(POLL_READ);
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

pub fn signal_pgrp(pgrp: u32, sig: u32) {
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
        s.arrived
    }

    /// End an input batch: signal O_ASYNC readers if readable input grew
    /// past `before`, and a pty master once if anything was echoed.
    pub fn input_notify(&self, before: usize) {
        use core::sync::atomic::Ordering::AcqRel;
        let grew = {
            let s = self.st.lock();
            s.arrived != before
        };
        self.batch.fetch_sub(1, AcqRel);
        if grew {
            self.head.wake(POLL_READ);
        }
        if self.echoed.swap(false, AcqRel) {
            self.master_head.wake(POLL_READ);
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
            // EXTPROC: the master has done the editing.
            let ext = t.lflag & EXTPROC != 0
                && t.iflag & ISTRIP == 0
                && !(t.iflag & IUCLC != 0 && t.lflag & IEXTEN != 0);
            let lnext = core::mem::take(&mut s.lnext);
            let mut flow = ext;
            if ext {
                s.ready.push_back(c);
                s.arrived += 1;
            } else if !lnext && t.iflag & IXON != 0 {
                if c != 0 && c == t.cc[VSTART] {
                    self.start();
                    self.out_held();
                    flow = true;
                } else if c != 0 && c == t.cc[VSTOP] {
                    self.stop();
                    flow = true;
                } else if t.iflag & IXANY != 0 {
                    self.start();
                    self.out_held();
                }
            }
            if flow {
            } else if c == b'\r' {
                if t.iflag & IGNCR != 0 {
                    // IXANY may have restarted the output.
                    drop(s);
                    self.rouse();
                    return;
                }
                if t.iflag & ICRNL != 0 {
                    c = b'\n';
                }
            } else if c == b'\n' && t.iflag & INLCR != 0 {
                c = b'\r';
            }
            if flow {
                // consumed above
            } else if !lnext && t.lflag & ISIG != 0 {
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
                        self.held.lock().clear();
                        self.packet_status(0, PKT_FLUSHREAD | PKT_FLUSHWRITE);
                    }
                    if t.iflag & IXON != 0 {
                        self.start();
                    }
                    if t.lflag & ECHO != 0 {
                        self.echo_char(&t, c);
                    } else {
                        self.out_held();
                    }
                    sig = Some((s.pgrp, sg));
                }
            }
            if sig.is_none() && !flow {
                if t.canon() {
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
                        s.arrived += 1;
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
                            s.arrived += 1;
                        }
                    }
                } else {
                    s.ready.push_back(c);
                    s.arrived += 1;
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
        // input_available_p: VMIN bytes, or any if a timer is set.
        let t = &s.termios;
        let min = match t.canon() || t.cc[VTIME] > 0 {
            true => 1,
            false => t.cc[VMIN].max(1) as usize,
        };
        s.ready.len() >= min || s.eof_pending > 0 || self.hung_up()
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

    /// `w`: rows, columns, and the width and height in pixels.
    pub fn set_winsize(&self, w: [u16; 4]) {
        let pg = {
            let mut s = self.st.lock();
            let changed = [s.rows, s.cols, s.pixels[0], s.pixels[1]] != w;
            [s.rows, s.cols] = [w[0], w[1]];
            s.pixels = [w[2], w[3]];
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
        self.wake();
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
        if crate::task::signal::orphaned_pgrp(p) {
            return Err(EIO);
        }
        signal_pgrp(p.pgid(), sig);
        Err(ERESTARTSYS)
    }

    fn read(&self, buf: &mut [u8], nonblock: bool) -> KResult<usize> {
        self.job_check(SIGTTIN)?;
        let (canon, vmin, vtime) = {
            let s = self.st.lock();
            (
                s.termios.canon(),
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
                // Without waiting: what there is.
                let some = !s.ready.is_empty();
                let enough = s.ready.len() >= want || some && (vmin == 0 || nonblock);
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
                        self.master_head.wake(POLL_WRITE);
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
        use core::sync::atomic::Ordering::{Relaxed, SeqCst};
        let take = || {
            self.writing
                .compare_exchange(false, true, SeqCst, Relaxed)
                .ok()
                .map(|_| ())
        };
        if take().is_none() {
            // Said first, so that the writer sees it, or it is done by now.
            self.write_wanted
                .store(true, core::sync::atomic::Ordering::SeqCst);
            if nonblock {
                take().ok_or(EAGAIN)?;
            } else if wait_event(&[&self.write_wq], None, true, take).is_err() {
                return Err(ERESTARTSYS);
            }
        }
        let r = self.write_locked(buf, nonblock);
        self.writing
            .store(false, core::sync::atomic::Ordering::SeqCst);
        self.write_wq.wake_all();
        if self
            .write_wanted
            .swap(false, core::sync::atomic::Ordering::SeqCst)
        {
            poll_wake(); // io_uring's
        }
        r
    }

    /// Room for pty output: none while it is stopped.
    fn output_room(&self, p: &Pty) -> usize {
        if self.stopped.load(Ordering::SeqCst) {
            return 0;
        }
        PTY_CAP.saturating_sub(p.out.lock().len())
    }

    /// Apply new settings (Linux tty_set_termios); `flush` drops the input.
    fn set_termios(&self, mut new: Termios, flush: bool) {
        new.set_speeds();
        let mut s = self.st.lock();
        let old = s.termios;
        if flush {
            self.flush_input(&mut s);
        }
        new.keep_locked(&old, &s.locks);
        if self.pty.is_some() {
            new.cflag = new.cflag & !(CS8 | PARENB) | CS8 | CREAD;
        }
        s.termios = new;
        // Leaving canonical mode: pending partial line becomes readable.
        if old.canon() && !new.canon() {
            let l = core::mem::take(&mut s.line);
            s.ready.extend(l);
        }
        drop(s);
        match (old.std_flow(), new.std_flow()) {
            (true, false) => self.packet_status(PKT_DOSTOP, PKT_NOSTOP),
            (false, true) => self.packet_status(PKT_NOSTOP, PKT_DOSTOP),
            _ => {}
        }
        if (old.lflag | new.lflag) & EXTPROC != 0 {
            self.packet_status(0, PKT_IOCTL);
        }
        if old.iflag & IXON != 0 && new.iflag & IXON == 0 {
            self.start();
            self.out_held();
        }
        self.head.tell(0);
        self.rouse();
    }

    fn flush_input(&self, s: &mut State) {
        s.ready.clear();
        s.line.clear();
        s.eof_pending = 0;
        self.packet_status(0, PKT_FLUSHREAD);
    }

    /// The device number of the tty side.
    fn rdev(&self) -> u32 {
        match &self.pty {
            Some(p) => crate::pty::slave_rdev(p.index) as u32,
            None if self.vt != 0 => 0x400 | self.vt as u32,
            None => 0x440,
        }
    }

    /// TIOCEXCL: another open needs CAP_SYS_ADMIN.
    pub fn check_excl(&self) -> KResult<()> {
        if self.excl[0].load(Ordering::SeqCst)
            && !crate::task::cred::capable(crate::task::cred::CAP_SYS_ADMIN)
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    fn write_locked(&self, buf: &[u8], nonblock: bool) -> KResult<usize> {
        let Some(p) = &self.pty else {
            if self.stopped.load(Ordering::SeqCst) {
                if nonblock {
                    return Err(EAGAIN);
                }
                let r = wait_event(&[&self.wq], None, true, || {
                    (!self.stopped.load(Ordering::SeqCst)).then_some(())
                });
                if r.is_err() {
                    return Err(ERESTARTSYS);
                }
            }
            let t = self.st.lock().termios;
            self.out_post(&t, buf);
            return Ok(buf.len());
        };
        let mut done = 0;
        while done < buf.len() {
            if self.hung_up() {
                return if done > 0 { Ok(done) } else { Err(EIO) };
            }
            let room = self.output_room(p);
            if room == 0 {
                if nonblock {
                    return if done > 0 { Ok(done) } else { Err(EAGAIN) };
                }
                let r = wait_event(&[&self.wq], None, true, || {
                    (self.output_room(p) > 0 || self.hung_up()).then_some(())
                });
                if r.is_err() {
                    return if done > 0 { Ok(done) } else { Err(ERESTARTSYS) };
                }
                continue;
            }
            let n = room.min(buf.len() - done);
            let t = self.st.lock().termios;
            self.out_post(&t, &buf[done..done + n]);
            done += n;
            self.wq.wake_all();
            self.master_head.wake(POLL_READ);
        }
        Ok(done)
    }

    /// `master`: called on a pty's master. As on Linux most commands act on
    /// the slave then; exclusive mode, flow control and flushing do not.
    pub fn ioctl(&self, cmd: u32, arg: u64, master: bool) -> KResult<u64> {
        let p = current().process.clone();
        match cmd {
            0x5401 | 0x802c542a => {
                let t = self.st.lock().termios;
                uaccess::write_bytes(arg, &t.to_bytes(cmd != 0x5401))?;
                Ok(0)
            }
            0x5402..=0x5404 | 0x402c542b..=0x402c542d => {
                let v2 = cmd > 0x5404;
                self.ctl_check()?;
                let mut b = [0u8; 44];
                uaccess::read_bytes(arg, &mut b[..if v2 { 44 } else { 36 }])?;
                let t = self.st.lock().termios.with_bytes(&b, v2);
                self.set_termios(t, cmd == 0x5404 || cmd == 0x402c542d);
                Ok(0)
            }
            // TCGETA
            0x5405 => {
                let t = self.st.lock().termios;
                uaccess::write_bytes(arg, &t.to_termio())?;
                Ok(0)
            }
            // TCSETA, TCSETAW, TCSETAF
            0x5406..=0x5408 => {
                self.ctl_check()?;
                let mut b = [0u8; 17];
                uaccess::read_bytes(arg, &mut b)?;
                let t = self.st.lock().termios.with_termio(&b);
                self.set_termios(t, cmd == 0x5408);
                Ok(0)
            }
            // TIOCGLCKTRMIOS, TIOCSLCKTRMIOS
            0x5456 => {
                let t = self.st.lock().locks;
                uaccess::write_bytes(arg, &t.to_bytes(false))?;
                Ok(0)
            }
            0x5457 => {
                if !crate::task::cred::capable(crate::task::cred::CAP_SYS_ADMIN) {
                    return Err(EPERM);
                }
                let mut b = [0u8; 36];
                uaccess::read_bytes(arg, &mut b)?;
                self.st.lock().locks = Termios::ZERO.with_bytes(&b, false);
                Ok(0)
            }
            // TIOCEXCL, TIOCNXCL, TIOCGEXCL
            0x540c | 0x540d => {
                self.excl[master as usize].store(cmd == 0x540c, Ordering::SeqCst);
                Ok(0)
            }
            0x8004_5440 => {
                let v = self.excl[master as usize].load(Ordering::SeqCst);
                uaccess::write::<i32>(arg, v as i32)?;
                Ok(0)
            }
            // TIOCGETD, TIOCSETD: only N_TTY.
            0x5424 => {
                uaccess::write::<i32>(arg, 0)?;
                Ok(0)
            }
            0x5423 => match uaccess::read::<i32>(arg)? {
                0 => Ok(0),
                _ => Err(EINVAL),
            },
            // TIOCGDEV
            0x8004_5432 => {
                uaccess::write::<u32>(arg, self.rdev())?;
                Ok(0)
            }
            // TIOCGSOFTCAR, TIOCSSOFTCAR
            0x5419 => {
                let t = self.st.lock().termios;
                uaccess::write::<i32>(arg, (t.cflag & CLOCAL != 0) as i32)?;
                Ok(0)
            }
            0x541a => {
                let on: i32 = uaccess::read(arg)?;
                let mut t = self.st.lock().termios;
                t.cflag = t.cflag & !CLOCAL | if on != 0 { CLOCAL } else { 0 };
                self.set_termios(t, false);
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
                uaccess::write::<[u16; 4]>(arg, [s.rows, s.cols, s.pixels[0], s.pixels[1]])?;
                Ok(0)
            }
            0x5414 => {
                self.set_winsize(uaccess::read(arg)?);
                Ok(0)
            }
            0x540f => {
                let s = self.st.lock();
                if !master && (s.session == 0 || s.session != p.sid()) {
                    return Err(ENOTTY);
                }
                // Process group and session ids in the caller's PID namespace.
                uaccess::write::<i32>(arg, crate::pidns::vnr(s.pgrp) as i32)?;
                Ok(0)
            }
            0x5410 => {
                self.ctl_check()?;
                let pg: i32 = uaccess::read(arg)?;
                if pg < 0 {
                    return Err(EINVAL);
                }
                let s = self.st.lock().session;
                if s == 0 || s != p.sid() {
                    return Err(ENOTTY);
                }
                let pg = crate::pidns::global_id(pg as u32);
                let all = crate::task::all_processes();
                let mut group = all.iter().filter(|q| pg != 0 && q.pgid() == pg).peekable();
                if group.peek().is_none() {
                    return Err(ESRCH);
                }
                if !group.any(|q| q.sid() == s) {
                    return Err(EPERM);
                }
                self.st.lock().pgrp = pg;
                Ok(0)
            }
            0x5429 => {
                let s = self.st.lock().session;
                if s == 0 || !master && s != p.sid() {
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
                if master || s.session == 0 || s.session != p.sid() {
                    return Err(ENOTTY);
                }
                if p.sid() == p.pid {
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
            // TCFLSH: input, output, both.
            0x540b => {
                // A master is nobody's controlling terminal.
                if !master {
                    self.ctl_check()?;
                }
                if arg > 2 {
                    return Err(EINVAL);
                }
                let out = |p: &Pty| p.out.lock().clear();
                match &self.pty {
                    // The master's input is the slave's output.
                    Some(p) if master => {
                        if arg != 1 {
                            out(p);
                        }
                    }
                    pty => {
                        if arg != 1 {
                            self.flush_input(&mut self.st.lock());
                        }
                        if let (Some(p), 1 | 2) = (pty, arg) {
                            out(p);
                            self.packet_status(0, PKT_FLUSHWRITE);
                        }
                    }
                }
                // The end that wrote it has room.
                match (arg, master) {
                    (1, _) => {}
                    (_, true) => self.head.tell(POLL_WRITE),
                    (_, false) => self.master_head.tell(POLL_WRITE),
                }
                self.rouse();
                Ok(0)
            }
            // TCXONC: stop and restart output, send ^S or ^Q.
            0x540a => {
                // A master is nobody's controlling terminal.
                if !master {
                    self.ctl_check()?;
                }
                if arg > 3 {
                    return Err(EINVAL);
                }
                match &self.pty {
                    Some(p) if master => match arg {
                        0 | 1 => {
                            p.master_stopped.store(arg == 0, Ordering::SeqCst);
                            if arg == 1 {
                                self.master_head.tell(POLL_WRITE);
                            }
                        }
                        // The master's own characters are the default ones.
                        _ => self.input(if arg == 2 { 0x13 } else { 0x11 }),
                    },
                    _ => match arg {
                        0 => {
                            self.tco_stopped.store(true, Ordering::SeqCst);
                            self.stop();
                        }
                        1 => {
                            if self.tco_stopped.swap(false, Ordering::SeqCst) {
                                self.start();
                            }
                        }
                        _ => {
                            let c =
                                self.st.lock().termios.cc[if arg == 2 { VSTOP } else { VSTART }];
                            if c != 0 {
                                self.out_now(&[c]);
                            }
                        }
                    },
                }
                self.rouse();
                Ok(0)
            }
            0x5409 | 0x5425 | 0x5427 | 0x5428 => Ok(0), // TCSBRK, TCSBRKP, TIOCSBRK, TIOCCBRK
            0x5415..=0x5418 if self.pty.is_none() && self.vt == 0 => {
                // modem control
                if cmd == 0x5415 {
                    uaccess::write::<i32>(arg, 0x002 | 0x004 | 0x020 | 0x100)?;
                }
                Ok(0)
            }
            // TIOCVHANGUP
            0x5437 => {
                if !crate::task::cred::capable(crate::task::cred::CAP_SYS_ADMIN) {
                    return Err(EPERM);
                }
                self.hangup();
                Ok(0)
            }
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
        } else {
            tty.get().opens.fetch_add(1, Ordering::SeqCst);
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
            t.wake();
        } else {
            // The last close ends exclusive mode, flow control and locks:
            // Linux frees the tty.
            let t = self.tty.get();
            if t.opens.fetch_sub(1, Ordering::SeqCst) == 1 {
                t.excl[0].store(false, Ordering::SeqCst);
                t.st.lock().locks = Termios::ZERO;
                t.tco_stopped.store(false, Ordering::SeqCst);
                t.stopped.store(false, Ordering::SeqCst);
                t.held.lock().clear();
                t.wake();
            }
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
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.tty.get().head)
    }
    fn poll(&self) -> u16 {
        let t = self.tty.get();
        let mut m = 0;
        if t.readable() {
            m |= POLL_READ;
        }
        match &t.pty {
            None if t.stopped.load(Ordering::SeqCst) => {}
            None => m |= POLL_WRITE,
            Some(p) => {
                if t.hung_up() {
                    // hung_up_tty_poll
                    return POLL_READ | POLL_WRITE | POLLERR | POLLHUP;
                } else if t.output_room(p) > 0 {
                    m |= POLL_WRITE;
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
            _ => t.ioctl(cmd, arg, false),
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
            t.get().check_excl()?;
            Ok(TtyNode::new(t, inode))
        }
        // /dev/console and /dev/tty0 never become a controlling terminal
        // on open (Linux tty_open's noctty); TIOCSCTTY still works on them.
        0x501 if crate::vt::CONSOLE_VT.load(Ordering::Relaxed) != 0 => {
            let n = crate::vt::CONSOLE_VT.load(Ordering::Relaxed);
            VTS[n - 1].check_excl()?;
            Ok(TtyNode::new(TtyRef::Vt(n), inode))
        }
        0x501 => {
            CONSOLE.check_excl()?;
            Ok(TtyNode::new(TtyRef::Console, inode))
        }
        0x440 => {
            CONSOLE.check_excl()?;
            CONSOLE.acquire_on_open(flags);
            Ok(TtyNode::new(TtyRef::Console, inode))
        }
        0x400..=0x406 => {
            let n = match (rdev & 0xff) as usize {
                0 => {
                    let n = crate::vt::active();
                    VTS[n - 1].check_excl()?;
                    n
                }
                n => {
                    VTS[n - 1].check_excl()?;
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
    t.check_excl()?;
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
