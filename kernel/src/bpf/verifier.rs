//! The eBPF verifier, after kernel/bpf/verifier.c: instruction checks,
//! control flow (no unreachable code; loops must terminate), and a path
//! walk tracking register types, scalar bounds and the stack, so the
//! interpreter can run the program without further checks. Programs are
//! verified as privileged (CAP_BPF): pointer leaks and uninitialized
//! stack reads are allowed, as on Linux for root.
use super::insn::*;
use super::map::{self, Map};
use crate::errno::*;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

pub const MAX_STACK: i64 = 512;
const MAX_FRAMES: usize = 8;
const COMPLEXITY: u64 = 1_000_000;
/// States kept for pruning and loop detection.
const MAX_STATES: usize = 32 * 1024;
/// sizeof(struct __sk_buff).
pub const SKB_CTX_SIZE: i64 = 192;

/// What a program may use: its type's context and helpers.
pub struct Env<'a> {
    pub insns: &'a [Insn],
    /// The map each LD_IMM64 refers to (by instruction index).
    pub ld_maps: &'a BTreeMap<usize, usize>,
    pub maps: &'a [Arc<Map>],
    pub gpl: bool,
}

/// The outcome: insns processed, the log, the deepest stack.
pub struct Verdict {
    pub processed: u64,
    pub log: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Rng {
    pub umin: u64,
    pub umax: u64,
    pub smin: i64,
    pub smax: i64,
}

impl Rng {
    pub const FULL: Rng = Rng {
        umin: 0,
        umax: u64::MAX,
        smin: i64::MIN,
        smax: i64::MAX,
    };
    pub fn exact(v: u64) -> Rng {
        Rng {
            umin: v,
            umax: v,
            smin: v as i64,
            smax: v as i64,
        }
    }
    pub fn unsigned(lo: u64, hi: u64) -> Rng {
        Rng {
            umin: lo,
            umax: hi,
            smin: i64::MIN,
            smax: i64::MAX,
        }
        .sync()
    }
    fn signed(lo: i64, hi: i64) -> Rng {
        Rng {
            umin: 0,
            umax: u64::MAX,
            smin: lo,
            smax: hi,
        }
        .sync()
    }
    pub fn is_exact(&self) -> Option<u64> {
        (self.umin == self.umax).then_some(self.umin)
    }
    /// Bring the signed and unsigned bounds into agreement.
    fn sync(mut self) -> Rng {
        // Unsigned range within one sign half: tighten signed.
        if (self.umin as i64) <= (self.umax as i64) {
            self.smin = self.smin.max(self.umin as i64);
            self.smax = self.smax.min(self.umax as i64);
        }
        // Signed range within one sign half: tighten unsigned.
        if (self.smin as u64) <= (self.smax as u64) {
            self.umin = self.umin.max(self.smin as u64);
            self.umax = self.umax.min(self.smax as u64);
        }
        if self.umin > self.umax || self.smin > self.smax {
            // Contradiction: an impossible path; keep something sound.
            return Rng::exact(self.umin);
        }
        self
    }
    fn bits(n: u32) -> Rng {
        if n >= 64 {
            Rng::FULL
        } else {
            Rng::unsigned(0, (1u64 << n) - 1)
        }
    }
    fn fits32(&self) -> bool {
        self.umax <= u32::MAX as u64
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Reg {
    NotInit,
    Scalar(Rng),
    /// The context, `off` bytes in (only 0 may be dereferenced).
    Ctx {
        off: i64,
    },
    /// Frame `frame`'s stack at `off` (negative) plus `var`.
    Stack {
        frame: u8,
        off: i64,
        var: Rng,
    },
    MapPtr {
        m: u16,
    },
    MapVal {
        m: u16,
        off: i64,
        var: Rng,
    },
    MapValOrNull {
        m: u16,
        id: u32,
    },
}

impl Reg {
    fn unknown() -> Reg {
        Reg::Scalar(Rng::FULL)
    }
    fn name(&self) -> &'static str {
        match self {
            Reg::NotInit => "?",
            Reg::Scalar(_) => "scalar",
            Reg::Ctx { .. } => "ctx",
            Reg::Stack { .. } => "fp",
            Reg::MapPtr { .. } => "map_ptr",
            Reg::MapVal { .. } => "map_value",
            Reg::MapValOrNull { .. } => "map_value_or_null",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Byte {
    Invalid,
    Misc,
    Zero,
    /// Part of a spilled register (its slot is in `spills`).
    Spill,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Frame {
    regs: [Reg; 11],
    /// Bytes below the frame pointer: [0] is fp-512.
    stack: [Byte; MAX_STACK as usize],
    /// Spilled registers by 8-byte slot (index of fp-8*(i+1)), with the
    /// spill's size (it covers the slot's lowest bytes).
    spills: BTreeMap<u8, (Reg, u8)>,
    /// Where the call came from (the caller's CALL insn).
    callsite: usize,
    depth: i64,
}

impl Frame {
    fn new(callsite: usize, frame: u8) -> Frame {
        let mut regs = [Reg::NotInit; 11];
        regs[10] = Reg::Stack {
            frame,
            off: 0,
            var: Rng::exact(0),
        };
        Frame {
            regs,
            stack: [Byte::Invalid; MAX_STACK as usize],
            spills: BTreeMap::new(),
            callsite,
            depth: 0,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct State {
    pc: usize,
    frames: Vec<Frame>,
}

impl State {
    fn cur(&mut self) -> &mut Frame {
        self.frames.last_mut().unwrap()
    }
    fn reg(&self, r: u8) -> Reg {
        self.frames.last().unwrap().regs[r as usize]
    }
    fn set(&mut self, r: u8, v: Reg) {
        self.cur().regs[r as usize] = v;
    }
    fn digest(&self) -> u64 {
        use core::hash::Hasher;
        let mut h = Fnv(0xcbf29ce484222325);
        core::hash::Hash::hash(self, &mut h);
        h.finish()
    }
}

struct Fnv(u64);
impl core::hash::Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        for &x in b {
            self.0 = (self.0 ^ x as u64).wrapping_mul(0x100000001b3);
        }
    }
}

/// A checkpoint: done once every path through it is.
struct Node {
    hash: u64,
    state: State,
    parent: Option<usize>,
    branches: u32,
    done: bool,
}

struct Err2(Errno, String);
type VResult<T> = Result<T, Err2>;

fn fail<T>(e: Errno, msg: String) -> VResult<T> {
    Err(Err2(e, msg))
}

struct V<'a> {
    env: &'a Env<'a>,
    prune: Vec<bool>,
    subprog_of: Vec<usize>,
    /// Registers each insn may read before writing (by bit).
    live_in: Vec<u16>,
    nodes: Vec<Node>,
    exact: BTreeMap<(usize, u64), Vec<usize>>,
    /// Finished checkpoints by insn (the latest few), for subsumption.
    done_at: BTreeMap<usize, Vec<usize>>,
    next_id: u32,
    processed: u64,
}

pub fn verify(env: &Env) -> Result<Verdict, (Errno, String)> {
    let mut v = V {
        env,
        prune: vec![false; env.insns.len()],
        subprog_of: vec![0; env.insns.len()],
        live_in: vec![0; env.insns.len()],
        nodes: Vec::new(),
        exact: BTreeMap::new(),
        done_at: BTreeMap::new(),
        next_id: 1,
        processed: 0,
    };
    let r = v.check_static().and_then(|_| v.walk());
    let summary = format!(
        "processed {} insns (limit {}) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n",
        v.processed, COMPLEXITY
    );
    match r {
        Ok(()) => Ok(Verdict {
            processed: v.processed,
            log: summary,
        }),
        Err(Err2(e, msg)) => Err((e, format!("{}\n{}", msg, summary))),
    }
}

fn valid_opcode(i: &Insn) -> bool {
    let c = i.code;
    match c & 7 {
        CLASS_ALU | CLASS_ALU64 => {
            let op = c & 0xf0;
            match op {
                OP_NEG => c & SRC_X == 0,
                OP_END => c & 7 == CLASS_ALU || c & SRC_X == 0,
                0xe0 | 0xf0 => false,
                _ => true,
            }
        }
        CLASS_JMP | CLASS_JMP32 => {
            let op = c & 0xf0;
            match op {
                OP_JA => c & SRC_X == 0,
                OP_CALL | OP_EXIT => c & 7 == CLASS_JMP && c & SRC_X == 0,
                0xe0 | 0xf0 => false,
                _ => true,
            }
        }
        CLASS_LDX => {
            matches!(c & 0xe0, MODE_MEM) || (c & 0xe0 == MODE_MEMSX && c & 0x18 != SIZE_DW)
        }
        CLASS_ST => c & 0xe0 == MODE_MEM,
        CLASS_STX => {
            c & 0xe0 == MODE_MEM
                || (c & 0xe0 == MODE_ATOMIC && matches!(c & 0x18, SIZE_W | SIZE_DW))
        }
        _ => {
            // BPF_LD: IMM DW, ABS/IND B/H/W.
            match c & 0xe0 {
                MODE_IMM => c & 0x18 == SIZE_DW,
                MODE_ABS | MODE_IND => c & 0x18 != SIZE_DW,
                _ => false,
            }
        }
    }
}

fn jump_target(i: &Insn, pc: usize) -> i64 {
    if i.code == CLASS_JMP32 | OP_JA {
        pc as i64 + i.imm as i64 + 1
    } else {
        pc as i64 + i.off as i64 + 1
    }
}

impl<'a> V<'a> {
    fn insn(&self, pc: usize) -> &Insn {
        &self.env.insns[pc]
    }

    /// Opcodes, LD_IMM64 pairs, subprograms, jump ranges, the CFG.
    fn check_static(&mut self) -> VResult<()> {
        let n = self.env.insns.len();
        let mut second = vec![false; n];
        let mut pc = 0;
        while pc < n {
            let i = self.insn(pc);
            if !valid_opcode(i) {
                return fail(EINVAL, format!("unknown opcode {:02x}", i.code));
            }
            if i.code == LD_IMM64 {
                let ok = pc + 1 < n && {
                    let j = self.insn(pc + 1);
                    j.code == 0 && j.dst == 0 && j.src == 0 && j.off == 0
                };
                if !ok || i.off != 0 {
                    return fail(EINVAL, "invalid bpf_ld_imm64 insn".into());
                }
                second[pc + 1] = true;
                pc += 2;
                continue;
            }
            pc += 1;
        }
        // Subprograms: entry points of pseudo calls.
        let mut starts = vec![0usize];
        for (pc, i) in self.env.insns.iter().enumerate() {
            if second[pc] {
                continue;
            }
            if i.code == CLASS_JMP | OP_CALL && i.src == PSEUDO_CALL {
                let t = pc as i64 + i.imm as i64 + 1;
                if t < 0 || t >= n as i64 {
                    return fail(EINVAL, format!("function offset {} out of range", i.imm));
                }
                starts.push(t as usize);
            }
        }
        starts.sort_unstable();
        starts.dedup();
        for (k, &s) in starts.iter().enumerate() {
            let end = starts.get(k + 1).copied().unwrap_or(n);
            for pc in s..end {
                self.subprog_of[pc] = s;
            }
            self.prune[s] = true;
            // The last insn must leave: exit or an unconditional jump.
            let last = self.insn(end - 1);
            if second[end - 1]
                || !(last.code == CLASS_JMP | OP_EXIT
                    || last.code == CLASS_JMP | OP_JA
                    || last.code == CLASS_JMP32 | OP_JA)
            {
                return fail(EINVAL, "last insn is not an exit or jmp".into());
            }
        }
        for pc in 0..n {
            if second[pc] {
                continue;
            }
            let i = *self.insn(pc);
            let cls = i.code & 7;
            if (cls == CLASS_JMP || cls == CLASS_JMP32)
                && !matches!(i.code & 0xf0, OP_CALL | OP_EXIT)
            {
                let t = jump_target(&i, pc);
                if t < 0 || t >= n as i64 {
                    return fail(
                        EINVAL,
                        format!("jump out of range from insn {} to {}", pc, t),
                    );
                }
                let t = t as usize;
                if second[t] {
                    return fail(
                        EINVAL,
                        format!("jump into the middle of ldimm64 insn {}", t),
                    );
                }
                if self.subprog_of[t] != self.subprog_of[pc] {
                    return fail(
                        EINVAL,
                        format!("jump out of range from insn {} to {}", pc, t),
                    );
                }
                self.prune[t] = true;
                if i.code & 0xf0 != OP_JA && pc + 1 < n {
                    self.prune[pc + 1] = true;
                }
            }
            if i.code == CLASS_JMP | OP_CALL && pc + 1 < n {
                self.prune[pc + 1] = true;
            }
        }
        // Reachability from the entry, following calls into subprograms.
        let mut seen = vec![false; n];
        let mut work = vec![0usize];
        while let Some(pc) = work.pop() {
            if pc >= n || seen[pc] {
                continue;
            }
            seen[pc] = true;
            let i = *self.insn(pc);
            let cls = i.code & 7;
            if i.code == LD_IMM64 {
                seen[pc + 1] = true;
                work.push(pc + 2);
                continue;
            }
            if cls == CLASS_JMP || cls == CLASS_JMP32 {
                match i.code & 0xf0 {
                    OP_EXIT => {}
                    OP_CALL => {
                        if i.src == PSEUDO_CALL {
                            work.push((pc as i64 + i.imm as i64 + 1) as usize);
                        }
                        work.push(pc + 1);
                    }
                    OP_JA => work.push(jump_target(&i, pc) as usize),
                    _ => {
                        work.push(pc + 1);
                        work.push(jump_target(&i, pc) as usize);
                    }
                }
            } else {
                work.push(pc + 1);
            }
        }
        if let Some(pc) = (0..n).find(|&p| !seen[p]) {
            return fail(EINVAL, format!("unreachable insn {}", pc));
        }
        // Liveness: registers read before being written, from each insn.
        loop {
            let mut changed = false;
            for pc in (0..n).rev() {
                if second[pc] {
                    continue;
                }
                let i = *self.insn(pc);
                let cls = i.code & 7;
                let next = if i.code == LD_IMM64 { pc + 2 } else { pc + 1 };
                let at = |p: usize| self.live_in.get(p).copied().unwrap_or(0);
                let out = if cls == CLASS_JMP || cls == CLASS_JMP32 {
                    match i.code & 0xf0 {
                        OP_EXIT => 0,
                        OP_CALL => at(next),
                        OP_JA => at(jump_target(&i, pc) as usize),
                        _ => at(next) | at(jump_target(&i, pc) as usize),
                    }
                } else {
                    at(next)
                };
                let (u, d) = use_def(&i);
                let v = u | (out & !d);
                if v != self.live_in[pc] {
                    self.live_in[pc] = v;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        Ok(())
    }

    fn walk(&mut self) -> VResult<()> {
        let mut first = State {
            pc: 0,
            frames: vec![Frame::new(usize::MAX, 0)],
        };
        first.set(1, Reg::Ctx { off: 0 });
        let mut stack: Vec<(State, Option<usize>)> = vec![(first, None)];
        while let Some((mut st, mut last)) = stack.pop() {
            loop {
                if self.prune[st.pc] {
                    match self.checkpoint(&st, last)? {
                        None => {
                            self.path_done(last);
                            break;
                        }
                        Some(n) => last = n,
                    }
                }
                self.processed += 1;
                if self.processed > COMPLEXITY {
                    return fail(
                        E2BIG,
                        format!(
                            "BPF program is too large. Processed {} insn",
                            self.processed
                        ),
                    );
                }
                match self.step(&mut st)? {
                    Step::Next => {}
                    Step::Exit => {
                        self.path_done(last);
                        break;
                    }
                    Step::Fork(other) => {
                        if let Some(n) = last {
                            self.nodes[n].branches += 1;
                        }
                        stack.push((other, last));
                    }
                }
            }
        }
        Ok(())
    }

    /// The state with dead registers cleared (they can't affect what
    /// follows).
    fn normalize(&self, st: &State) -> State {
        let mut n = st.clone();
        let k = n.frames.len();
        for (fi, f) in n.frames.iter_mut().enumerate() {
            let live = if fi + 1 == k {
                self.live_in[st.pc]
            } else {
                // A caller: what's live after the call returns (r0 is
                // set then; r1-r5 are clobbered).
                let c = st.frames[fi + 1].callsite;
                self.live_in.get(c + 1).copied().unwrap_or(0) & 0x3c0
            };
            for r in 0..10 {
                if live & (1 << r) == 0 {
                    f.regs[r] = Reg::NotInit;
                }
            }
        }
        n
    }

    /// At a prune point: a state within a finished one prunes the path;
    /// an equal state still being explored is a loop that never ends.
    fn checkpoint(&mut self, st: &State, last: Option<usize>) -> VResult<Option<Option<usize>>> {
        let ns = self.normalize(st);
        let h = ns.digest();
        if let Some(v) = self.exact.get(&(st.pc, h)) {
            for &i in v {
                if self.nodes[i].state == ns {
                    if self.nodes[i].done {
                        return Ok(None);
                    }
                    return fail(EINVAL, format!("infinite loop detected at insn {}", st.pc));
                }
            }
        }
        if let Some(v) = self.done_at.get(&st.pc)
            && v.iter().any(|&i| within(&ns, &self.nodes[i].state))
        {
            return Ok(None);
        }
        if self.nodes.len() >= MAX_STATES {
            return Ok(Some(last));
        }
        let idx = self.nodes.len();
        self.nodes.push(Node {
            hash: h,
            state: ns,
            parent: last,
            branches: 1,
            done: false,
        });
        self.exact.entry((st.pc, h)).or_default().push(idx);
        Ok(Some(Some(idx)))
    }

    fn path_done(&mut self, mut last: Option<usize>) {
        while let Some(i) = last {
            let n = &mut self.nodes[i];
            n.branches -= 1;
            if n.branches > 0 {
                return;
            }
            n.done = true;
            let pc = n.state.pc;
            let _ = n.hash;
            last = n.parent;
            let v = self.done_at.entry(pc).or_default();
            if v.len() >= 32 {
                v.remove(0);
            }
            v.push(i);
        }
    }

    fn read(&self, st: &State, r: u8) -> VResult<Reg> {
        if r > 10 {
            return fail(EINVAL, format!("R{} is invalid", r));
        }
        let v = st.reg(r);
        if v == Reg::NotInit {
            return fail(EACCES, format!("R{} !read_ok", r));
        }
        Ok(v)
    }

    fn dst(&self, r: u8) -> VResult<()> {
        if r > 10 {
            return fail(EINVAL, format!("R{} is invalid", r));
        }
        if r == 10 {
            return fail(EACCES, "frame pointer is read only".into());
        }
        Ok(())
    }

    fn step(&mut self, st: &mut State) -> VResult<Step> {
        let pc = st.pc;
        let i = *self.insn(pc);
        match i.code & 7 {
            CLASS_ALU | CLASS_ALU64 => {
                self.alu(st, &i)?;
                st.pc += 1;
                Ok(Step::Next)
            }
            CLASS_LDX => {
                if i.imm != 0 {
                    return fail(EINVAL, "BPF_LDX uses reserved fields".into());
                }
                let p = self.read(st, i.src)?;
                self.dst(i.dst)?;
                let size = size_of(i.code);
                let v = self.mem(st, p, i.off as i64, size, Access::Read)?;
                let v = if i.code & 0xe0 == MODE_MEMSX {
                    match v {
                        Reg::Scalar(r) => Reg::Scalar(sext_rng(r, size)),
                        _ => Reg::unknown(),
                    }
                } else {
                    v
                };
                st.set(i.dst, v);
                st.pc += 1;
                Ok(Step::Next)
            }
            CLASS_ST => {
                if i.src != 0 {
                    return fail(EINVAL, "BPF_ST uses reserved fields".into());
                }
                let p = self.read(st, i.dst)?;
                let size = size_of(i.code);
                let val = Reg::Scalar(trunc(Rng::exact(i.imm as i64 as u64), size));
                self.mem(st, p, i.off as i64, size, Access::Write(val))?;
                st.pc += 1;
                Ok(Step::Next)
            }
            CLASS_STX => {
                if i.code & 0xe0 == MODE_ATOMIC {
                    self.atomic(st, &i)?;
                } else {
                    if i.imm != 0 {
                        return fail(EINVAL, "BPF_STX uses reserved fields".into());
                    }
                    let v = self.read(st, i.src)?;
                    let p = self.read(st, i.dst)?;
                    self.mem(st, p, i.off as i64, size_of(i.code), Access::Write(v))?;
                }
                st.pc += 1;
                Ok(Step::Next)
            }
            CLASS_LD => {
                if i.code == LD_IMM64 {
                    self.dst(i.dst)?;
                    let v = match i.src {
                        0 => {
                            let hi = self.insn(pc + 1).imm as u32 as u64;
                            Reg::Scalar(Rng::exact((hi << 32) | i.imm as u32 as u64))
                        }
                        PSEUDO_MAP_FD => Reg::MapPtr {
                            m: self.env.ld_maps[&pc] as u16,
                        },
                        _ => Reg::MapVal {
                            m: self.env.ld_maps[&pc] as u16,
                            off: self.insn(pc + 1).imm as u32 as i64,
                            var: Rng::exact(0),
                        },
                    };
                    st.set(i.dst, v);
                    st.pc += 2;
                    return Ok(Step::Next);
                }
                self.ld_abs(st, &i)?;
                st.pc += 1;
                Ok(Step::Next)
            }
            _ => self.jmp(st, &i),
        }
    }

    fn ld_abs(&mut self, st: &mut State, i: &Insn) -> VResult<()> {
        let ind = i.code & 0xe0 == MODE_IND;
        if i.dst != 0 || i.off != 0 || (!ind && i.src != 0) {
            return fail(EINVAL, "BPF_LD_[ABS|IND] uses reserved fields".into());
        }
        if st.frames.len() > 1 {
            return fail(
                EINVAL,
                "BPF_LD_[ABS|IND] instructions cannot be mixed with bpf-to-bpf calls".into(),
            );
        }
        match self.read(st, 6)? {
            Reg::Ctx { .. } => {}
            _ => return fail(EINVAL, "at least one arg reg should be ctx".into()),
        }
        if ind {
            self.read(st, i.src)?;
        }
        for r in 1..=5 {
            st.set(r, Reg::NotInit);
        }
        let bits = match i.code & 0x18 {
            SIZE_B => 8,
            SIZE_H => 16,
            _ => 32,
        };
        st.set(0, Reg::Scalar(Rng::bits(bits)));
        Ok(())
    }

    fn alu(&mut self, st: &mut State, i: &Insn) -> VResult<()> {
        let is64 = i.code & 7 == CLASS_ALU64;
        let op = i.code & 0xf0;
        let x = i.code & SRC_X != 0;
        // Reserved fields.
        match op {
            OP_END => {
                if i.src != 0 || i.off != 0 || !matches!(i.imm, 16 | 32 | 64) {
                    return fail(EINVAL, "BPF_END uses reserved fields".into());
                }
            }
            OP_NEG => {
                if i.src != 0 || i.off != 0 || i.imm != 0 {
                    return fail(EINVAL, "BPF_NEG uses reserved fields".into());
                }
            }
            _ => {
                let off_ok = match op {
                    OP_DIV | OP_MOD => i.off == 0 || i.off == 1,
                    OP_MOV => {
                        i.off == 0 || (x && (matches!(i.off, 8 | 16) || (is64 && i.off == 32)))
                    }
                    _ => i.off == 0,
                };
                if (x && i.imm != 0) || (!x && i.src != 0) || !off_ok {
                    return fail(EINVAL, "BPF_ALU uses reserved fields".into());
                }
            }
        }
        if matches!(op, OP_END | OP_NEG) {
            let d = self.read(st, i.dst)?;
            self.dst(i.dst)?;
            let Reg::Scalar(r) = d else {
                return fail(EACCES, format!("R{} pointer arithmetic prohibited", i.dst));
            };
            let v = match r.is_exact() {
                Some(c) if op == OP_END => Rng::exact(super::interp::end(i.code, c, i.imm)),
                Some(c) => Rng::exact(super::interp::alu(OP_NEG, c, 0, is64, false, 0)),
                None if op == OP_END && i.imm < 64 => Rng::bits(i.imm as u32),
                None if !is64 => Rng::bits(32),
                None => Rng::FULL,
            };
            st.set(i.dst, Reg::Scalar(v));
            return Ok(());
        }
        if !x && matches!(op, OP_DIV | OP_MOD) && i.imm == 0 {
            return fail(EINVAL, "div by zero".into());
        }
        if !x
            && matches!(op, OP_LSH | OP_RSH | OP_ARSH)
            && (i.imm as u32) >= if is64 { 64 } else { 32 }
        {
            return fail(EINVAL, format!("invalid shift {}", i.imm));
        }
        let src = if x {
            self.read(st, i.src)?
        } else {
            Reg::Scalar(Rng::exact(if is64 {
                i.imm as i64 as u64
            } else {
                i.imm as u32 as u64
            }))
        };
        if op == OP_MOV {
            self.dst(i.dst)?;
            let v = if i.off != 0 {
                match src {
                    Reg::Scalar(r) => {
                        let r = sext_rng(r, (i.off / 8) as usize);
                        Reg::Scalar(if is64 { r } else { zext32(r) })
                    }
                    _ => Reg::unknown(),
                }
            } else if is64 {
                src
            } else {
                match src {
                    Reg::Scalar(r) => Reg::Scalar(zext32(r)),
                    // A partial copy of a pointer (allowed when privileged).
                    _ => Reg::Scalar(Rng::bits(32)),
                }
            };
            st.set(i.dst, v);
            return Ok(());
        }
        let d = self.read(st, i.dst)?;
        self.dst(i.dst)?;
        let r = match (d, src) {
            (Reg::Scalar(a), Reg::Scalar(b)) => {
                Reg::Scalar(scalar_op(op, a, b, is64, i.off == 1, i.imm))
            }
            (Reg::Scalar(_), p) | (p, Reg::Scalar(_)) if !is64 => {
                return fail(
                    EACCES,
                    format!(
                        "R{} 32-bit pointer arithmetic prohibited",
                        if p == d { i.dst } else { i.src }
                    ),
                );
            }
            (p, Reg::Scalar(b)) if matches!(op, OP_ADD | OP_SUB) => {
                self.ptr_arith(p, b, op == OP_SUB, i.dst)?
            }
            (Reg::Scalar(a), p) if op == OP_ADD => self.ptr_arith(p, a, false, i.src)?,
            (p, q)
                if op == OP_SUB && core::mem::discriminant(&p) == core::mem::discriminant(&q) =>
            {
                // pointer - pointer of the same kind: a scalar.
                Reg::unknown()
            }
            (p, _) => {
                let what = match op {
                    OP_AND | OP_OR | OP_XOR => "bitwise operator",
                    _ => "pointer arithmetic with operator",
                };
                return fail(
                    EACCES,
                    format!("R{} {} on {} prohibited", i.dst, what, p.name()),
                );
            }
        };
        st.set(i.dst, r);
        Ok(())
    }

    fn ptr_arith(&self, p: Reg, b: Rng, sub: bool, r: u8) -> VResult<Reg> {
        // check_reg_sane_offset, for the pointers arithmetic is allowed on.
        const MAX_VAR_OFF: i64 = 1 << 29;
        if matches!(p, Reg::Ctx { .. } | Reg::Stack { .. } | Reg::MapVal { .. }) {
            if let Some(c) = b.is_exact() {
                let c = c as i64;
                if c >= MAX_VAR_OFF || c <= -MAX_VAR_OFF {
                    return fail(
                        EINVAL,
                        format!("math between {} pointer and {} is not allowed", p.name(), c),
                    );
                }
            } else if b.smin == i64::MIN {
                return fail(
                    EINVAL,
                    format!(
                        "math between {} pointer and register with unbounded min value is not allowed",
                        p.name()
                    ),
                );
            } else if b.smin >= MAX_VAR_OFF || b.smin <= -MAX_VAR_OFF {
                return fail(
                    EINVAL,
                    format!(
                        "value {} makes {} pointer be out of bounds",
                        b.smin,
                        p.name()
                    ),
                );
            }
        }
        let delta = |var: Rng| -> Rng {
            if sub {
                match b.is_exact() {
                    Some(c) => add_rng(var, Rng::exact((c as i64).wrapping_neg() as u64)),
                    None => Rng::FULL,
                }
            } else {
                add_rng(var, b)
            }
        };
        Ok(match p {
            Reg::Ctx { off } => match b.is_exact() {
                Some(c) => Reg::Ctx {
                    off: if sub { off - c as i64 } else { off + c as i64 },
                },
                None => return fail(EACCES, format!("R{} variable ctx access prohibited", r)),
            },
            Reg::Stack { frame, off, var } => Reg::Stack {
                frame,
                off,
                var: delta(var),
            },
            Reg::MapVal { m, off, var } => Reg::MapVal {
                m,
                off,
                var: delta(var),
            },
            Reg::MapValOrNull { .. } => {
                return fail(
                    EACCES,
                    format!(
                        "R{} pointer arithmetic on map_value_or_null prohibited, null-check it first",
                        r
                    ),
                );
            }
            _ => {
                return fail(
                    EACCES,
                    format!("R{} pointer arithmetic on {} prohibited", r, p.name()),
                );
            }
        })
    }

    fn atomic(&mut self, st: &mut State, i: &Insn) -> VResult<()> {
        let op = i.imm;
        if !matches!(
            op,
            0x00 | 0x01 | 0x40 | 0x41 | 0x50 | 0x51 | 0xa0 | 0xa1 | ATOMIC_XCHG | ATOMIC_CMPXCHG
        ) {
            return fail(
                EINVAL,
                format!("BPF_ATOMIC uses invalid atomic opcode {:02x}", op),
            );
        }
        self.read(st, i.src)?;
        if op == ATOMIC_CMPXCHG {
            self.read(st, 0)?;
        }
        let p = self.read(st, i.dst)?;
        if !matches!(p, Reg::Stack { .. } | Reg::MapVal { .. }) {
            return fail(
                EACCES,
                format!(
                    "BPF_ATOMIC stores into R{} {} is not allowed",
                    i.dst,
                    p.name()
                ),
            );
        }
        let size = size_of(i.code);
        self.mem(st, p, i.off as i64, size, Access::Read)?;
        self.mem(st, p, i.off as i64, size, Access::Write(Reg::unknown()))?;
        let res = Reg::Scalar(if size == 4 { Rng::bits(32) } else { Rng::FULL });
        if op == ATOMIC_CMPXCHG {
            st.set(0, res);
        } else if op & ATOMIC_FETCH != 0 {
            self.dst(i.src)?;
            st.set(i.src, res);
        }
        Ok(())
    }

    fn jmp(&mut self, st: &mut State, i: &Insn) -> VResult<Step> {
        let op = i.code & 0xf0;
        let is32 = i.code & 7 == CLASS_JMP32;
        let x = i.code & SRC_X != 0;
        match op {
            OP_JA => {
                let bad = if is32 {
                    i.off != 0 || i.src != 0 || i.dst != 0
                } else {
                    i.imm != 0 || i.src != 0 || i.dst != 0
                };
                if bad {
                    return fail(EINVAL, "BPF_JA uses reserved fields".into());
                }
                st.pc = jump_target(i, st.pc) as usize;
                Ok(Step::Next)
            }
            OP_EXIT => {
                if i.imm != 0 || i.src != 0 || i.dst != 0 || i.off != 0 {
                    return fail(EINVAL, "BPF_EXIT uses reserved fields".into());
                }
                self.exit(st)
            }
            OP_CALL => {
                if i.off != 0 || i.dst != 0 || (i.src != 0 && i.src != PSEUDO_CALL) {
                    return fail(EINVAL, "BPF_CALL uses reserved fields".into());
                }
                if i.src == PSEUDO_CALL {
                    self.call_sub(st, i)?;
                } else {
                    self.call_helper(st, i.imm)?;
                    st.pc += 1;
                }
                Ok(Step::Next)
            }
            _ => {
                if (x && i.imm != 0) || (!x && i.src != 0) {
                    return fail(EINVAL, "BPF_JMP/JMP32 uses reserved fields".into());
                }
                let d = self.read(st, i.dst)?;
                let s = if x {
                    self.read(st, i.src)?
                } else {
                    Reg::Scalar(Rng::exact(if is32 {
                        i.imm as u32 as u64
                    } else {
                        i.imm as i64 as u64
                    }))
                };
                let target = jump_target(i, st.pc) as usize;
                let fall = st.pc + 1;
                let (can_t, can_f, t_st, f_st) = self.branch(st, i, op, is32, d, s)?;
                match (can_t, can_f) {
                    (true, false) => {
                        *st = t_st;
                        st.pc = target;
                        Ok(Step::Next)
                    }
                    (false, true) => {
                        *st = f_st;
                        st.pc = fall;
                        Ok(Step::Next)
                    }
                    _ => {
                        let mut other = t_st;
                        other.pc = target;
                        *st = f_st;
                        st.pc = fall;
                        Ok(Step::Fork(other))
                    }
                }
            }
        }
    }

    /// The outcomes a conditional jump can have and the states on each.
    fn branch(
        &mut self,
        st: &State,
        i: &Insn,
        op: u8,
        is32: bool,
        d: Reg,
        s: Reg,
    ) -> VResult<(bool, bool, State, State)> {
        let mut t = st.clone();
        let mut f = st.clone();
        match (d, s) {
            (Reg::Scalar(a), Reg::Scalar(b)) => {
                let (ct, cf) = outcomes(op, is32, a, b);
                // 32-bit: the 64-bit ranges describe the compared values
                // only when both are within u32, and for signed compares
                // within i32 (where s32 and s64 views agree).
                let signed = matches!(op, OP_JSGT | OP_JSGE | OP_JSLT | OP_JSLE);
                let lim = if signed {
                    i32::MAX as u64
                } else {
                    u32::MAX as u64
                };
                if !is32 || (a.umax <= lim && b.umax <= lim) {
                    if let Some(c) = b.is_exact() {
                        if let Some((ta, fa)) = refine(op, a, c) {
                            t.set(i.dst, Reg::Scalar(ta));
                            f.set(i.dst, Reg::Scalar(fa));
                        }
                    } else if let (Some(c), true) = (a.is_exact(), i.code & SRC_X != 0) {
                        if let Some((tb, fb)) = refine(mirror(op), b, c) {
                            t.set(i.src, Reg::Scalar(tb));
                            f.set(i.src, Reg::Scalar(fb));
                        }
                    }
                }
                Ok((ct, cf, t, f))
            }
            // A NULL check: 64-bit only, as Linux (low 32 bits of a
            // pointer can be 0).
            (Reg::MapValOrNull { id, m }, Reg::Scalar(b))
                if !is32 && b.is_exact() == Some(0) && matches!(op, OP_JEQ | OP_JNE) =>
            {
                let (null_st, val_st) = if op == OP_JEQ {
                    (&mut t, &mut f)
                } else {
                    (&mut f, &mut t)
                };
                mark_null(null_st, id, Reg::Scalar(Rng::exact(0)));
                mark_null(
                    val_st,
                    id,
                    Reg::MapVal {
                        m,
                        off: 0,
                        var: Rng::exact(0),
                    },
                );
                Ok((true, true, t, f))
            }
            // A pointer that can't be NULL, compared with 0.
            (
                Reg::Ctx { .. } | Reg::Stack { .. } | Reg::MapVal { .. } | Reg::MapPtr { .. },
                Reg::Scalar(b),
            ) if !is32 && b.is_exact() == Some(0) && matches!(op, OP_JEQ | OP_JNE) => {
                let taken = op == OP_JNE;
                Ok((taken, !taken, t, f))
            }
            // Pointers compared otherwise: both ways, nothing learned.
            _ => Ok((true, true, t, f)),
        }
    }

    fn exit(&mut self, st: &mut State) -> VResult<Step> {
        let r0 = st.reg(0);
        if r0 == Reg::NotInit {
            return fail(EACCES, "R0 !read_ok".into());
        }
        if st.frames.len() == 1 {
            return Ok(Step::Exit);
        }
        let callee = st.frames.pop().unwrap();
        // Pointers into the callee's stack can't outlive it.
        if let Reg::Stack { frame, .. } = r0
            && frame as usize >= st.frames.len()
        {
            return fail(EINVAL, "cannot return stack pointer to the caller".into());
        }
        st.pc = callee.callsite + 1;
        for r in 1..=5 {
            st.set(r, Reg::NotInit);
        }
        st.set(0, r0);
        Ok(Step::Next)
    }

    fn call_sub(&mut self, st: &mut State, i: &Insn) -> VResult<()> {
        let target = (st.pc as i64 + i.imm as i64 + 1) as usize;
        if st.frames.len() >= MAX_FRAMES {
            return fail(
                E2BIG,
                format!(
                    "the call stack of {} frames is too deep",
                    st.frames.len() + 1
                ),
            );
        }
        // Recursion ends at the frame limit (E2BIG), as on Linux.
        let depth: i64 = st
            .frames
            .iter()
            .map(|f| (f.depth.max(1) + 31) / 32 * 32)
            .sum();
        if depth > MAX_STACK {
            return fail(
                EACCES,
                format!(
                    "combined stack size of {} calls is {}. Too large",
                    st.frames.len(),
                    depth
                ),
            );
        }
        let mut callee = Frame::new(st.pc, st.frames.len() as u8);
        for r in 1..=5 {
            callee.regs[r] = st.reg(r as u8);
        }
        st.frames.push(callee);
        st.pc = target;
        Ok(())
    }

    fn call_helper(&mut self, st: &mut State, id: i32) -> VResult<()> {
        let Some(p) = proto(id) else {
            return fail(EINVAL, format!("invalid func unknown#{}", id));
        };
        if p.gpl && !self.env.gpl {
            return fail(
                EINVAL,
                "cannot call GPL-restricted function from non-GPL compatible program".into(),
            );
        }
        let mut map: Option<u16> = None;
        let mut const_key: Option<u64> = None;
        for (k, a) in p.args.iter().enumerate() {
            let r = (k + 1) as u8;
            if *a == A::None {
                break;
            }
            let v = self.read(st, r)?;
            match a {
                A::None | A::Any | A::Size => {}
                A::Map => match v {
                    Reg::MapPtr { m } => {
                        let ty = self.env.maps[m as usize].ty;
                        let ok = match p.maps {
                            Maps::KeyVal => matches!(ty, map::ARRAY | map::HASH),
                            Maps::QueueStack => matches!(ty, map::QUEUE | map::STACK),
                            Maps::None => true,
                        };
                        if !ok {
                            return fail(
                                EINVAL,
                                format!("cannot pass map_type {} into func #{}", ty, id),
                            );
                        }
                        map = Some(m);
                    }
                    _ => return fail(EACCES, format!("R{} type={} expected=map_ptr", r, v.name())),
                },
                A::Key | A::Val | A::ValOut => {
                    let m = &self.env.maps[map.unwrap() as usize];
                    if *a == A::Key {
                        const_key = key_const(st, v, m.key_size as i64);
                    }
                    let size = if *a == A::Key {
                        m.key_size
                    } else {
                        m.value_size
                    } as i64;
                    let acc = if *a == A::ValOut {
                        Access::HelperWrite
                    } else {
                        Access::HelperRead
                    };
                    self.mem_region(st, v, r, size, size, acc)?;
                }
                A::Ctx => match v {
                    Reg::Ctx { off: 0 } => {}
                    _ => return fail(EACCES, format!("R{} type={} expected=ctx", r, v.name())),
                },
                A::Mem | A::MemOut => {
                    let sz = self.read(st, r + 1)?;
                    let Reg::Scalar(n) = sz else {
                        return fail(
                            EACCES,
                            format!("R{} type={} expected=scalar", r + 1, sz.name()),
                        );
                    };
                    if n.umin == 0 {
                        return fail(EACCES, format!("R{} invalid zero-sized read", r + 1));
                    }
                    if n.umax >= 1 << 29 {
                        return fail(EACCES, format!("R{} unbounded memory access", r + 1));
                    }
                    let acc = if *a == A::MemOut {
                        Access::HelperWrite
                    } else {
                        Access::HelperRead
                    };
                    self.mem_region(st, v, r, n.umin as i64, n.umax as i64, acc)?;
                }
            }
        }
        for r in 1..=5 {
            st.set(r, Reg::NotInit);
        }
        let r0 = match p.ret {
            Ret::Int => Reg::unknown(),
            Ret::ValOrNull
                if const_key.is_some_and(|k| {
                    let m = &self.env.maps[map.unwrap() as usize];
                    m.ty == map::ARRAY && k < m.max_entries as u64
                }) =>
            {
                Reg::MapVal {
                    m: map.unwrap(),
                    off: 0,
                    var: Rng::exact(0),
                }
            }
            Ret::ValOrNull => {
                self.next_id += 1;
                Reg::MapValOrNull {
                    m: map.unwrap(),
                    id: self.next_id,
                }
            }
        };
        st.set(0, r0);
        Ok(())
    }

    /// A helper's memory argument: `max` bytes from the pointer in `r`.
    fn mem_region(
        &mut self,
        st: &mut State,
        p: Reg,
        r: u8,
        _min: i64,
        max: i64,
        acc: Access,
    ) -> VResult<()> {
        match p {
            Reg::Stack { frame, off, var } => {
                let lo = off + var.smin;
                let hi = off.saturating_add(var.smax).saturating_add(max);
                if hi > 0 || lo < -MAX_STACK {
                    // Past the frame pointer: EINVAL; below the stack: EACCES.
                    let e = if hi > 0 { EINVAL } else { EACCES };
                    let what = if acc == Access::HelperWrite {
                        "write to"
                    } else {
                        "indirect read from"
                    };
                    return fail(
                        e,
                        format!("invalid {} stack R{} off={} size={}", what, r, off, max),
                    );
                }
                let f = &mut st.frames[frame as usize];
                f.depth = f.depth.max(-lo);
                if acc == Access::HelperWrite {
                    clobber(f, lo, hi);
                }
                Ok(())
            }
            Reg::MapVal { m, off, var } => {
                let vs = self.env.maps[m as usize].value_size as i64;
                if off + var.smin < 0 || off.saturating_add(var.smax).saturating_add(max) > vs {
                    return fail(
                        EACCES,
                        format!(
                            "invalid access to map value, value_size={} off={} size={}",
                            vs, off, max
                        ),
                    );
                }
                Ok(())
            }
            _ => fail(
                EACCES,
                format!("R{} type={} expected=fp, map_value", r, p.name()),
            ),
        }
    }

    /// A load or store through `p` at `off`, `size` bytes.
    fn mem(&mut self, st: &mut State, p: Reg, off: i64, size: usize, acc: Access) -> VResult<Reg> {
        let write = matches!(acc, Access::Write(_));
        let sz = size as i64;
        match p {
            Reg::Ctx { off: base } => {
                if base != 0 {
                    return fail(
                        EACCES,
                        format!("dereference of modified ctx ptr R? off={} disallowed", base),
                    );
                }
                if !skb_access_ok(off, size, write) {
                    return fail(
                        EACCES,
                        format!("invalid bpf_context access off={} size={}", off, size),
                    );
                }
                // cb[] allows 8-byte loads: all 64 bits are data.
                Ok(Reg::Scalar(if size == 8 {
                    Rng::FULL
                } else {
                    Rng::bits(8 * size as u32)
                }))
            }
            Reg::Stack {
                frame,
                off: base,
                var,
            } => {
                let lo = base + off + var.smin;
                let hi = (base + off).saturating_add(var.smax).saturating_add(sz);
                if var.is_exact().is_none() {
                    if lo < -MAX_STACK || hi > 0 {
                        return fail(
                            EACCES,
                            format!(
                                "invalid variable-offset stack access off={} size={}",
                                base + off,
                                size
                            ),
                        );
                    }
                } else if lo < -MAX_STACK || hi > 0 {
                    let what = if write { "write to" } else { "read from" };
                    return fail(
                        EACCES,
                        format!("invalid {} stack R? off={} size={}", what, lo, size),
                    );
                }
                if var.is_exact().is_some() && lo % sz != 0 {
                    return fail(
                        EACCES,
                        format!("misaligned stack access off 0+0+{} size {}", lo, size),
                    );
                }
                let cur = st.frames.len() - 1;
                let f = &mut st.frames[frame as usize];
                f.depth = f.depth.max(-lo);
                let exact = var.is_exact().is_some();
                let slot_of = |o: i64| ((-(o.div_euclid(8) * 8)) / 8 - 1) as u8;
                match acc {
                    Access::Write(v) => {
                        let ptr = !matches!(v, Reg::Scalar(_) | Reg::NotInit);
                        if ptr && (size != 8 || !exact) {
                            return fail(EACCES, "invalid size of register spill".into());
                        }
                        if ptr && frame as usize != cur && matches!(v, Reg::Stack { .. }) {
                            return fail(
                                EINVAL,
                                "cannot spill pointers to stack into stack frame of the caller"
                                    .into(),
                            );
                        }
                        clobber(f, lo, hi);
                        if exact && lo % 8 == 0 && v != Reg::NotInit {
                            // A register spill (narrow ones for scalars).
                            let i0 = (MAX_STACK + lo) as usize;
                            for b in &mut f.stack[i0..i0 + size] {
                                *b = Byte::Spill;
                            }
                            let v = match v {
                                Reg::Scalar(r) => Reg::Scalar(trunc(r, size)),
                                p => p,
                            };
                            f.spills.insert(slot_of(lo), (v, size as u8));
                        } else if exact {
                            let zero = matches!(v, Reg::Scalar(r) if r.is_exact() == Some(0));
                            let i0 = (MAX_STACK + lo) as usize;
                            for b in &mut f.stack[i0..i0 + size] {
                                *b = if zero { Byte::Zero } else { Byte::Misc };
                            }
                        }
                        Ok(Reg::NotInit)
                    }
                    _ => {
                        if !exact {
                            return Ok(Reg::Scalar(Rng::bits(8 * size as u32)));
                        }
                        let slot_lo = lo.div_euclid(8) * 8;
                        if let Some(&(r, ssize)) = f.spills.get(&slot_of(lo)) {
                            let ssize = ssize as i64;
                            let inside = lo >= slot_lo && hi <= slot_lo + ssize;
                            match r {
                                Reg::Scalar(rng) if inside => {
                                    if lo == slot_lo && sz == ssize {
                                        return Ok(r);
                                    }
                                    if let Some(c) = rng.is_exact() {
                                        let sh = 8 * (lo - slot_lo) as u32;
                                        return Ok(Reg::Scalar(Rng::exact((c >> sh) & mask(size))));
                                    }
                                    return Ok(Reg::Scalar(Rng::bits(8 * size as u32)));
                                }
                                Reg::Scalar(_) => {}
                                _ => {
                                    if lo == slot_lo && size == 8 {
                                        return Ok(r);
                                    }
                                    return fail(EACCES, "invalid size of register fill".into());
                                }
                            }
                        }
                        let i0 = (MAX_STACK + lo) as usize;
                        if f.stack[i0..i0 + size].iter().all(|b| *b == Byte::Zero) {
                            return Ok(Reg::Scalar(Rng::exact(0)));
                        }
                        Ok(Reg::Scalar(Rng::bits(8 * size as u32)))
                    }
                }
            }
            Reg::MapVal { m, off: base, var } => {
                let vs = self.env.maps[m as usize].value_size as i64;
                if base + off + var.smin < 0
                    || (base + off).saturating_add(var.smax).saturating_add(sz) > vs
                {
                    if var.is_exact().is_none() && (var.smin == i64::MIN || var.smax == i64::MAX) {
                        return fail(
                            EACCES,
                            "R? unbounded memory access, make sure to bounds check any such access"
                                .into(),
                        );
                    }
                    return fail(
                        EACCES,
                        format!(
                            "invalid access to map value, value_size={} off={} size={}",
                            vs,
                            base + off,
                            size
                        ),
                    );
                }
                Ok(Reg::Scalar(Rng::bits(8 * size as u32)))
            }
            _ => fail(EACCES, format!("invalid mem access '{}'", p.name())),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Access {
    Read,
    Write(Reg),
    HelperRead,
    HelperWrite,
}

enum Step {
    Next,
    Exit,
    Fork(State),
}

/// Stack bytes [lo, hi) become unknown; spills they touch are gone.
fn clobber(f: &mut Frame, lo: i64, hi: i64) {
    let lo = lo.max(-MAX_STACK);
    let hi = hi.min(0);
    if lo >= hi {
        return;
    }
    let s0 = lo.div_euclid(8) * 8;
    let mut s = s0;
    while s < hi {
        let slot = ((-s) / 8 - 1) as u8;
        if f.spills.remove(&slot).is_some() {
            let i0 = (MAX_STACK + s) as usize;
            for b in &mut f.stack[i0..i0 + 8] {
                *b = Byte::Misc;
            }
        }
        s += 8;
    }
    for b in &mut f.stack[(MAX_STACK + lo) as usize..(MAX_STACK + hi) as usize] {
        *b = Byte::Misc;
    }
}

fn mark_null(st: &mut State, id: u32, to: Reg) {
    for f in st.frames.iter_mut() {
        for r in f.regs.iter_mut() {
            if matches!(r, Reg::MapValOrNull { id: i, .. } if *i == id) {
                *r = to;
            }
        }
        for (r, _) in f.spills.values_mut() {
            if matches!(r, Reg::MapValOrNull { id: i, .. } if *i == id) {
                *r = to;
            }
        }
    }
}

fn mask(size: usize) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * size)) - 1
    }
}

fn size_of(code: u8) -> usize {
    match code & 0x18 {
        SIZE_B => 1,
        SIZE_H => 2,
        SIZE_W => 4,
        _ => 8,
    }
}

fn trunc(r: Rng, size: usize) -> Rng {
    match r.is_exact() {
        Some(v) => Rng::exact(v & mask(size)),
        None => Rng::bits(8 * size as u32),
    }
}

fn zext32(r: Rng) -> Rng {
    if r.fits32() {
        r
    } else if let Some(v) = r.is_exact() {
        Rng::exact(v as u32 as u64)
    } else {
        Rng::bits(32)
    }
}

pub fn sext(v: u64, size: usize) -> u64 {
    match size {
        1 => v as u8 as i8 as i64 as u64,
        2 => v as u16 as i16 as i64 as u64,
        4 => v as u32 as i32 as i64 as u64,
        _ => v,
    }
}

fn sext_rng(r: Rng, size: usize) -> Rng {
    match r.is_exact() {
        Some(v) => Rng::exact(sext(v, size)),
        None => {
            if size >= 8 {
                r
            } else {
                let b = 8 * size as u32 - 1;
                Rng::signed(-(1i64 << b), (1i64 << b) - 1)
            }
        }
    }
}

fn add_rng(a: Rng, b: Rng) -> Rng {
    let (umin, o1) = a.umin.overflowing_add(b.umin);
    let (umax, o2) = a.umax.overflowing_add(b.umax);
    let u = if o1 || o2 {
        (0, u64::MAX)
    } else {
        (umin, umax)
    };
    let s = match (a.smin.checked_add(b.smin), a.smax.checked_add(b.smax)) {
        (Some(x), Some(y)) => (x, y),
        _ => (i64::MIN, i64::MAX),
    };
    Rng {
        umin: u.0,
        umax: u.1,
        smin: s.0,
        smax: s.1,
    }
    .sync()
}

fn sub_rng(a: Rng, b: Rng) -> Rng {
    let u = if a.umin >= b.umax {
        (a.umin - b.umax, a.umax - b.umin)
    } else {
        (0, u64::MAX)
    };
    let s = match (a.smin.checked_sub(b.smax), a.smax.checked_sub(b.smin)) {
        (Some(x), Some(y)) => (x, y),
        _ => (i64::MIN, i64::MAX),
    };
    Rng {
        umin: u.0,
        umax: u.1,
        smin: s.0,
        smax: s.1,
    }
    .sync()
}

/// Bounds of `a op b`; exact when both are.
fn scalar_op(op: u8, a: Rng, b: Rng, is64: bool, signed: bool, _imm: i32) -> Rng {
    if let (Some(x), Some(y)) = (a.is_exact(), b.is_exact()) {
        return Rng::exact(super::interp::alu(op, x, y, is64, signed, _imm));
    }
    // The shift amount, masked as the interpreter does.
    let shift = b.is_exact().map(|c| c & if is64 { 63 } else { 31 });
    let r = match op {
        OP_ADD => add_rng(a, b),
        OP_SUB => sub_rng(a, b),
        OP_AND => match b.is_exact().or(a.is_exact()) {
            Some(c) => Rng::unsigned(0, c.min(a.umax).min(b.umax)),
            None => Rng::unsigned(0, a.umax.min(b.umax)),
        },
        OP_MUL if a.umax <= u32::MAX as u64 && b.umax <= u32::MAX as u64 => {
            Rng::unsigned(a.umin * b.umin, a.umax * b.umax)
        }
        OP_RSH => match shift {
            Some(c) => Rng::unsigned(a.umin >> c, a.umax >> c),
            _ => Rng::FULL,
        },
        OP_LSH => match shift {
            Some(c) if a.umax.leading_zeros() as u64 >= c => {
                Rng::unsigned(a.umin << c, a.umax << c)
            }
            _ => Rng::FULL,
        },
        OP_DIV if !signed => match b.is_exact() {
            Some(c) if c > 0 => Rng::unsigned(a.umin / c, a.umax / c),
            _ => Rng::unsigned(0, a.umax),
        },
        OP_MOD if !signed => match b.is_exact() {
            Some(c) if c > 0 => Rng::unsigned(0, (c - 1).min(a.umax)),
            _ => Rng::unsigned(0, a.umax),
        },
        _ => Rng::FULL,
    };
    if is64 || (r.fits32() && a.fits32() && b.fits32() && !matches!(op, OP_SUB | OP_ARSH)) {
        r
    } else {
        Rng::bits(32)
    }
}

/// Whether the jump can be taken, and not taken.
fn outcomes(op: u8, is32: bool, a: Rng, b: Rng) -> (bool, bool) {
    if let (Some(x), Some(y)) = (a.is_exact(), b.is_exact()) {
        let t = super::interp::cond(op, x, y, is32);
        return (t, !t);
    }
    if is32 && !(a.fits32() && b.fits32()) {
        return (true, true);
    }
    let (au, bu) = ((a.umin, a.umax), (b.umin, b.umax));
    let (as_, bs) = if is32 {
        // Within u32 both; signed 32 views unknown unless small.
        if a.umax <= i32::MAX as u64 && b.umax <= i32::MAX as u64 {
            (
                (a.umin as i64, a.umax as i64),
                (b.umin as i64, b.umax as i64),
            )
        } else {
            return match op {
                OP_JSGT | OP_JSGE | OP_JSLT | OP_JSLE => (true, true),
                _ => unsigned_outcomes(op, au, bu),
            };
        }
    } else {
        ((a.smin, a.smax), (b.smin, b.smax))
    };
    match op {
        OP_JSGT => (as_.1 > bs.0, as_.0 <= bs.1),
        OP_JSGE => (as_.1 >= bs.0, as_.0 < bs.1),
        OP_JSLT => (as_.0 < bs.1, as_.1 >= bs.0),
        OP_JSLE => (as_.0 <= bs.1, as_.1 > bs.0),
        _ => unsigned_outcomes(op, au, bu),
    }
}

fn unsigned_outcomes(op: u8, a: (u64, u64), b: (u64, u64)) -> (bool, bool) {
    match op {
        OP_JEQ => (
            a.0 <= b.1 && b.0 <= a.1,
            !(a.0 == a.1 && b.0 == b.1 && a.0 == b.0),
        ),
        OP_JNE => (
            !(a.0 == a.1 && b.0 == b.1 && a.0 == b.0),
            a.0 <= b.1 && b.0 <= a.1,
        ),
        OP_JGT => (a.1 > b.0, a.0 <= b.1),
        OP_JGE => (a.1 >= b.0, a.0 < b.1),
        OP_JLT => (a.0 < b.1, a.1 >= b.0),
        OP_JLE => (a.0 <= b.1, a.1 > b.0),
        _ => (true, true),
    }
}

/// `c OP x` as `x OP' c`.
fn mirror(op: u8) -> u8 {
    match op {
        OP_JGT => OP_JLT,
        OP_JLT => OP_JGT,
        OP_JGE => OP_JLE,
        OP_JLE => OP_JGE,
        OP_JSGT => OP_JSLT,
        OP_JSLT => OP_JSGT,
        OP_JSGE => OP_JSLE,
        OP_JSLE => OP_JSGE,
        o => o,
    }
}

/// `a` on the taken and not-taken sides of `a OP c` (64-bit, or 32-bit
/// with `a` within u32).
fn refine(op: u8, a: Rng, c: u64) -> Option<(Rng, Rng)> {
    let mut t = a;
    let mut f = a;
    let sc = c as i64;
    match op {
        OP_JEQ | OP_JNE => {
            let mut eq = Rng::exact(c);
            let mut ne = a;
            if a.umin == c {
                ne.umin = c.saturating_add(1);
            }
            if a.umax == c {
                ne.umax = c.saturating_sub(1);
            }
            if a.smin == sc {
                ne.smin = sc.saturating_add(1);
            }
            if a.smax == sc {
                ne.smax = sc.saturating_sub(1);
            }
            eq = eq.sync();
            ne = ne.sync();
            if op == OP_JEQ {
                (t, f) = (eq, ne);
            } else {
                (t, f) = (ne, eq);
            }
        }
        OP_JGT => {
            t.umin = t.umin.max(c.saturating_add(1));
            f.umax = f.umax.min(c);
        }
        OP_JGE => {
            t.umin = t.umin.max(c);
            f.umax = f.umax.min(c.saturating_sub(1));
        }
        OP_JLT => {
            t.umax = t.umax.min(c.saturating_sub(1));
            f.umin = f.umin.max(c);
        }
        OP_JLE => {
            t.umax = t.umax.min(c);
            f.umin = f.umin.max(c.saturating_add(1));
        }
        OP_JSGT => {
            t.smin = t.smin.max(sc.saturating_add(1));
            f.smax = f.smax.min(sc);
        }
        OP_JSGE => {
            t.smin = t.smin.max(sc);
            f.smax = f.smax.min(sc.saturating_sub(1));
        }
        OP_JSLT => {
            t.smax = t.smax.min(sc.saturating_sub(1));
            f.smin = f.smin.max(sc);
        }
        OP_JSLE => {
            t.smax = t.smax.min(sc);
            f.smin = f.smin.max(sc.saturating_add(1));
        }
        _ => return None,
    }
    Some((t.sync(), f.sync()))
}

/// sk_filter_is_valid_access and bpf_skb_is_valid_access (socket filter).
pub fn skb_access_ok(off: i64, size: usize, write: bool) -> bool {
    let s = size as i64;
    if !(0..SKB_CTX_SIZE).contains(&off) || off % s != 0 || off + s > SKB_CTX_SIZE {
        return false;
    }
    let in_range = |a: i64, b: i64| off >= a && off < b;
    // tc_classid, data, data_end, family..local_port, data_meta,
    // tstamp, wire_len, hwtstamp: not for socket filters.
    if in_range(72, 84)
        || in_range(88, 140)
        || in_range(140, 144)
        || in_range(152, 164)
        || in_range(184, 192)
    {
        return false;
    }
    let cb = in_range(48, 68);
    if write && !cb {
        return false;
    }
    if cb {
        return off + s <= 68;
    }
    match off {
        // flow_keys, sk, tstamp_type and padding.
        144..152 | 168..176 | 180..184 => false,
        // Narrow reads of 32-bit fields.
        _ => s <= 4,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum A {
    None,
    Any,
    Map,
    Key,
    Val,
    ValOut,
    Ctx,
    Mem,
    MemOut,
    Size,
}

enum Ret {
    Int,
    ValOrNull,
}

#[derive(Clone, Copy)]
enum Maps {
    None,
    KeyVal,
    QueueStack,
}

struct Proto {
    args: [A; 5],
    ret: Ret,
    gpl: bool,
    maps: Maps,
}

/// The helpers socket filters may call (sk_filter_func_proto and the
/// base set).
fn proto(id: i32) -> Option<Proto> {
    use A::*;
    let p = |args: &[A], ret: Ret, maps: Maps| {
        let mut a = [None; 5];
        a[..args.len()].copy_from_slice(args);
        Some(Proto {
            args: a,
            ret,
            gpl: false,
            maps,
        })
    };
    match id {
        H_MAP_LOOKUP => p(&[Map, Key], Ret::ValOrNull, Maps::KeyVal),
        H_MAP_UPDATE => p(&[Map, Key, Val, Any], Ret::Int, Maps::KeyVal),
        H_MAP_DELETE => p(&[Map, Key], Ret::Int, Maps::KeyVal),
        H_KTIME | H_KTIME_BOOT | H_KTIME_COARSE | H_KTIME_TAI | H_JIFFIES64 => {
            p(&[], Ret::Int, Maps::None)
        }
        H_TRACE_PRINTK => {
            let mut x = p(&[Mem, Size], Ret::Int, Maps::None)?;
            x.gpl = true;
            Some(x)
        }
        H_PRANDOM | H_SMP_ID | H_NUMA_ID => p(&[], Ret::Int, Maps::None),
        H_SKB_LOAD_BYTES => p(&[Ctx, Any, MemOut, Size], Ret::Int, Maps::None),
        H_SKB_LOAD_BYTES_REL => p(&[Ctx, Any, MemOut, Size, Any], Ret::Int, Maps::None),
        H_SOCKET_COOKIE => p(&[Ctx], Ret::Int, Maps::None),
        H_SOCKET_UID => p(&[Ctx], Ret::Int, Maps::None),
        H_MAP_PUSH => p(&[Map, Val, Any], Ret::Int, Maps::QueueStack),
        H_MAP_POP | H_MAP_PEEK => p(&[Map, ValOut], Ret::Int, Maps::QueueStack),
        _ => Option::None,
    }
}

fn rng_within(n: Rng, o: Rng) -> bool {
    n.umin >= o.umin && n.umax <= o.umax && n.smin >= o.smin && n.smax <= o.smax
}

/// Null-check ids must correspond one to one between the states.
fn id_ok(ids: &mut Vec<(u32, u32)>, n: u32, o: u32) -> bool {
    for &(a, b) in ids.iter() {
        if a == o || b == n {
            return a == o && b == n;
        }
    }
    ids.push((o, n));
    true
}

fn reg_within(n: &Reg, o: &Reg, ids: &mut Vec<(u32, u32)>) -> bool {
    match (n, o) {
        (_, Reg::NotInit) => true,
        (Reg::Scalar(a), Reg::Scalar(b)) => rng_within(*a, *b),
        (
            Reg::Stack {
                frame: f1,
                off: o1,
                var: v1,
            },
            Reg::Stack {
                frame: f2,
                off: o2,
                var: v2,
            },
        ) => f1 == f2 && o1 == o2 && rng_within(*v1, *v2),
        (
            Reg::MapVal {
                m: m1,
                off: o1,
                var: v1,
            },
            Reg::MapVal {
                m: m2,
                off: o2,
                var: v2,
            },
        ) => m1 == m2 && o1 == o2 && rng_within(*v1, *v2),
        (Reg::MapValOrNull { m: m1, id: i1 }, Reg::MapValOrNull { m: m2, id: i2 }) => {
            m1 == m2 && id_ok(ids, *i1, *i2)
        }
        (a, b) => a == b,
    }
}

/// Whether every execution from `n` is one from `o` (a finished,
/// safe state): then `n` needs no exploring.
fn within(n: &State, o: &State) -> bool {
    if n.frames.len() != o.frames.len() {
        return false;
    }
    let mut ids = Vec::new();
    for (fnew, fold) in n.frames.iter().zip(&o.frames) {
        if fnew.callsite != fold.callsite {
            return false;
        }
        for (a, b) in fnew.regs.iter().zip(&fold.regs) {
            if !reg_within(a, b, &mut ids) {
                return false;
            }
        }
        for (i, (a, b)) in fnew.stack.iter().zip(fold.stack.iter()).enumerate() {
            let ok = match (a, b) {
                (_, Byte::Invalid) => true,
                (Byte::Misc | Byte::Zero | Byte::Invalid, Byte::Misc) => true,
                (Byte::Zero, Byte::Zero) => true,
                (Byte::Spill, Byte::Misc) => {
                    let slot = ((MAX_STACK - i as i64 - 1) / 8) as u8;
                    matches!(fnew.spills.get(&slot), Some((Reg::Scalar(_), _)))
                }
                (Byte::Spill, Byte::Spill) => true,
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        for (slot, (ro, so)) in &fold.spills {
            match fnew.spills.get(slot) {
                Some((rn, sn)) if sn == so => {
                    if !reg_within(rn, ro, &mut ids) {
                        return false;
                    }
                }
                _ => {
                    // The old spill's bytes were checked above; an
                    // unknown scalar spill matches misc bytes.
                    if !matches!(ro, Reg::Scalar(r) if *r == Rng::FULL || rng_within(Rng::bits(8 * *so as u32), *r))
                    {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Registers an insn reads, and those it sets (by bit).
fn use_def(i: &Insn) -> (u16, u16) {
    let b = |r: u8| if r < 10 { 1u16 << r } else { 0 };
    let x = i.code & SRC_X != 0;
    match i.code & 7 {
        CLASS_ALU | CLASS_ALU64 => match i.code & 0xf0 {
            OP_MOV => (if x { b(i.src) } else { 0 }, b(i.dst)),
            OP_NEG | OP_END => (b(i.dst), b(i.dst)),
            _ => (b(i.dst) | if x { b(i.src) } else { 0 }, b(i.dst)),
        },
        CLASS_LDX => (b(i.src), b(i.dst)),
        CLASS_ST => (b(i.dst), 0),
        CLASS_STX => {
            if i.code & 0xe0 == MODE_ATOMIC {
                let mut u = b(i.dst) | b(i.src);
                let mut d = 0;
                if i.imm == ATOMIC_CMPXCHG {
                    u |= 1;
                    d |= 1;
                } else if i.imm & ATOMIC_FETCH != 0 {
                    d |= b(i.src);
                }
                (u, d)
            } else {
                (b(i.dst) | b(i.src), 0)
            }
        }
        CLASS_LD => {
            if i.code == LD_IMM64 {
                (0, b(i.dst))
            } else {
                let u = (1 << 6)
                    | if i.code & 0xe0 == MODE_IND {
                        b(i.src)
                    } else {
                        0
                    };
                (u, 0x3f)
            }
        }
        _ => match i.code & 0xf0 {
            OP_JA => (0, 0),
            OP_EXIT => (1, 0),
            OP_CALL => (0x3e, 0x3f),
            _ => (b(i.dst) | if x { b(i.src) } else { 0 }, 0),
        },
    }
}

/// get_constant_map_key: a key on the stack whose bytes are known: all
/// zero within its slot, or a constant spilled with the key's size.
fn key_const(st: &State, k: Reg, size: i64) -> Option<u64> {
    let Reg::Stack { frame, off, var } = k else {
        return None;
    };
    let lo = off + var.is_exact()? as i64;
    if lo < -MAX_STACK || lo + size > 0 {
        return None;
    }
    let f = &st.frames[frame as usize];
    let slot_lo = lo.div_euclid(8) * 8;
    let in_slot = slot_lo + 8 - lo;
    let i0 = (MAX_STACK + lo) as usize;
    let zeros = f.stack[i0..i0 + in_slot as usize]
        .iter()
        .take_while(|b| **b == Byte::Zero)
        .count() as i64;
    if zeros >= size {
        return Some(0);
    }
    if lo != slot_lo {
        return None;
    }
    let slot = ((-slot_lo) / 8 - 1) as u8;
    match f.spills.get(&slot) {
        Some((Reg::Scalar(r), sz)) if *sz as i64 == size => r.is_exact(),
        _ => None,
    }
}
