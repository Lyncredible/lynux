//! eBPF instruction encoding (include/uapi/linux/bpf.h).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Insn {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl Insn {
    pub fn parse(b: &[u8]) -> Insn {
        Insn {
            code: b[0],
            dst: b[1] & 0xf,
            src: b[1] >> 4,
            off: i16::from_le_bytes([b[2], b[3]]),
            imm: i32::from_le_bytes(b[4..8].try_into().unwrap()),
        }
    }
    pub fn bytes(&self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = self.code;
        b[1] = (self.src << 4) | self.dst;
        b[2..4].copy_from_slice(&self.off.to_le_bytes());
        b[4..8].copy_from_slice(&self.imm.to_le_bytes());
        b
    }
}

pub const CLASS_LD: u8 = 0;
pub const CLASS_LDX: u8 = 1;
pub const CLASS_ST: u8 = 2;
pub const CLASS_STX: u8 = 3;
pub const CLASS_ALU: u8 = 4;
pub const CLASS_JMP: u8 = 5;
pub const CLASS_JMP32: u8 = 6;
pub const CLASS_ALU64: u8 = 7;

pub const SIZE_W: u8 = 0x00;
pub const SIZE_H: u8 = 0x08;
pub const SIZE_B: u8 = 0x10;
pub const SIZE_DW: u8 = 0x18;

pub const MODE_IMM: u8 = 0x00;
pub const MODE_ABS: u8 = 0x20;
pub const MODE_IND: u8 = 0x40;
pub const MODE_MEM: u8 = 0x60;
pub const MODE_MEMSX: u8 = 0x80;
pub const MODE_ATOMIC: u8 = 0xc0;

pub const SRC_X: u8 = 0x08;

pub const OP_ADD: u8 = 0x00;
pub const OP_SUB: u8 = 0x10;
pub const OP_MUL: u8 = 0x20;
pub const OP_DIV: u8 = 0x30;
pub const OP_OR: u8 = 0x40;
pub const OP_AND: u8 = 0x50;
pub const OP_LSH: u8 = 0x60;
pub const OP_RSH: u8 = 0x70;
pub const OP_NEG: u8 = 0x80;
pub const OP_MOD: u8 = 0x90;
pub const OP_XOR: u8 = 0xa0;
pub const OP_MOV: u8 = 0xb0;
pub const OP_ARSH: u8 = 0xc0;
pub const OP_END: u8 = 0xd0;

pub const OP_JA: u8 = 0x00;
pub const OP_JEQ: u8 = 0x10;
pub const OP_JGT: u8 = 0x20;
pub const OP_JGE: u8 = 0x30;
pub const OP_JSET: u8 = 0x40;
pub const OP_JNE: u8 = 0x50;
pub const OP_JSGT: u8 = 0x60;
pub const OP_JSGE: u8 = 0x70;
pub const OP_CALL: u8 = 0x80;
pub const OP_EXIT: u8 = 0x90;
pub const OP_JLT: u8 = 0xa0;
pub const OP_JLE: u8 = 0xb0;
pub const OP_JSLT: u8 = 0xc0;
pub const OP_JSLE: u8 = 0xd0;

pub const LD_IMM64: u8 = CLASS_LD | SIZE_DW | MODE_IMM;
pub const PSEUDO_MAP_FD: u8 = 1;
pub const PSEUDO_MAP_VALUE: u8 = 2;
pub const PSEUDO_CALL: u8 = 1;

pub const ATOMIC_FETCH: i32 = 0x01;
pub const ATOMIC_XCHG: i32 = 0xe0 | ATOMIC_FETCH;
pub const ATOMIC_CMPXCHG: i32 = 0xf0 | ATOMIC_FETCH;

pub const H_MAP_LOOKUP: i32 = 1;
pub const H_MAP_UPDATE: i32 = 2;
pub const H_MAP_DELETE: i32 = 3;
pub const H_KTIME: i32 = 5;
pub const H_TRACE_PRINTK: i32 = 6;
pub const H_PRANDOM: i32 = 7;
pub const H_SMP_ID: i32 = 8;
pub const H_SKB_LOAD_BYTES: i32 = 26;
pub const H_NUMA_ID: i32 = 42;
pub const H_SOCKET_COOKIE: i32 = 46;
pub const H_SOCKET_UID: i32 = 47;
pub const H_SKB_LOAD_BYTES_REL: i32 = 68;
pub const H_MAP_PUSH: i32 = 87;
pub const H_MAP_POP: i32 = 88;
pub const H_MAP_PEEK: i32 = 89;
pub const H_JIFFIES64: i32 = 118;
pub const H_KTIME_BOOT: i32 = 125;
pub const H_KTIME_COARSE: i32 = 160;
pub const H_KTIME_TAI: i32 = 208;
