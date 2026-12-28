//! IDT, trap stubs and the common trap frame.
use super::gdt::KERNEL_CS;

/// Saved user/kernel register state; layout matches the asm in `trap_common`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl TrapFrame {
    pub fn from_user(&self) -> bool {
        self.cs & 3 != 0
    }
}

core::arch::global_asm!(
    r#"
.section .text
.balign 16
.global trap_stubs
trap_stubs:
.set vec, 0
.rept 256
    .balign 16
    .if (vec == 8) || ((vec >= 10) && (vec <= 14)) || (vec == 17) || (vec == 21) || (vec == 29) || (vec == 30)
    .else
    push $0
    .endif
    push $vec
    jmp trap_common
    .set vec, vec + 1
.endr

trap_common:
    testb $3, 24(%rsp)
    jz 1f
    swapgs
1:
    push %rax
    push %rbx
    push %rcx
    push %rdx
    push %rsi
    push %rdi
    push %rbp
    push %r8
    push %r9
    push %r10
    push %r11
    push %r12
    push %r13
    push %r14
    push %r15
    cld
    // A fault at the iretq below, on the way to an address or segment that
    // can't be: the user's GS is in place already, and the frame it went by is
    // above this one. The registers join it, as if the fault came from there.
    testb $3, 144(%rsp)
    jnz 4f
    mov 120(%rsp), %rax
    sub $11, %rax
    cmp $2, %rax
    ja 4f
    lea trap_iretq(%rip), %rax
    cmp %rax, 136(%rsp)
    jne 4f
    swapgs
    mov 160(%rsp), %rdi
    sub $136, %rdi
    mov $16, %ecx
3:
    mov (%rsp,%rcx,8), %rax
    mov %rax, (%rdi,%rcx,8)
    dec %ecx
    jns 3b
    mov %rdi, %rsp
4:
    mov %rsp, %rdi
    call trap_handler
.global trap_return
trap_return:
    cli
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %r11
    pop %r10
    pop %r9
    pop %r8
    pop %rbp
    pop %rdi
    pop %rsi
    pop %rdx
    pop %rcx
    pop %rbx
    pop %rax
    testb $3, 24(%rsp)
    jz 2f
    swapgs
2:
    add $16, %rsp
.global trap_iretq
trap_iretq:
    iretq
"#,
    options(att_syntax)
);

unsafe extern "C" {
    static trap_stubs: u8;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Gate {
    off_lo: u16,
    sel: u16,
    ist: u8,
    attr: u8,
    off_mid: u16,
    off_hi: u32,
    _r: u32,
}

static mut IDT: [Gate; 256] = [Gate {
    off_lo: 0,
    sel: 0,
    ist: 0,
    attr: 0,
    off_mid: 0,
    off_hi: 0,
    _r: 0,
}; 256];

pub fn init() {
    unsafe {
        let base = &trap_stubs as *const u8 as u64;
        for i in 0..256 {
            let a = base + 16 * i as u64;
            IDT[i] = Gate {
                off_lo: a as u16,
                sel: KERNEL_CS,
                ist: if i == 8 { 1 } else { 0 },
                // interrupt gate; int3 (3) callable from user
                attr: if i == 3 { 0xee } else { 0x8e },
                off_mid: (a >> 16) as u16,
                off_hi: (a >> 32) as u32,
                _r: 0,
            };
        }
    }
    load();
}

/// Load the (shared) IDT on this CPU.
pub fn load() {
    #[repr(C, packed)]
    struct Dtr {
        limit: u16,
        base: u64,
    }
    let d = Dtr {
        limit: (256 * 16 - 1) as u16,
        base: (&raw const IDT) as u64,
    };
    unsafe { core::arch::asm!("lidt [{}]", in(reg) &d) };
}
