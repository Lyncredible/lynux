//! Low-level context switch.
core::arch::global_asm!(
    r#"
.section .text
.global switch_context
// switch_context(prev_rsp: *mut u64 [rdi], next_rsp: u64 [rsi])
switch_context:
    push %rbp
    push %rbx
    push %r12
    push %r13
    push %r14
    push %r15
    mov %rsp, (%rdi)
    mov %rsi, %rsp
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbx
    pop %rbp
    ret

.global task_start
task_start:
    call schedule_tail
    jmp trap_return
"#,
    options(att_syntax)
);

unsafe extern "C" {
    pub fn switch_context(prev: *mut u64, next: u64);
    pub fn task_start();
}

/// 512-byte FXSAVE area.
#[repr(C, align(16))]
#[derive(Clone)]
pub struct FpuState(pub [u8; 512]);

impl FpuState {
    pub fn new() -> FpuState {
        let mut s = FpuState([0; 512]);
        s.0[0..2].copy_from_slice(&0x37fu16.to_le_bytes()); // FCW
        s.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes()); // MXCSR
        s
    }
    pub fn save(&mut self) {
        unsafe { core::arch::asm!("fxsave64 [{}]", in(reg) self.0.as_mut_ptr()) };
    }
    pub fn restore(&self) {
        unsafe { core::arch::asm!("fxrstor64 [{}]", in(reg) self.0.as_ptr()) };
    }
}
