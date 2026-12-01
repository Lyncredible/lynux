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

use crate::arch::{XCR0, XSAVE_MAX, XSIZE};
use core::sync::atomic::Ordering;

/// User FPU/vector state: the XSAVE area (standard format; its first 512
/// bytes are the FXSAVE layout), or just the FXSAVE area without XSAVE.
#[repr(C, align(64))]
#[derive(Clone)]
pub struct FpuState(pub [u8; XSAVE_MAX]);

/// XSAVE header: XSTATE_BV, XCOMP_BV, reserved.
const HDR: usize = 512;

pub fn xcr0() -> u64 {
    XCR0.load(Ordering::Relaxed)
}

/// Bytes of state (XSAVE area size, or 512).
pub fn xsize() -> usize {
    XSIZE.load(Ordering::Relaxed)
}

impl FpuState {
    pub fn new() -> FpuState {
        let mut s = FpuState([0; XSAVE_MAX]);
        s.0[0..2].copy_from_slice(&0x37fu16.to_le_bytes()); // FCW
        s.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes()); // MXCSR
        let mask = crate::arch::MXCSR_MASK.load(Ordering::Relaxed);
        s.0[28..32].copy_from_slice(&mask.to_le_bytes());
        s
    }
    pub fn save(&mut self) {
        let p = self.0.as_mut_ptr();
        unsafe {
            if xcr0() != 0 {
                core::arch::asm!("xsave64 [{}]", in(reg) p, in("eax") u32::MAX, in("edx") u32::MAX)
            } else {
                core::arch::asm!("fxsave64 [{}]", in(reg) p)
            }
        };
    }
    pub fn restore(&self) {
        let p = self.0.as_ptr();
        unsafe {
            if xcr0() != 0 {
                core::arch::asm!("xrstor64 [{}]", in(reg) p, in("eax") u32::MAX, in("edx") u32::MAX)
            } else {
                core::arch::asm!("fxrstor64 [{}]", in(reg) p)
            }
        };
    }
    /// The FXSAVE (legacy) part.
    pub fn legacy(&self) -> &[u8; 512] {
        self.0[..512].try_into().unwrap()
    }
    /// Make the state safe to XRSTOR/FXRSTOR after it was written from
    /// user data: MXCSR within its mask, only enabled components, the
    /// standard format, reserved header bytes zero. `full`: the XSAVE part
    /// came from the user too (else the legacy part only, which then
    /// defines x87 and SSE).
    pub fn sanitize(&mut self, full: bool) {
        let mask = crate::arch::MXCSR_MASK.load(Ordering::Relaxed);
        let mx = u32::from_le_bytes(self.0[24..28].try_into().unwrap()) & mask;
        self.0[24..28].copy_from_slice(&mx.to_le_bytes());
        self.0[28..32].copy_from_slice(&mask.to_le_bytes());
        if xcr0() == 0 {
            return;
        }
        let mut bv = u64::from_le_bytes(self.0[HDR..HDR + 8].try_into().unwrap());
        bv = if full { bv & xcr0() } else { bv | 3 };
        self.0[HDR..HDR + 64].fill(0);
        self.0[HDR..HDR + 8].copy_from_slice(&bv.to_le_bytes());
    }
}
