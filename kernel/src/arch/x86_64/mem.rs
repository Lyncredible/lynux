//! Raw memory moves for memory Rust can't vouch for.

/// Copy `n` bytes between mapped kernel addresses that may overlap and
/// may be changing under other CPUs (live RAM, as /proc/kcore reads): a
/// `rep movsb`, descending when `backward` (memmove's direction when the
/// destination is above the source). The CPU moves the bytes, so they
/// need not be initialized or stable as Rust sees memory. Trap entry
/// clears DF and iret restores it, so an interrupted backward copy
/// resumes correctly.
///
/// # Safety
/// Both ranges must be mapped, the destination writable and not borrowed.
pub unsafe fn copy_raw(dst: *mut u8, src: *const u8, n: usize, backward: bool) {
    if n == 0 {
        return;
    }
    unsafe {
        if backward {
            core::arch::asm!(
                "std",
                "rep movsb",
                "cld",
                inout("rdi") dst.add(n - 1) => _,
                inout("rsi") src.add(n - 1) => _,
                inout("rcx") n => _,
                options(nostack),
            );
        } else {
            core::arch::asm!(
                "rep movsb",
                inout("rdi") dst => _,
                inout("rsi") src => _,
                inout("rcx") n => _,
                options(nostack, preserves_flags),
            );
        }
    }
}
