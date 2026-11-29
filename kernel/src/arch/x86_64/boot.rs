//! PVH entry: QEMU jumps to `_start32` in 32-bit protected mode with paging off
//! and `%ebx` = physical address of `hvm_start_info`.
//! We build boot page tables (identity + HHDM for 0..4GiB, kernel at -2GiB),
//! enter long mode and call `kernel_entry(start_info_phys)`.

core::arch::global_asm!(
    r#"
.section .note.Xen, "a", @note
.balign 4
.long 4
.long 8
.long 18
.asciz "Xen"
.balign 4
.quad _start32

.section .boot.text, "ax"
.code32
.global _start32
_start32:
    cli
    cld
    mov %ebx, %esi

    /* Fill 4 page directories: 2048 x 2MiB pages covering 0..4GiB. */
    mov $boot_pd, %edi
    xor %eax, %eax
    mov $2048, %ecx
1:
    mov %eax, %edx
    or $0x83, %edx
    mov %edx, (%edi)
    movl $0, 4(%edi)
    add $0x200000, %eax
    add $8, %edi
    loop 1b

    lgdt boot_gdt_ptr

    mov %cr4, %eax
    or $0xa0, %eax          /* PAE | PGE */
    mov %eax, %cr4

    mov $boot_pml4, %eax
    mov %eax, %cr3

    mov $0xc0000080, %ecx
    rdmsr
    or $0x901, %eax         /* SCE | LME | NXE */
    wrmsr

    mov %cr0, %eax
    or $0x80010001, %eax    /* PG | WP | PE */
    mov %eax, %cr0

    ljmp $0x08, $boot_start64

.code64
boot_start64:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss
    xor %ax, %ax
    mov %ax, %fs
    mov %ax, %gs
    movabs $__boot_stack_top, %rsp
    xor %ebp, %ebp
    mov %esi, %edi
    movabs $kernel_entry, %rax
    call *%rax
2:
    hlt
    jmp 2b

.section .boot.data, "aw"
.balign 4096
.global boot_pml4
boot_pml4:
    .quad boot_pdpt_low + 3
    .fill 255, 8, 0
    .quad boot_pdpt_low + 3     /* 256: HHDM 0xffff800000000000 */
    .fill 254, 8, 0
    .quad boot_pdpt_high + 3    /* 511: kernel image */
boot_pdpt_low:
    .quad boot_pd + 0x0000 + 3
    .quad boot_pd + 0x1000 + 3
    .quad boot_pd + 0x2000 + 3
    .quad boot_pd + 0x3000 + 3
    .fill 508, 8, 0
boot_pdpt_high:
    .fill 510, 8, 0
    .quad boot_pd + 0x0000 + 3
    .quad boot_pd + 0x1000 + 3
boot_pd:
    .fill 2048, 8, 0
boot_gdt:
    .quad 0
    .quad 0x00af9a000000ffff
    .quad 0x00cf92000000ffff
boot_gdt_ptr:
    .word 23
    .long boot_gdt
"#,
    options(att_syntax)
);

#[repr(C, align(4096))]
struct Stack([u8; 64 * 1024]);

#[unsafe(link_section = ".bss")]
#[unsafe(no_mangle)]
static mut __BOOT_STACK: Stack = Stack([0; 64 * 1024]);

core::arch::global_asm!(
    ".global __boot_stack_top",
    ".set __boot_stack_top, {stack} + {size}",
    stack = sym __BOOT_STACK,
    size = const 64 * 1024,
);
