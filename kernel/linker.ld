ENTRY(_start32)
KERNEL_VMA = 0xffffffff80000000;

PHDRS {
  boot   PT_LOAD FLAGS(7);
  text   PT_LOAD FLAGS(5);
  rodata PT_LOAD FLAGS(4);
  data   PT_LOAD FLAGS(6);
  note   PT_NOTE FLAGS(4);
}

SECTIONS {
  . = 1M;
  __boot_start = .;
  .note.Xen : { KEEP(*(.note.Xen)) } :boot :note
  .boot : { KEEP(*(.boot.text)) KEEP(*(.boot.data)) } :boot
  . = ALIGN(4K);
  __boot_end = .;

  . += KERNEL_VMA;
  __kernel_start = .;
  .text ALIGN(4K) : AT(ADDR(.text) - KERNEL_VMA) {
    __text_start = .; _text = .; _stext = .; *(.text .text.*) __text_end = .; _etext = .;
  } :text
  .rodata ALIGN(4K) : AT(ADDR(.rodata) - KERNEL_VMA) {
    __rodata_start = .; *(.rodata .rodata.*) *(.data.rel.ro .data.rel.ro.*) *(.got .got.*) __rodata_end = .;
  } :rodata
  .data ALIGN(4K) : AT(ADDR(.data) - KERNEL_VMA) { __data_start = .; _sdata = .; *(.data .data.*) __data_end = .; _edata = .; } :data
  .bss ALIGN(4K) : AT(ADDR(.bss) - KERNEL_VMA) { __bss_start = .; *(.bss .bss.*) *(COMMON) __bss_end = .; __bss_stop = .; } :data
  . = ALIGN(4K);
  __kernel_end = .;
  _end = .;

  /DISCARD/ : { *(.comment) *(.note.GNU-stack) *(.eh_frame) *(.eh_frame_hdr) }
}
