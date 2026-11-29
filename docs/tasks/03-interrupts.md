# 03 Interrupts & timer

- [x] GDT with Linux selector layout (user CS 0x33, DS 0x2b), TSS with IST1 for #DF.
- [x] IDT: 256 16-byte stubs → `trap_common` → `trap_handler(&mut TrapFrame)`; swapgs on user entry.
- [x] 8259 PIC remapped to 0x20; PIT at 1000 Hz; COM1 RX IRQ4.
- [x] TSC calibrated via PIT ch2; CMOS RTC → wall clock.
- [ ] LAPIC/IOAPIC (only if needed for PCI IRQs; networking polls for now).
