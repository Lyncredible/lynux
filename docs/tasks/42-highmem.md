# 42 RAM above 4 GiB

The boot page tables map physical 0..4 GiB (HHDM, 2 MiB pages), and the frame allocator managed
only that. With more than ~2.75 GiB, q35 puts the rest above 4 GiB, so it was lost.

- `paging::extend_hhdm` maps the rest of RAM into the HHDM with 1 GiB pages (NX), up to 512 GiB
  (one PDPT). Without 1 GiB page support (CPUID pdpe1gb), it stays at 4 GiB.
- `frame::init` manages RAM up to what the HHDM covers. The reported total counts RAM frames
  only, not the PCI hole below 4 GiB.
- Virtio legacy queue PFNs are 32-bit page numbers (16 TiB).

Test `highmem` (QEMU `-m 8G`, `mem=` in `tests/run.py`): MemTotal, then 4 GiB filled and checked
in a process and a forked copy-on-write child.
