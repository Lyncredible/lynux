# 02 Memory management

- [x] Frame allocator from PVH memmap: bitmap + u16 refcounts (RAM < 4GiB).
- [x] Kernel heap: size classes ≤4KiB from frames; larger = contiguous frames.
- [x] Page-table walk/map/unmap; per-process roots share kernel half (PML4 256..511).
- [x] Drop boot identity map; HHDM at `0xffff800000000000`.
- [x] VMAs, demand paging, COW fork, shared anonymous memory (task 04/06).
- [x] Kernel stacks (64 KB) lie above unmapped holes: an overrun stops the kernel
  (test `kstack`).
