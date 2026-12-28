# 02 Memory management

- [x] Frame allocator from PVH memmap: bitmap + u16 refcounts (RAM < 4GiB).
- [x] Kernel heap: size classes ≤4KiB from frames; larger = contiguous frames,
  or single ones mapped together when memory is in small pieces (test `pieces`).
- [x] Page-table walk/map/unmap; per-process roots share kernel half (PML4 256..511).
- [x] Drop boot identity map; HHDM at `0xffff800000000000`.
- [x] VMAs, demand paging, COW fork, shared anonymous memory (task 04/06).
- [x] Kernel stacks (64 KB) lie above unmapped holes: an overrun stops the kernel
  (test `kstack`). Unused ones are given back when there are many, or no memory.
- [ ] The stacks the CPUs start on, and idle on, have no such hole.
- [x] Addresses and lengths past the end of user memory, and sums that wrap, are
  refused as on Linux by the calls that take them (test `farmem`).
- [ ] vm.overcommit_memory does nothing: memory beyond all RAM can be mapped.
