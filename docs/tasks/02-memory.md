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
- [x] mremap over several mappings moves each on its own (test `remapmany`); it put
  all their pages under the first, which made read-only file pages writable.
- [x] Crafted programs can't stop the kernel (test `badelf`), nor can a return to an
  address the CPU refuses (`badrip`).
- [x] What may never be written stays so when remap_file_pages makes it again, and
  after a read-only shmat (test `rokept`); frames count 32 bits of references
  (`manyrefs`).
- [x] A system call whose memory goes away while it copies gets EFAULT, not a panic
  (`uaccess::fixup`, test `copyrace`).
- [x] vm.max_map_count, vm.mmap_min_addr, and advice on locked or another's memory
  (tests `maproom`, `maplimits`); merging after a fork or mremap (`forkmerge`).
- [x] A page keeps a reference from the file's lock to the page table, so truncating at
  that moment doesn't free it (test `pagecut`).
- [x] Truncating a file or punching a hole takes its pages from every mapping (test
  `cutmap`, `cutrace`, `cutexit`).
- [ ] Shared futexes are known by their page's address, which another page can have later.
- [x] tmpfs keeps only the pages a file has, so far ones cost nothing; SEEK_DATA and
  SEEK_HOLE there (test `sparse`).
- [x] Guard pages (MADV_GUARD_INSTALL and REMOVE), kept as ranges per address
  space; MADV_REMOVE punches the file. Tests: `guard`, `guard2`, `madvrm`
  (match Linux).
- [ ] The PAGEMAP_SCAN ioctl is missing.
- [ ] cs and ss of a signal frame or a tracer are ignored.
- [ ] vm.overcommit_memory does nothing: memory beyond all RAM can be mapped.
