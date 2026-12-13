# 59 NUMA memory policy

One node (0), as on a single-node Linux machine.

- [x] set_mempolicy, get_mempolicy: modes, mode flags, node mask encoding
  (maxnode, MAX_NUMNODES=1024, folding for MPOL_F_RELATIVE_NODES), per
  thread and inherited by clone.
- [x] mbind: per-VMA policy (splits mappings; holes give EFAULT).
- [x] set_mempolicy_home_node, migrate_pages, move_pages (status: 0,
  -ENOENT for pages not faulted in, -EFAULT outside mappings).
- [ ] Anonymous read faults map a page instead of the shared zero page, so
  move_pages reports 0 where Linux reports -EFAULT (and RSS counts it).
- [ ] mbind on shared memory sets the policy on the mapping, not on the
  shared object.
- [ ] Linux places [vvar]/[vdso] at the top of the mmap area; Lynux does not,
  which changes what ranges right above the first mmap overlap.

Compare `tools/linux-ref.sh build/user/bin/mempolicy build/rootfs-base.cpio`
with `python3 tests/run.py -k mempolicy`.
