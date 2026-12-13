# 89: Directory listing order

Was: getdents listed every directory by name.

- [x] tmpfs: newest link first (Linux's d_children); a renamed or
  re-linked entry counts as new.
- [x] sysfs: kernfs name-hash order.
- [x] ext2: on-disk order.
- [x] procfs: `/proc` lists its entries by (length, name), then `self`, `thread-self` and the
  PIDs in ascending order. `/proc/PID` and `/proc/PID/task/TID` list in
  tgid_base_stuff order, and `ns` in ns_entries order. `/proc/net` lists by (length, name).
  Sysctl directories list by name.
- [x] Resume positions survive entries being added or removed mid-listing
  (rm -r, closing fds): the cookie is the link sequence, the byte offset,
  the hash, or the fd/PID number.
- Test: `dirorder` (Linux output, filtered to entries both have).
