# 104. tmpfs size and inode limits

- [x] A new tmpfs gets Linux's defaults: a 1777 root and size and
  nr_inodes of half of RAM each (in pages). statfs reports both
  limits; the root counts as one inode.
- [x] nr_inodes (k/m/g suffixes; 0 is unlimited): creating a file,
  directory, symlink, node or O_TMPFILE past it fails with ENOSPC.
- [x] New limits on `mount -o remount` (data string) and fspick
  reconfigure. As Linux: an unlimited size or inode count can't be
  limited afterwards, and a limit can't go below current use (EINVAL,
  with "Cannot retroactively limit ..." or "Too small a size / Too few
  inodes for current use" in the fs context log). mode, uid and gid
  are accepted and ignored on reconfigure. Unknown parameters in the
  data string are EINVAL.
- [x] /proc/mounts, mountinfo and findmnt show the options as Linux's
  shmem_show_options does: size=, nr_inodes=, mode=, uid= and gid= where
  they differ from the defaults, then inode64 (or inode32 when asked
  for). A remount's new size shows. Test `sys-tools` matches Linux's
  output line for line (tests/compare-tools.sh compares it too).
- [ ] huge, mpol, quota and noswap. inode32 and inode64 are accepted
  and ignored, since Lynux inode numbers are always 64-bit.

Test `tmpfslim` prints the same 48 lines under Ubuntu's
7.0.0-44-generic kernel (tools/linux-ref.sh) and Lynux. `mountapi`
covers nr_inodes and limits on fspick for a detached mount.
