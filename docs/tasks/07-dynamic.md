# 07 Dynamic linking

- [x] PT_INTERP + file-backed private mappings: unmodified distro binaries run.
- [x] `tools/mkrootfs.py`: copies host binaries/trees + `ldd` deps; keeps symlinks and hard links.
- [x] `rootfs/base.txt` manifest; `rootfs/overlay` /etc files.
- [x] Test `dynamic`: dash, bash, zsh (+zsh/system flock), uutils/GNU coreutils, grep, sed, awk, find.
- [x] Fixes found: mincore must return ENOMEM for unmapped ranges (GNU grep probe loop).
