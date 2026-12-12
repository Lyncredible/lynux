# 51 Directory-relative extended attributes

The native x86-64 setxattrat, getxattrat, listxattrat and removexattrat
syscalls (463–466) share the existing VFS operations. The value pointer,
size and flags occupy a 16-byte argument structure for set and get.

Compare tests/user/xattrat.c on tmpfs with Linux 7.0.0-48 using
tools/linux-ref.sh and run make test K=xattr for both interfaces. The
tests check relative paths, symlinks, empty and null paths, O_PATH,
binary values, buffer sizing, argument extensions, and dropping IDs
after opening a descriptor. Other filesystems and namespace-specific
attribute policies need additional differential tests.

Follow-up comparison with the same Linux guest covers sticky directory
ownership, FIFO errors, and hiding trusted attributes from callers
without CAP_SYS_ADMIN. The cases mix the fd, pathname and *at interfaces
to check that the same policy applies across them.
