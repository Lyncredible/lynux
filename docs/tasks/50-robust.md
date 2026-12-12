# 50 Robust futexes

The native x86-64 robust-list registration is per thread. Query it with
get_robust_list and walk it before losing the outgoing address space
on thread exit, process exit and exec. Use a bounded walk and honor the
pending entry for interrupted userspace operations.

The same static tests/user/robust.c passed on Lynux and Linux 7.0.0-48
under QEMU/KVM. It checks pointer errors, size, thread and shared mutex
recovery, a timed waiter, and a pending acquisition.

Remaining work includes priority inheritance (PI) and compatibility-mode
robust lists. The non-PI walker skips tagged PI entries.
