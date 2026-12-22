// Linux's number parsing on /proc/sys writes (proc_dointvec and kin): on a
// one-int entry (debug/exception-trace) and a four-int one (kernel/printk),
// leading zeros, signs, overflow, bases, spaces and extra values; then the
// range of every writable number entry, found by bisection (entries whose
// range follows another entry's left out).
#include <errno.h>
#include <stdint.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void tryw(const char *p, const char *v) {
    char now[64] = {0};
    int fd = open(p, O_RDWR);
    ssize_t r = write(fd, v, strlen(v));
    int e = errno;
    pread(fd, now, sizeof now - 1, 0);
    now[strcspn(now, "\n")] = 0;
    close(fd);
    char vv[48];
    snprintf(vv, sizeof vv, "%s", v);
    for (char *c = vv; *c; c++)
        if (*c == '\n')
            *c = '|';
    printf("%s <- [%s]: %zd errno %d, now [%s]\n", strrchr(p, '/') + 1, vv, r, r < 0 ? e : 0, now);
}

static const char *N[] = {
    "abi/vsyscall32",
    "debug/exception-trace",
    "debug/kprobes-optimization",
    "dev/hpet/max-user-freq",
    "dev/raid/speed_limit_max",
    "dev/raid/speed_limit_min",
    "dev/raid/sync_io_depth",
    "dev/scsi/logging_level",
    "dev/tty/ldisc_autoload",
    "fs/aio-max-nr",
    "fs/dentry-negative",
    "fs/file-max",
    "fs/mount-max",
    "fs/overflowgid",
    "fs/overflowuid",
    "fs/suid_dumpable",
    "fs/epoll/max_user_watches",
    "fs/inotify/max_queued_events",
    "fs/inotify/max_user_instances",
    "fs/inotify/max_user_watches",
    "fs/fanotify/max_queued_events",
    "fs/fanotify/max_user_groups",
    "fs/fanotify/max_user_marks",
    "fs/fanotify/watchdog_timeout",
    "fs/verity/require_signatures",
    "kernel/acpi_video_flags",
    "kernel/auto_msgmni",
    "kernel/bpf_stats_enabled",
    "kernel/core_file_note_size_limit",
    "kernel/core_pipe_limit",
    "kernel/core_sort_vma",
    "kernel/ctrl-alt-del",
    "kernel/dmesg_restrict",
    "kernel/firmware_config/force_sysfs_fallback",
    "kernel/firmware_config/ignore_sysfs_fallback",
    "kernel/ftrace_enabled",
    "kernel/hardlockup_all_cpu_backtrace",
    "kernel/hardlockup_panic",
    "kernel/hung_task_all_cpu_backtrace",
    "kernel/hung_task_check_count",
    "kernel/hung_task_check_interval_secs",
    "kernel/hung_task_panic",
    "kernel/hung_task_timeout_secs",
    "kernel/hung_task_warnings",
    "kernel/io_delay_type",
    "kernel/io_uring_disabled",
    "kernel/io_uring_group",
    "kernel/kexec_load_limit_panic",
    "kernel/kexec_load_limit_reboot",
    "kernel/kptr_restrict",
    "kernel/latencytop",
    "kernel/max_lock_depth",
    "kernel/max_rcu_stall_to_panic",
    "kernel/nmi_watchdog",
    "kernel/numa_balancing",
    "kernel/oops_all_cpu_backtrace",
    "kernel/oops_limit",
    "kernel/overflowgid",
    "kernel/overflowuid",
    "kernel/panic",
    "kernel/panic_on_io_nmi",
    "kernel/panic_on_oops",
    "kernel/panic_on_rcu_stall",
    "kernel/panic_on_unrecovered_nmi",
    "kernel/panic_on_warn",
    "kernel/panic_print",
    "kernel/print-fatal-signals",
    "kernel/printk",
    "kernel/printk_delay",
    "kernel/printk_ratelimit",
    "kernel/printk_ratelimit_burst",
    "kernel/sched_autogroup_enabled",
    "kernel/sched_cfs_bandwidth_slice_us",
    "kernel/sched_schedstats",
    "kernel/sched_util_clamp_min",
    "kernel/sched_util_clamp_min_rt_default",
    "kernel/soft_watchdog",
    "kernel/softlockup_all_cpu_backtrace",
    "kernel/softlockup_panic",
    "kernel/split_lock_mitigate",
    "kernel/stack_tracer_enabled",
    "kernel/sysctl_writes_strict",
    "kernel/sysrq",
    "kernel/task_delayacct",
    "kernel/timer_migration",
    "kernel/traceoff_on_warning",
    "kernel/unknown_nmi_panic",
    "kernel/unprivileged_userns_clone",
    "kernel/user_events_max",
    "kernel/warn_limit",
    "kernel/watchdog",
    "kernel/watchdog_thresh",
    "kernel/keys/gc_delay",
    "kernel/keys/maxbytes",
    "kernel/keys/maxkeys",
    "kernel/keys/persistent_keyring_expiry",
    "kernel/keys/root_maxbytes",
    "kernel/keys/root_maxkeys",
    "kernel/pty/max",
    "kernel/pty/reserve",
    "user/max_cgroup_namespaces",
    "user/max_fanotify_groups",
    "user/max_fanotify_marks",
    "user/max_inotify_instances",
    "user/max_inotify_watches",
    "user/max_ipc_namespaces",
    "user/max_mnt_namespaces",
    "user/max_net_namespaces",
    "user/max_pid_namespaces",
    "user/max_time_namespaces",
    "user/max_user_namespaces",
    "user/max_uts_namespaces",
    "kernel/modules_disabled",
    "kernel/kexec_load_disabled",
};
static int fd;
static char old[128];

static void fmt(char *b, __int128 v) {
    char t[64];
    int n = 0, k = 0;
    unsigned __int128 u = v < 0 ? -v : v;
    do
        t[n++] = '0' + (int)(u % 10);
    while (u /= 10);
    if (v < 0)
        b[k++] = '-';
    while (n)
        b[k++] = t[--n];
    b[k] = 0;
}

static int ok(__int128 v) {
    char b[64];
    fmt(b, v);
    ssize_t r = pwrite(fd, b, strlen(b), 0);
    if (r > 0 && pwrite(fd, old, strlen(old), 0) < 0)
        printf("restore failed\n");
    return r > 0;
}

static void range(const char *name) {
    char p[128], a[64], b[64];
    snprintf(p, sizeof p, "/proc/sys/%s", name);
    fd = open(p, O_RDWR);
    memset(old, 0, sizeof old);
    if (fd < 0 || pread(fd, old, sizeof old - 1, 0) < 0) {
        printf("%s: unreadable\n", name);
        return;
    }
    old[strcspn(old, "\n")] = 0;
    long long cur = 0;
    sscanf(old, "%lld", &cur);
    if (!ok(cur)) {
        printf("%s: current rejected\n", name);
        close(fd);
        return;
    }
    __int128 lo = cur, hi = (__int128)1 << 64;
    if (ok(hi))
        lo = hi;
    else
        while (hi - lo > 1) {
            __int128 m = lo + (hi - lo) / 2;
            if (ok(m))
                lo = m;
            else
                hi = m;
        }
    fmt(b, lo);
    lo = -((__int128)1 << 63) - 1;
    hi = cur;
    if (ok(lo))
        hi = lo;
    else
        while (hi - lo > 1) {
            __int128 m = lo + (hi - lo) / 2;
            if (ok(m))
                hi = m;
            else
                lo = m;
        }
    fmt(a, hi);
    printf("%s: %s..%s\n", name, a, b);
    close(fd);
}

int main(void) {
    const char *p = "/proc/sys/debug/exception-trace";
    const char *v[] = {"007\n", "+5\n", "-0\n", "2147483647\n", "2147483648\n", "-2147483648\n",
                       "-2147483649\n", "99999999999999999999\n", "0x10\n", "  12  \n", "5 6\n", "5\n6\n",
                       "1a\n", "", "\n", "-\n", "4294967295\n", "010\n", "08\n", "0X1f\n", "-0x10\n", "1"};
    for (int i = 0; i < 22; i++)
        tryw(p, v[i]);
    const char *q = "/proc/sys/kernel/printk";
    // A bad value after good ones: Linux stores those and fails.
    const char *w[] = {"1 2\n", "01 02 03 04\n", "1 2 3 4 5\n", "2 3 x\n", "5 2147483648\n", "4 4 1 7\n"};
    for (int i = 0; i < 6; i++)
        tryw(q, w[i]);
    for (unsigned i = 0; i < sizeof N / sizeof *N; i++)
        range(N[i]);
    printf("TEST PASS sysint\n");
    return 0;
}
