#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/syscall.h>

static void small(const char *path) {
    /* One entry per getdents64 call, unlinking an unseen entry midway. */
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    char buf[40];
    int n, i = 0;
    printf("small:");
    while ((n = syscall(SYS_getdents64, fd, buf, sizeof buf)) > 0) {
        struct { unsigned long ino; long off; unsigned short len; unsigned char ty; char name[]; } *d = (void *)buf;
        printf(" %s", d->name);
        if (++i == 3) {
            char p[64];
            snprintf(p, sizeof p, "%s/b", path);
            unlink(p);
            snprintf(p, sizeof p, "%s/new", path);
            close(open(p, O_CREAT | O_WRONLY, 0644));
        }
    }
    printf(" (%d)\n", n);
    close(fd);
}
static void listf(const char *what, const char *allow, const char *path);
static void list(const char *what, const char *path) { listf(what, NULL, path); }
static void listf(const char *what, const char *allow, const char *path) {
    DIR *d = opendir(path);
    printf("%s:", what);
    struct dirent *e;
    while (d && (e = readdir(d))) {
        if (e->d_name[0] >= '0' && e->d_name[0] <= '9' && !strcmp(what, "proc root"))
            { printf(" <pids>"); break; }
        char key[300];
        snprintf(key, sizeof key, " %s ", e->d_name);
        if (allow && !strstr(allow, key))
            continue;
        printf(" %s", e->d_name);
    }
    printf("\n");
    if (d) closedir(d);
}
int main(void) {
    printf("first\n");
    for (int i = 0; i < 12; i++) open("/proc/self/stat", O_RDONLY);
    listf("proc root", " net sys stat locks swaps mounts uptime vmstat cgroups cmdline cpuinfo loadavg meminfo modules sysvipc version pressure softirqs zoneinfo pagetypeinfo iomem ioports irq mtrr scsi bus dynamic_debug buddyinfo diskstats interrupts partitions filesystems self thread-self ", "/proc");
    listf("proc self", " task fd map_files fdinfo ns net environ auxv status personality limits sched autogroup timens_offsets comm syscall cmdline stat statm maps numa_maps mem cwd root exe mounts mountinfo mountstats clear_refs smaps smaps_rollup pagemap attr wchan stack schedstat latency cgroup cpu_resctrl_groups oom_score oom_adj oom_score_adj loginuid sessionid coredump_filter io uid_map gid_map projid_map setgroups timers timerslack_ns patch_state arch_status ksm_merging_pages ksm_stat ", "/proc/self");
    char p[64];
    snprintf(p, sizeof p, "/proc/self/task/%d", getpid());
    listf("proc task", " fd fdinfo ns net environ auxv status personality limits sched comm syscall cmdline stat statm maps children numa_maps mem cwd root exe mounts mountinfo clear_refs smaps smaps_rollup pagemap attr wchan stack schedstat latency cgroup cpu_resctrl_groups oom_score oom_adj oom_score_adj loginuid sessionid io uid_map gid_map projid_map setgroups patch_state arch_status ksm_merging_pages ksm_stat ", p);
    list("proc fd", "/proc/self/fd");
    listf("proc ns", " net uts ipc pid pid_for_children user mnt cgroup time time_for_children ", "/proc/self/ns");
    listf("proc net", " dev tcp udp snmp tcp6 udp6 unix route if_inet6 sockstat sockstat6 ", "/proc/self/net");
    listf("proc sys kernel", " acct cap_last_cap core_pattern core_uses_pid domainname hostname msgmax msgmnb msgmni ngroups_max osrelease ostype perf_cpu_time_max_percent perf_event_max_contexts_per_stack perf_event_max_sample_rate perf_event_max_stack perf_event_mlock_kb perf_event_paranoid pid_max random sem shm_rmid_forced shmall shmmax shmmni ", "/proc/sys/kernel");
    listf("proc sys fs", " dir-notify-enable lease-break-time leases-enable mqueue pipe-max-size pipe-user-pages-hard pipe-user-pages-soft protected_fifos protected_hardlinks protected_regular protected_symlinks ", "/proc/sys/fs");
    mkdir("/sys", 0755);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    listf("sys", " kernel power class devices dev fs bus firmware module ", "/sys");
    listf("sys class", " net block ", "/sys/class");
    listf("sys cpu", " possible offline present online kernel_max cpu0 ", "/sys/devices/system/cpu");
    listf("sys kernel", "  ", "/sys/kernel");
    mkdir("/t", 0755);
    mount("tmpfs", "/t", "tmpfs", 0, NULL);
    const char *names[] = {"c", "a", "b", "zz", "m"};
    for (int i = 0; i < 5; i++) {
        char p[32];
        snprintf(p, sizeof p, "/t/%s", names[i]);
        close(open(p, O_CREAT | O_WRONLY, 0644));
    }
    mkdir("/t/dir", 0755);
    list("tmpfs", "/t");
    rename("/t/a", "/t/a2");
    rename("/t/b", "/t/dir/b");
    rename("/t/dir/b", "/t/b2");
    list("tmpfs renamed", "/t");
    DIR *d = opendir("/t");
    readdir(d); readdir(d); readdir(d);
    long pos = telldir(d);
    struct dirent *e = readdir(d);
    printf("tell: %s", e->d_name);
    seekdir(d, pos);
    printf(" again %s\n", readdir(d)->d_name);
    closedir(d);
    mkdir("/t/s", 0755);
    for (int i = 0; i < 5; i++) {
        char p[32];
        snprintf(p, sizeof p, "/t/s/%s", names[i]);
        close(open(p, O_CREAT | O_WRONLY, 0644));
    }
    small("/t/s");
    mkdir("/t/r", 0755);
    for (int i = 0; i < 5; i++) {
        char p[32];
        snprintf(p, sizeof p, "/t/r/%s", names[i]);
        close(open(p, O_CREAT | O_WRONLY, 0644));
    }
    /* rm -r: unlink each entry once read. */
    int fd = open("/t/r", O_RDONLY | O_DIRECTORY), n;
    char buf[40];
    printf("rm:");
    while ((n = syscall(SYS_getdents64, fd, buf, sizeof buf)) > 0) {
        char *name = buf + 19, p[64];
        printf(" %s", name);
        snprintf(p, sizeof p, "/t/r/%s", name);
        if (name[0] != '.')
            unlink(p);
    }
    close(fd);
    printf(" rmdir %d\n", rmdir("/t/r"));
    /* Close descriptors while listing /proc/self/fd. */
    fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
    printf("fd:");
    while ((n = syscall(SYS_getdents64, fd, buf, sizeof buf)) > 0) {
        char *name = buf + 19;
        printf(" %s", name);
        int v = atoi(name);
        if (name[0] != '.' && v > 4 && v != fd)
            close(v - 1);
    }
    close(fd);
    printf("\n");
    printf("TEST PASS dirorder\n");
    return 0;
}
