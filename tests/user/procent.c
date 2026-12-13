// /proc/PID entries beyond the basics: modes and owners, personality,
// sched, autogroup, attr/, latency, loginuid/sessionid, coredump_filter,
// projid_map, timers, timerslack_ns (and PR_[GS]ET_TIMERSLACK), mountstats,
// patch_state, arch_status, cpu_resctrl_groups, ksm_*.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// Entries not implemented yet: left out of the listings.
static const char *pending[] = {"map_files", "syscall", "clear_refs", "pagemap", "wchan", "stack", "io", 0};

static int readf(const char *p, char *b, int n) {
    int f = open(p, O_RDONLY);
    if (f < 0) return -errno;
    int r = read(f, b, n - 1);
    int e = errno;
    close(f);
    if (r < 0) return -e;
    b[r] = 0;
    return r;
}
static void cat(const char *p) {
    char b[8192];
    int n = readf(p, b, sizeof b);
    if (n < 0) {
        printf("%s: errno %d\n", p, -n);
        return;
    }
    printf("%s (%d): %s%s", p, n, b, n && b[n - 1] == '\n' ? "" : "\n");
}
static void put(const char *p, const char *v) {
    int f = open(p, O_WRONLY);
    if (f < 0) {
        printf("put %s: open errno %d\n", p, errno);
        return;
    }
    errno = 0;
    int r = write(f, v, strlen(v));
    printf("put %s <- '%s': %d errno %d\n", p, v, r, r < 0 ? errno : 0);
    close(f);
}
static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }
static void ls(const char *p) {
    DIR *d = opendir(p);
    struct dirent *e;
    char *v[128];
    int n = 0;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        int skip = 0;
        for (int i = 0; pending[i]; i++) skip |= !strcmp(pending[i], e->d_name);
        if (skip) continue;
        char q[512];
        struct stat st;
        snprintf(q, sizeof q, "%s/%s", p, e->d_name);
        lstat(q, &st);
        if (asprintf(&v[n], "%s(%o)", e->d_name, st.st_mode & 07777) > 0) n++;
    }
    closedir(d);
    qsort(v, n, sizeof *v, cmp);
    printf("ls %s:", strncmp(p, "/proc/self/task/", 16) ? p : "TASK");
    for (int i = 0; i < n; i++) printf(" %s", v[i]);
    printf("\n");
}
static void nlink(const char *p) {
    struct stat st;
    stat(p, &st);
    printf("%s nlink %lu\n", p, (unsigned long)st.st_nlink);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1) { // after exec: inherited values
        cat("/proc/self/loginuid");
        cat("/proc/self/coredump_filter");
        cat("/proc/self/timerslack_ns");
        cat("/proc/self/personality");
        return 0;
    }
    char p[128];
    ls("/proc/self");
    sprintf(p, "/proc/self/task/%d", getpid());
    ls(p);
    ls("/proc/self/attr");
    ls("/proc/self/attr/smack");
    ls("/proc/self/attr/apparmor");
    nlink("/proc/self/task");
    nlink("/proc/self/attr");
    nlink("/proc/self/fd");
    nlink("/proc/self/ns");

    const char *names[] = {"loginuid", "sessionid", "coredump_filter", "timerslack_ns", "personality",
                           "autogroup", "latency", "patch_state", "cpu_resctrl_groups",
                           "ksm_merging_pages", "ksm_stat", "projid_map", "timers", "attr/current",
                           "attr/prev", "attr/exec", "attr/fscreate", "attr/keycreate",
                           "attr/sockcreate", "attr/apparmor/current", "attr/smack/current", 0};
    for (int i = 0; names[i]; i++) {
        sprintf(p, "/proc/self/%s", names[i]);
        cat(p);
    }
    char b[8192];
    int n = readf("/proc/self/arch_status", b, sizeof b);
    printf("arch_status ok: %d\n", n == 0 || !strncmp(b, "AVX512_elapsed_ms:\t", 19));
    readf("/proc/self/mountstats", b, sizeof b);
    *strchr(b, '\n') = 0;
    printf("mountstats: %s\n", b);

    // sched: header, then "%-45s:%21Ld" (or %14Ld.%06ld) lines.
    readf("/proc/self/sched", b, sizeof b);
    char *l = strtok(b, "\n");
    char want[64], comm[32];
    readf("/proc/self/comm", comm, sizeof comm);
    comm[strcspn(comm, "\n")] = 0;
    sprintf(want, "%s (%d, #threads: 1)", comm, getpid());
    printf("sched header ok: %d\n", !strcmp(l, want));
    printf("sched rule: %zu dashes\n", strlen(strtok(NULL, "\n")));
    printf("sched keys:");
    while ((l = strtok(NULL, "\n"))) {
        char *c = strchr(l, ':');
        if (!strncmp(l, "current_node=", 13) || !strncmp(l, "numa_faults", 11) || !c) {
            printf(" [%.*s]", (int)strcspn(l, "=,"), l);
            continue;
        }
        int k = strcspn(l, " ");
        printf(" %.*s%s", k, l, strlen(l) == 67 && c - l == 45 ? "" : "(BAD)");
        if (!strncmp(l, "policy ", 7) || !strncmp(l, "prio ", 5) || !strncmp(l, "uclamp.max", 10))
            printf("=%ld", strtol(c + 1, NULL, 10));
    }
    printf("\n");
    put("/proc/self/sched", "0");

    // POSIX timers, newest first.
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1, .sigev_value.sival_ptr = (void *)0x1234};
    timer_t t1, t2, t3;
    timer_create(CLOCK_MONOTONIC, &ev, &t1);
    ev.sigev_notify = SIGEV_NONE;
    timer_create(CLOCK_REALTIME, &ev, &t2);
    ev.sigev_notify = SIGEV_THREAD_ID | SIGEV_SIGNAL;
    ev._sigev_un._tid = getpid();
    ev.sigev_signo = SIGUSR2;
    timer_create(CLOCK_BOOTTIME, &ev, &t3);
    timer_delete(t2);
    readf("/proc/self/timers", b, sizeof b);
    char me[32];
    sprintf(me, ".%d\n", getpid());
    // ".PID\n" -> ".SELF\n"
    for (char *q; (q = strstr(b, me));) {
        memmove(q + 6, q + strlen(me), strlen(q + strlen(me)) + 1);
        memcpy(q, ".SELF\n", 6);
    }
    printf("timers:\n%s", b);

    personality(ADDR_NO_RANDOMIZE);
    cat("/proc/self/personality");

    // timerslack_ns and prctl.
    printf("GET_TIMERSLACK %d\n", prctl(PR_GET_TIMERSLACK));
    prctl(PR_SET_TIMERSLACK, 777);
    cat("/proc/self/timerslack_ns");
    prctl(PR_SET_TIMERSLACK, 0);
    cat("/proc/self/timerslack_ns");
    put("/proc/self/timerslack_ns", "123");
    printf("GET_TIMERSLACK %d\n", prctl(PR_GET_TIMERSLACK));
    put("/proc/self/timerslack_ns", "0");
    cat("/proc/self/timerslack_ns");
    put("/proc/self/timerslack_ns", "123\n");
    put("/proc/self/timerslack_ns", "x");
    put("/proc/self/timerslack_ns", "99999999999999999999999");

    put("/proc/self/coredump_filter", "0x3ff");
    cat("/proc/self/coredump_filter");
    put("/proc/self/coredump_filter", "012");
    cat("/proc/self/coredump_filter");
    put("/proc/self/coredump_filter", "zz");
    put("/proc/self/coredump_filter", "-1");
    put("/proc/self/coredump_filter", "4294967296");

    put("/proc/self/autogroup", "5");
    put("/proc/self/latency", "0");
    put("/proc/self/attr/current", "x");
    put("/proc/self/attr/exec", "x");
    put("/proc/self/projid_map", "0 0 1");

    put("/proc/self/loginuid", "x");
    put("/proc/self/loginuid", "1000");
    cat("/proc/self/loginuid");
    cat("/proc/self/sessionid");
    put("/proc/self/loginuid", "1001");
    cat("/proc/self/sessionid");
    put("/proc/self/loginuid", "4294967295");
    cat("/proc/self/loginuid");
    cat("/proc/self/sessionid");
    put("/proc/self/loginuid", "1002");

    if (!fork()) {
        cat("/proc/self/loginuid");
        cat("/proc/self/sessionid");
        cat("/proc/self/coredump_filter");
        cat("/proc/self/timerslack_ns");
        prctl(PR_SET_TIMERSLACK, 0); // the default is the parent's slack
        cat("/proc/self/timerslack_ns");
        // Owners: the task's uid while dumpable; others' timerslack needs CAP_SYS_NICE.
        if (setresuid(1000, 1000, 1000)) printf("setresuid failed\n");
        prctl(PR_SET_DUMPABLE, 1);
        struct stat st, st2;
        stat("/proc/self", &st);
        stat("/proc/self/environ", &st2);
        printf("owner uid %d %d\n", st.st_uid, st2.st_uid);
        put("/proc/self/loginuid", "5");
        put("/proc/self/timerslack_ns", "9");
        put("/proc/1/timerslack_ns", "9");
        cat("/proc/1/timerslack_ns");
        _exit(0);
    }
    wait(NULL);
    if (!fork()) {
        execl("/proc/self/exe", "procent", "child", (char *)0);
        _exit(1);
    }
    wait(NULL);
    puts("TEST PASS procent");
    return 0;
}
