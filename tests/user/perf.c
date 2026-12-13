// perf_event_open(2): attribute checks, software counting events, read
// formats, groups, ioctls, inherit, enable_on_exec, prctl, permissions.
// Output is compared verbatim with Linux (tools/linux-ref.sh).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)

static long peo(struct perf_event_attr *a, int pid, int cpu, int g, unsigned long f) {
    return syscall(SYS_perf_event_open, a, pid, cpu, g, f);
}

static struct perf_event_attr sw(int cfg) {
    struct perf_event_attr a;
    memset(&a, 0, sizeof a);
    a.size = sizeof a;
    a.type = PERF_TYPE_SOFTWARE;
    a.config = cfg;
    return a;
}

// "ok" or the errno of an open that is expected to be checked.
static void try(const char *what, struct perf_event_attr *a, int pid, int cpu, int g, unsigned long f) {
    errno = 0;
    long fd = peo(a, pid, cpu, g, f);
    if (fd >= 0) {
        printf("%s: ok\n", what);
        close(fd);
    } else {
        printf("%s: errno %d\n", what, errno);
    }
}

static void spin(long n) {
    for (volatile long i = 0; i < n; i++);
}

static uint64_t val(int fd) {
    uint64_t v[16];
    CHECK(read(fd, v, sizeof v) >= 8);
    return v[0];
}

static void checks(void) {
    struct perf_event_attr a = sw(PERF_COUNT_SW_TASK_CLOCK);
    try("no task no cpu", &a, -1, -1, -1, 0);
    try("bad flags", &a, 0, -1, -1, 16);
    try("cpu too big", &a, 0, 4096, -1, 0);
    try("cpu -2", &a, 0, -2, -1, 0);
    try("no pid", &a, 99999, -1, -1, 0);
    try("bad group fd", &a, 0, -1, 1000, 0);
    try("group not perf", &a, 0, -1, 0, 0);
    errno = 0;
    printf("null attr: errno %d\n", peo(NULL, 0, -1, -1, 0) < 0 ? errno : 0);
    a.size = 63;
    try("size 63", &a, 0, -1, -1, 0);
    printf("size written %u\n", a.size);
    static char big[8192];
    memcpy(big, &a, sizeof a);
    struct perf_event_attr *b = (void *)big;
    b->size = 200;
    try("size 200 zero tail", b, 0, -1, -1, 0);
    big[150] = 1;
    try("size 200 nonzero tail", b, 0, -1, -1, 0);
    printf("size written %u\n", b->size);
    b->size = 4097;
    big[150] = 0;
    try("size 4097", b, 0, -1, -1, 0);
    a = sw(1);
    a.size = 0;
    try("size 0", &a, 0, -1, -1, 0);
    a = sw(1); a.read_format = 1 << 5; try("read_format bit 5", &a, 0, -1, -1, 0);
    a = sw(12); try("sw config 12", &a, 0, -1, -1, 0);
    a = sw(1); a.type = 100; try("type 100", &a, 0, -1, -1, 0);
    a = sw(1); a.inherit = 1; a.read_format = PERF_FORMAT_GROUP; try("inherit group", &a, 0, -1, -1, 0);
    a = sw(1); a.freq = 1; a.sample_freq = 1000000000; try("freq too high", &a, 0, -1, -1, 0);
    a = sw(1); a.freq = 1; a.sample_freq = 1000; try("freq 1000", &a, 0, -1, -1, 0);
    a = sw(1); a.sample_type = 1ULL << 30; try("sample_type bit 30", &a, 0, -1, -1, 0);
    a = sw(1); a.exclude_user = a.exclude_kernel = a.exclude_hv = 1; try("exclude all", &a, 0, -1, -1, 0);
    a = sw(1); a.__reserved_1 = 1; try("reserved", &a, 0, -1, -1, 0);
    a = sw(1); a.sample_period = 1ULL << 63; try("period bit 63", &a, 0, -1, -1, 0);
    a = sw(1); try("FD_OUTPUT", &a, 0, -1, -1, PERF_FLAG_FD_OUTPUT);
    try("FD_NO_GROUP", &a, 0, -1, -1, PERF_FLAG_FD_NO_GROUP);
    try("PID_CGROUP cpu -1", &a, 0, -1, -1, PERF_FLAG_PID_CGROUP);
    try("pid 0 cpu 0", &a, 0, 0, -1, 0);
    a.pinned = a.exclusive = 1; try("pinned exclusive", &a, 0, -1, -1, 0);
    a = sw(1); a.sigtrap = 1; try("sigtrap", &a, 0, -1, -1, 0);
    a.remove_on_exec = 1; try("sigtrap remove_on_exec", &a, 0, -1, -1, 0);
    a = sw(1); a.aux_output = 1; try("aux_output", &a, 0, -1, -1, 0);
    a = sw(1); a.inherit_thread = 1; try("inherit_thread", &a, 0, -1, -1, 0);
    a.inherit = 1; try("inherit inherit_thread", &a, 0, -1, -1, 0);
    a = sw(1); a.inherit = 1; a.read_format = PERF_FORMAT_GROUP; a.sample_type = PERF_SAMPLE_READ; a.sample_period = 1000;
    try("inherit group sample_read", &a, 0, -1, -1, 0);
    a = sw(1); a.use_clockid = 1; a.clockid = 99; try("clockid 99", &a, 0, -1, -1, 0);
    a.clockid = CLOCK_MONOTONIC; try("clockid monotonic", &a, 0, -1, -1, 0);
    a = sw(1); a.sample_type = PERF_SAMPLE_BRANCH_STACK; a.sample_period = 1; try("branch stack", &a, 0, -1, -1, 0);
    a.branch_sample_type = PERF_SAMPLE_BRANCH_ANY | PERF_SAMPLE_BRANCH_USER; try("branch stack any", &a, 0, -1, -1, 0);
    a = sw(1); a.sample_type = PERF_SAMPLE_CALLCHAIN; a.sample_max_stack = 200; try("max stack 200", &a, 0, -1, -1, 0);
    a = sw(1); a.sample_type = PERF_SAMPLE_REGS_USER; a.sample_regs_user = 1ULL << 40; try("regs xmm", &a, 0, -1, -1, 0);
    a.sample_regs_user = 0; try("regs none", &a, 0, -1, -1, 0);
    a.sample_regs_user = 0xff; try("regs 0xff", &a, 0, -1, -1, 0);
    a = sw(1); a.sample_type = PERF_SAMPLE_STACK_USER; a.sample_stack_user = 13; try("stack user 13", &a, 0, -1, -1, 0);
    a.sample_stack_user = 8192; try("stack user 8192", &a, 0, -1, -1, 0);
    a = sw(1); a.mmap = a.comm = a.task = 1; a.wakeup_events = 1; try("side-band bits", &a, 0, -1, -1, 0);
    puts("checks ok");
}

static void counting(void) {
    struct perf_event_attr a = sw(PERF_COUNT_SW_TASK_CLOCK);
    a.read_format = PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING | PERF_FORMAT_ID | PERF_FORMAT_LOST;
    int fd = peo(&a, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
    CHECK(fd >= 0);
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    char l[64] = {0}, p[64];
    sprintf(p, "/proc/self/fd/%d", fd);
    CHECK(readlink(p, l, 63) > 0);
    printf("link %s\n", l);
    struct stat st;
    CHECK(fstat(fd, &st) == 0);
    printf("mode %o\n", st.st_mode);
    uint64_t v[8];
    errno = 0;
    ssize_t n = read(fd, v, 32);
    printf("read 32: %zd errno %d\n", n, errno);
    printf("read 64: %zd\n", read(fd, v, 64));
    spin(20000000);
    CHECK(read(fd, v, 64) == 40);
    printf("value>0 %d enabled==running %d value~enabled %d\n", v[0] > 0, v[1] == v[2], v[0] <= v[1] + 1000000);
    uint64_t id = 0;
    CHECK(ioctl(fd, PERF_EVENT_IOC_ID, &id) == 0);
    printf("id matches %d lost %llu\n", id == v[3], (unsigned long long)v[4]);
    errno = 0;
    n = write(fd, v, 8);
    printf("write: %zd errno %d\n", n, errno);
    errno = 0;
    long off = lseek(fd, 0, SEEK_SET);
    printf("lseek: %ld errno %d\n", off, errno);
    struct pollfd pf = {fd, POLLIN, 0};
    int pr = poll(&pf, 1, 0);
    printf("poll %d revents %x\n", pr, pf.revents);
    // Disabled: the value holds; reset zeroes it.
    CHECK(ioctl(fd, PERF_EVENT_IOC_DISABLE, 0) == 0);
    uint64_t v1 = val(fd);
    spin(5000000);
    printf("disabled holds %d\n", val(fd) == v1);
    CHECK(ioctl(fd, PERF_EVENT_IOC_RESET, 0) == 0);
    printf("reset %llu\n", (unsigned long long)val(fd));
    CHECK(ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) == 0);
    spin(5000000);
    printf("enabled grows %d\n", val(fd) > 0);
    // ioctls on a counting event.
    uint64_t per = 1000;
    struct { const char *n; unsigned long req; long arg; } io[] = {
        {"refresh 1", PERF_EVENT_IOC_REFRESH, 1},
        {"period", PERF_EVENT_IOC_PERIOD, (long)&per},
        {"set_output -1", PERF_EVENT_IOC_SET_OUTPUT, -1L},
        {"set_filter", PERF_EVENT_IOC_SET_FILTER, (long)"x"},
        {"pause_output", PERF_EVENT_IOC_PAUSE_OUTPUT, 1},
        {"unknown", 0x2400 + 99, 0},
        {"enable flag 2", PERF_EVENT_IOC_ENABLE, 2},
    };
    for (unsigned i = 0; i < sizeof io / sizeof io[0]; i++) {
        errno = 0;
        int r = ioctl(fd, io[i].req, io[i].arg);
        printf("ioctl %s: %d errno %d\n", io[i].n, r, r < 0 ? errno : 0);
    }
    // A sampling event counts too; refresh and period apply.
    a = sw(PERF_COUNT_SW_TASK_CLOCK);
    a.sample_period = 100000;
    int sp = peo(&a, 0, -1, -1, 0);
    CHECK(sp >= 0);
    printf("sampling read %zd\n", read(sp, v, 8));
    per = 200000;
    int r1 = ioctl(sp, PERF_EVENT_IOC_REFRESH, 1);
    int r2 = ioctl(sp, PERF_EVENT_IOC_PERIOD, &per);
    printf("sampling refresh %d period %d\n", r1, r2);
    per = 0;
    errno = 0;
    r1 = ioctl(sp, PERF_EVENT_IOC_PERIOD, &per);
    printf("period 0: %d errno %d\n", r1, errno);
    close(sp);
    // prctl stops and restarts the events this task opened.
    CHECK(prctl(PR_TASK_PERF_EVENTS_DISABLE) == 0);
    v1 = val(fd);
    spin(5000000);
    printf("prctl disable holds %d\n", val(fd) == v1);
    CHECK(prctl(PR_TASK_PERF_EVENTS_ENABLE) == 0);
    spin(5000000);
    printf("prctl enable grows %d\n", val(fd) > v1);
    close(fd);
    // Software event sources.
    a = sw(PERF_COUNT_SW_PAGE_FAULTS);
    int pf_fd = peo(&a, 0, -1, -1, 0);
    a = sw(PERF_COUNT_SW_PAGE_FAULTS_MIN);
    int pfmin = peo(&a, 0, -1, -1, 0);
    a = sw(PERF_COUNT_SW_PAGE_FAULTS_MAJ);
    int pfmaj = peo(&a, 0, -1, -1, 0);
    a = sw(PERF_COUNT_SW_CONTEXT_SWITCHES);
    int cs = peo(&a, 0, -1, -1, 0);
    a = sw(PERF_COUNT_SW_CPU_MIGRATIONS);
    int mig = peo(&a, 0, -1, -1, 0);
    a = sw(PERF_COUNT_SW_DUMMY);
    int dummy = peo(&a, 0, -1, -1, 0);
    CHECK(pf_fd >= 0 && pfmin >= 0 && pfmaj >= 0 && cs >= 0 && mig >= 0 && dummy >= 0);
    char *m = mmap(NULL, 100 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 100; i++) m[i * 4096] = 1;
    for (int i = 0; i < 5; i++) usleep(1000);
    cpu_set_t set;
    for (int c = 0; c < 2; c++) {
        CPU_ZERO(&set);
        CPU_SET(c, &set);
        sched_setaffinity(0, sizeof set, &set);
        usleep(1000);
    }
    CPU_ZERO(&set);
    for (int c = 0; c < CPU_SETSIZE; c++) CPU_SET(c, &set);
    sched_setaffinity(0, sizeof set, &set);
    uint64_t f = val(pf_fd), fmin = val(pfmin), fmaj = val(pfmaj);
    printf("faults >=100 %d min+maj %d maj %llu\n", f >= 100, f == fmin + fmaj || f == fmin + fmaj + 1, (unsigned long long)fmaj);
    int smp = sysconf(_SC_NPROCESSORS_ONLN) > 1;
    printf("cs >=5 %d migrations %d dummy %llu\n", val(cs) >= 5, smp ? val(mig) >= 1 : val(mig) == 0, (unsigned long long)val(dummy));
    close(pf_fd); close(pfmin); close(pfmaj); close(cs); close(mig); close(dummy);
    puts("counting ok");
}

static void groups(void) {
    struct perf_event_attr g = sw(PERF_COUNT_SW_TASK_CLOCK);
    g.read_format = PERF_FORMAT_GROUP | PERF_FORMAT_ID | PERF_FORMAT_TOTAL_TIME_ENABLED;
    g.disabled = 1;
    int lead = peo(&g, 0, -1, -1, 0);
    struct perf_event_attr m = sw(PERF_COUNT_SW_CONTEXT_SWITCHES);
    m.read_format = g.read_format;
    int mem = peo(&m, 0, -1, lead, 0);
    CHECK(lead >= 0 && mem >= 0);
    try("member of member", &m, 0, -1, mem, 0);
    pid_t other = fork();
    if (!other) {
        pause();
        _exit(0);
    }
    try("member on other task", &m, other, -1, lead, 0);
    kill(other, SIGKILL);
    waitpid(other, NULL, 0);
    struct perf_event_attr inh = m;
    inh.inherit = 1;
    inh.read_format = 0;
    try("inherit mismatch", &inh, 0, -1, lead, 0);
    uint64_t b[8];
    errno = 0;
    ssize_t n = read(lead, b, 40);
    printf("read 40: %zd errno %d\n", n, errno);
    n = read(lead, b, 64);
    printf("read 64: %zd nr %llu\n", n, (unsigned long long)b[0]);
    printf("disabled group: %llu %llu\n", (unsigned long long)b[2], (unsigned long long)b[4]);
    // A member alone enabled does not count while the leader is disabled.
    CHECK(ioctl(mem, PERF_EVENT_IOC_ENABLE, 0) == 0);
    usleep(2000);
    CHECK(read(lead, b, 64) > 0);
    printf("member only: %llu\n", (unsigned long long)b[4]);
    CHECK(ioctl(lead, PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP) == 0);
    usleep(2000);
    spin(1000000);
    CHECK(ioctl(lead, PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP) == 0);
    CHECK(read(lead, b, 64) > 0);
    uint64_t id0, id1;
    ioctl(lead, PERF_EVENT_IOC_ID, &id0);
    ioctl(mem, PERF_EVENT_IOC_ID, &id1);
    printf("group counts %d %d ids %d %d\n", b[2] > 0, b[4] > 0, b[3] == id0, b[5] == id1);
    uint64_t c[8];
    n = read(mem, c, 64);
    printf("member read: %zd same %d\n", n, !memcmp(b, c, 48));
    CHECK(ioctl(lead, PERF_EVENT_IOC_RESET, PERF_IOC_FLAG_GROUP) == 0);
    CHECK(read(lead, b, 64) > 0);
    printf("group reset %llu %llu\n", (unsigned long long)b[2], (unsigned long long)b[4]);
    close(mem);
    printf("after member close: %zd\n", read(lead, b, 64));
    close(lead);
    puts("groups ok");
}

static void inherit(void) {
    uint64_t before;
    int s;
    struct perf_event_attr a = sw(PERF_COUNT_SW_TASK_CLOCK);
    a.inherit = 1;
    int ifd = peo(&a, 0, -1, -1, 0);
    a.inherit = 0;
    int nfd = peo(&a, 0, -1, -1, 0);
    CHECK(ifd >= 0 && nfd >= 0);
    before = val(ifd);
    uint64_t nbefore = val(nfd);
    pid_t c = fork();
    if (!c) {
        spin(50000000);
        _exit(0);
    }
    waitpid(c, &s, 0);
    printf("inherit counts child %d\n", val(ifd) - before > 20000000);
    printf("no inherit skips child %d\n", val(nfd) - nbefore < 20000000);
    close(ifd);
    close(nfd);
    // Counting another process; its exit freezes the value.
    int pp[2];
    CHECK(pipe(pp) == 0);
    c = fork();
    if (!c) {
        char x;
        if (read(pp[0], &x, 1) != 1) _exit(2);
        spin(5000000);
        _exit(0);
    }
    a = sw(PERF_COUNT_SW_TASK_CLOCK);
    int t = peo(&a, c, -1, -1, 0);
    CHECK(t >= 0);
    CHECK(write(pp[1], "x", 1) == 1);
    waitpid(c, &s, 0);
    uint64_t v1 = val(t);
    usleep(1000);
    printf("other task %d frozen %d\n", v1 > 0, val(t) == v1);
    try("reaped pid", &a, c, -1, -1, 0);
    close(t);
    // enable_on_exec: a disabled event starts when the task execs.
    CHECK(pipe(pp) == 0);
    c = fork();
    if (!c) {
        char x;
        if (read(pp[0], &x, 1) != 1) _exit(2);
        execl("/proc/self/exe", "perf", "spin", (char *)NULL);
        _exit(1);
    }
    a = sw(PERF_COUNT_SW_TASK_CLOCK);
    a.disabled = 1;
    a.enable_on_exec = 1;
    int e = peo(&a, c, -1, -1, 0);
    a.enable_on_exec = 0;
    int d = peo(&a, c, -1, -1, 0);
    CHECK(e >= 0 && d >= 0);
    CHECK(write(pp[1], "x", 1) == 1);
    waitpid(c, &s, 0);
    printf("enable_on_exec %d stays disabled %llu\n", val(e) > 0, (unsigned long long)val(d));
    close(e);
    close(d);
    puts("inherit ok");
}

static void cpuwide(void) {
    struct perf_event_attr a = sw(PERF_COUNT_SW_CPU_CLOCK);
    int c0 = peo(&a, -1, 0, -1, 0);
    a = sw(PERF_COUNT_SW_CONTEXT_SWITCHES);
    int cs = peo(&a, -1, 0, -1, 0);
    CHECK(c0 >= 0 && cs >= 0);
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    sched_setaffinity(0, sizeof set, &set);
    for (int i = 0; i < 10; i++) usleep(2000);
    printf("cpu clock %d cpu switches %d\n", val(c0) > 15000000, val(cs) >= 10);
    close(c0);
    close(cs);
    // Unprivileged with perf_event_paranoid 2.
    FILE *f = fopen("/proc/sys/kernel/perf_event_paranoid", "r+");
    CHECK(f);
    int old;
    CHECK(fscanf(f, "%d", &old) == 1);
    fclose(f);
    f = fopen("/proc/sys/kernel/perf_event_paranoid", "w");
    CHECK(f && fprintf(f, "2\n") > 0 && fclose(f) == 0);
    const char *ctl[] = {"perf_event_max_sample_rate", "perf_event_max_stack", "perf_event_max_contexts_per_stack"};
    for (int i = 0; i < 3; i++) {
        char p[128], b[32] = {0};
        sprintf(p, "/proc/sys/kernel/%s", ctl[i]);
        f = fopen(p, "r");
        CHECK(f && fgets(b, sizeof b, f));
        fclose(f);
        printf("%s %s", ctl[i], b);
    }
    if (!fork()) {
        CHECK(setgid(65534) == 0 && setuid(65534) == 0);
        a = sw(PERF_COUNT_SW_TASK_CLOCK);
        try("user kernel counting", &a, 0, -1, -1, 0);
        try("user cpu-wide", &a, -1, 0, -1, 0);
        try("user other process", &a, 1, -1, -1, 0);
        a.exclude_kernel = 1;
        try("user exclude_kernel", &a, 0, -1, -1, 0);
        try("user cpu-wide exclude_kernel", &a, -1, 0, -1, 0);
        try("user other exclude_kernel", &a, 1, -1, -1, 0);
        a.namespaces = 1;
        try("user namespaces", &a, 0, -1, -1, 0);
        FILE *w = fopen("/proc/sys/kernel/perf_event_paranoid", "w");
        printf("user writes paranoid: %s\n", w ? "yes" : "no");
        _exit(0);
    }
    wait(NULL);
    f = fopen("/proc/sys/kernel/perf_event_paranoid", "w");
    CHECK(f && fprintf(f, "%d\n", old) > 0 && fclose(f) == 0);
    puts("cpu ok");
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "spin")) {
        spin(5000000);
        return 0;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    checks();
    counting();
    groups();
    inherit();
    cpuwide();
    puts("TEST PASS perf");
    return 0;
}
