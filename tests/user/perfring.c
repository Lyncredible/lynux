// perf_event_open ring buffers: mmap rules, the user page, and samples
// from software events (page faults, cpu-clock), lost records, poll.
#define _GNU_SOURCE
#include <errno.h>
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
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PG 4096
static long peo(struct perf_event_attr *a, int pid, int cpu, int group, unsigned long fl) {
    return syscall(SYS_perf_event_open, a, pid, cpu, group, fl);
}
static struct perf_event_attr sw(int cfg) {
    struct perf_event_attr a = {0};
    a.size = sizeof a;
    a.type = PERF_TYPE_SOFTWARE;
    a.config = cfg;
    a.disabled = 1;
    a.exclude_kernel = 1;
    a.exclude_hv = 1;
    return a;
}
static const char *en(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static void trymap(const char *what, int fd, size_t len, int prot, int fl, off_t off) {
    void *p = mmap(NULL, len, prot, fl, fd, off);
    printf("%s: %s\n", what, p == MAP_FAILED ? strerrorname_np(errno) : "ok");
    if (p != MAP_FAILED)
        munmap(p, len);
}

// Walk the records in [tail, head) of a ring of `size` bytes.
struct stats {
    int samples, lost_recs, other, bad;
    uint64_t lost, first_time, last_time;
    int in_range, ip_ok, pid_ok, cpu_ok, period1, id_ok, misc_user;
};
static uint64_t ev_id;
static void walk(struct perf_event_mmap_page *u, char *data, uint64_t size, uint64_t tail, uint64_t head,
                 uint64_t st, char *lo, char *hi, struct stats *s) {
    memset(s, 0, sizeof *s);
    while (tail < head) {
        struct perf_event_header h;
        char rec[4096];
        for (unsigned i = 0; i < sizeof h; i++)
            ((char *)&h)[i] = data[(tail + i) % size];
        if (h.size < sizeof h || h.size > sizeof rec) {
            s->bad++;
            break;
        }
        for (unsigned i = 0; i < h.size; i++)
            rec[i] = data[(tail + i) % size];
        uint64_t *f = (uint64_t *)(rec + sizeof h);
        if (h.type == PERF_RECORD_SAMPLE) {
            s->samples++;
            s->misc_user += (h.misc & PERF_RECORD_MISC_CPUMODE_MASK) == PERF_RECORD_MISC_USER;
            int i = 0;
            uint64_t ip = 0, addr = 0;
            if (st & PERF_SAMPLE_IDENTIFIER)
                s->id_ok += f[i++] == ev_id;
            if (st & PERF_SAMPLE_IP)
                ip = f[i++];
            if (st & PERF_SAMPLE_TID) {
                uint32_t pid = f[i], tid = f[i] >> 32;
                s->pid_ok += pid == (uint32_t)getpid() && tid == (uint32_t)gettid();
                i++;
            }
            if (st & PERF_SAMPLE_TIME) {
                if (!s->first_time)
                    s->first_time = f[i];
                if (f[i] < s->last_time)
                    s->bad++;
                s->last_time = f[i++];
            }
            if (st & PERF_SAMPLE_ADDR)
                addr = f[i++];
            if (st & PERF_SAMPLE_ID)
                s->id_ok += f[i++] == ev_id;
            if (st & PERF_SAMPLE_STREAM_ID)
                s->id_ok += f[i++] == ev_id;
            if (st & PERF_SAMPLE_CPU)
                s->cpu_ok += (uint32_t)f[i++] < 64;
            if (st & PERF_SAMPLE_PERIOD)
                s->period1 += f[i++] == 1;
            if ((size_t)i * 8 + sizeof h != h.size)
                s->bad++;
            s->ip_ok += ip > 0x1000 && ip < 0x800000000000ull;
            s->in_range += (char *)addr >= lo && (char *)addr < hi;
        } else if (h.type == PERF_RECORD_LOST) {
            s->lost_recs++;
            s->lost += f[1];
        } else {
            s->other++;
        }
        tail += h.size;
    }
    (void)u;
}

static void touch(char *p, int n) {
    for (int i = 0; i < n; i++)
        p[i * PG] = 1;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    // 1. mmap rules.
    struct perf_event_attr a = sw(PERF_COUNT_SW_PAGE_FAULTS);
    a.sample_period = 1;
    int fd = peo(&a, 0, -1, -1, 0);
    printf("open: %s\n", en(fd));
    trymap("map 1 page", fd, PG, PROT_READ, MAP_SHARED, 0);
    trymap("map 2 pages", fd, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, 0);
    trymap("map 3 pages", fd, 3 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, 0);
    trymap("map 4 pages", fd, 4 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, 0);
    trymap("map 5 pages", fd, 5 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, 0);
    trymap("map private", fd, 2 * PG, PROT_READ, MAP_PRIVATE, 0);
    trymap("map offset", fd, 2 * PG, PROT_READ, MAP_SHARED, PG);
    trymap("map exec", fd, 2 * PG, PROT_READ | PROT_EXEC, MAP_SHARED, 0);
    void *keep = mmap(NULL, 3 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    printf("map keep: %s\n", keep == MAP_FAILED ? strerrorname_np(errno) : "ok");
    trymap("second same size", fd, 3 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, 0);
    trymap("second other size", fd, 5 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, 0);
    trymap("second read-only", fd, 3 * PG, PROT_READ, MAP_SHARED, 0);
    struct perf_event_mmap_page *u = keep;
    printf("version %u compat %u data_offset %llu data_size %llu head %llu tail %llu\n", u->version, u->compat_version,
           (unsigned long long)u->data_offset, (unsigned long long)u->data_size, (unsigned long long)u->data_head,
           (unsigned long long)u->data_tail);
    printf("cap bit0 %d deprecated %d rdpmc %d time %d time_zero %d time_short %d index %u pmc_width %u\n",
           (int)u->cap_bit0, (int)u->cap_bit0_is_deprecated, (int)u->cap_user_rdpmc, (int)u->cap_user_time,
           (int)u->cap_user_time_zero, (int)u->cap_user_time_short, u->index, u->pmc_width);
    printf("size %u lock even %d offset %lld time_shift %u time_mult %u time_offset %llu time_zero %llu time_cycles %llu time_mask %llu\n",
           u->size, u->lock % 2 == 0, (long long)u->offset, u->time_shift, u->time_mult, (unsigned long long)u->time_offset,
           (unsigned long long)u->time_zero, (unsigned long long)u->time_cycles, (unsigned long long)u->time_mask);
    printf("aux %llu %llu %llu %llu\n", (unsigned long long)u->aux_head, (unsigned long long)u->aux_tail,
           (unsigned long long)u->aux_offset, (unsigned long long)u->aux_size);
    struct pollfd pf = {fd, POLLIN, 0};
    { int pr_ = poll(&pf, 1, 0); printf("poll idle: %d revents %x\n", pr_, pf.revents); }
    munmap(keep, 3 * PG);
    close(fd);

    // 2. Page-fault samples.
    a = sw(PERF_COUNT_SW_PAGE_FAULTS);
    a.sample_period = 1;
    a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_TIME | PERF_SAMPLE_ADDR | PERF_SAMPLE_ID |
                    PERF_SAMPLE_CPU | PERF_SAMPLE_PERIOD | PERF_SAMPLE_STREAM_ID | PERF_SAMPLE_IDENTIFIER;
    a.wakeup_events = 4;
    fd = peo(&a, 0, -1, -1, 0);
    ioctl(fd, PERF_EVENT_IOC_ID, &ev_id);
    size_t rlen = 9 * PG;
    char *ring = mmap(NULL, rlen, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    u = (void *)ring;
    char *buf = mmap(NULL, 64 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    pf.revents = 0;
    { int pr_ = poll(&pf, 1, 0); printf("poll before: %d revents %x\n", pr_, pf.revents); }
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    touch(buf, 64);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    pf.revents = 0;
    { int pr_ = poll(&pf, 1, 0); printf("poll after: %d revents %x\n", pr_, pf.revents); }
    uint64_t head = __atomic_load_n(&u->data_head, __ATOMIC_ACQUIRE);
    struct stats s;
    walk(u, ring + PG, 8 * PG, 0, head, a.sample_type, buf, buf + 64 * PG, &s);
    printf("faults: samples>=64 %d in_range %d ip %d pid %d cpu %d period1 %d id %d user %d bad %d lost %d other %d\n",
           s.samples >= 64, s.in_range, s.ip_ok == s.samples, s.pid_ok == s.samples, s.cpu_ok == s.samples,
           s.period1 == s.samples, s.id_ok == 3 * s.samples, s.misc_user == s.samples, s.bad, s.lost_recs, s.other);
    uint64_t cnt = 0;
    if (read(fd, &cnt, 8) != 8)
        printf("read failed\n");
    printf("count matches samples %d\n", cnt == (uint64_t)s.samples);
    printf("time enabled %d running %d lock even %d offset<=count %d index %u\n", u->time_enabled > 0, u->time_running > 0, u->lock % 2 == 0,
           (uint64_t)u->offset <= cnt, u->index);
    __atomic_store_n(&u->data_tail, head, __ATOMIC_RELEASE);
    munmap(ring, rlen);
    munmap(buf, 64 * PG);
    close(fd);

    // 2b. No wakeup_events: POLLIN once the ring is half full.
    a = sw(PERF_COUNT_SW_PAGE_FAULTS);
    a.sample_period = 1;
    a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_ADDR;
    fd = peo(&a, 0, -1, -1, 0);
    ring = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    buf = mmap(NULL, 128 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    pf.fd = fd;
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    touch(buf, 8);
    pf.revents = 0;
    { int pr_ = poll(&pf, 1, 0); printf("watermark 8: %d revents %x\n", pr_, pf.revents); }
    touch(buf + 8 * PG, 100);
    pf.revents = 0;
    { int pr_ = poll(&pf, 1, 0); printf("watermark 108: %d revents %x\n", pr_, pf.revents); }
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    munmap(ring, 2 * PG);
    munmap(buf, 128 * PG);
    close(fd);

    // 3. A small ring overflows: LOST records, count in read_format LOST.
    a = sw(PERF_COUNT_SW_PAGE_FAULTS);
    a.sample_period = 1;
    a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_ADDR;
    a.read_format = PERF_FORMAT_LOST;
    fd = peo(&a, 0, -1, -1, 0);
    ring = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    u = (void *)ring;
    buf = mmap(NULL, 512 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    touch(buf, 512);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    head = u->data_head;
    printf("full ring: head<=size %d head>size-32 %d\n", head <= PG, head > PG - 32);
    walk(u, ring + PG, PG, 0, head, a.sample_type, buf, buf + 512 * PG, &s);
    uint64_t rd[2];
    if (read(fd, rd, 16) != 16)
        printf("read failed\n");
    printf("full ring: samples %d lost_recs %d bad %d lost read>0 %d\n", s.samples, s.lost_recs, s.bad, rd[1] > 0);
    // Consume, then more faults: a LOST record comes first.
    __atomic_store_n(&u->data_tail, head, __ATOMIC_RELEASE);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    touch(buf + 1, 8);
    munmap(buf, 512 * PG);
    buf = mmap(NULL, 8 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    touch(buf, 8);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    uint64_t h2 = u->data_head;
    struct perf_event_header *fh = (void *)(ring + PG + head % PG);
    printf("after consume: first type %u lost %d samples %d\n", fh->type, (int)(fh->type == PERF_RECORD_LOST),
           (walk(u, ring + PG, PG, head, h2, a.sample_type, buf, buf + 8 * PG, &s), s.in_range));
    munmap(ring, 2 * PG);
    munmap(buf, 8 * PG);
    close(fd);

    // 4. Read-only ring: overwrite mode, head runs past the size.
    fd = peo(&a, 0, -1, -1, 0);
    ring = mmap(NULL, 2 * PG, PROT_READ, MAP_SHARED, fd, 0);
    u = (void *)ring;
    buf = mmap(NULL, 512 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    touch(buf, 512);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    if (read(fd, rd, 16) != 16)
        printf("read failed\n");
    printf("overwrite: head>size %d lost %llu\n", u->data_head > PG, (unsigned long long)rd[1]);
    munmap(ring, 2 * PG);
    munmap(buf, 512 * PG);
    close(fd);

    // 5. cpu-clock at 1000 Hz while spinning 200 ms.
    a = sw(PERF_COUNT_SW_CPU_CLOCK);
    a.freq = 1;
    a.sample_freq = 1000;
    a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_TIME | PERF_SAMPLE_PERIOD;
    fd = peo(&a, 0, -1, -1, 0);
    ring = mmap(NULL, 17 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    u = (void *)ring;
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    // Mostly in user mode: exclude_kernel drops samples in the kernel.
    do {
        for (volatile int k = 0; k < 100000; k++)
            ;
        clock_gettime(CLOCK_MONOTONIC, &t1);
    } while ((t1.tv_sec - t0.tv_sec) * 1000000000L + t1.tv_nsec - t0.tv_nsec < 200000000L);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    walk(u, ring + PG, 16 * PG, 0, u->data_head, a.sample_type, NULL, NULL, &s);
    printf("cpu-clock: samples 100..300 %d pid %d ip %d bad %d\n", s.samples >= 100 && s.samples <= 300,
           s.pid_ok == s.samples, s.ip_ok == s.samples, s.bad);
    munmap(ring, 17 * PG);
    close(fd);

    // 7. write_backward: records go downward from data_head.
    {
        struct perf_event_attr b = sw(PERF_COUNT_SW_PAGE_FAULTS);
        b.sample_period = 1;
        b.sample_type = PERF_SAMPLE_ADDR;
        b.write_backward = 1;
        int bf = peo(&b, 0, -1, -1, 0);
        char *br = mmap(NULL, 9 * PG, PROT_READ, MAP_SHARED, bf, 0);
        char *pages = mmap(NULL, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        ioctl(bf, PERF_EVENT_IOC_ENABLE, 0);
        touch(pages, 4);
        ioctl(bf, PERF_EVENT_IOC_DISABLE, 0);
        struct perf_event_mmap_page *bu = (void *)br;
        uint64_t h = bu->data_head, size = 8 * PG;
        int n = 0, desc = 1, sz = 1;
        uint64_t prev = ~0ull;
        for (uint64_t o = h; o != 0 && n < 10; n++) {
            struct perf_event_header hd;
            uint64_t addr;
            memcpy(&hd, br + PG + o % size, sizeof hd);
            memcpy(&addr, br + PG + (o + 8) % size, 8);
            sz &= hd.size == 16 && hd.type == PERF_RECORD_SAMPLE;
            desc &= addr < prev;
            prev = addr;
            o += hd.size;
        }
        printf("backward: head -%llu records %d newest first %d sizes %d last %d\n", (unsigned long long)-h, n,
               desc, sz, prev == (uint64_t)pages);
        munmap(br, 9 * PG);
        munmap(pages, 4 * PG);
        close(bf);
    }

    // 8. SET_OUTPUT: one ring for two events; unmapping detaches both.
    {
        struct perf_event_attr o = sw(PERF_COUNT_SW_PAGE_FAULTS);
        o.sample_period = 1;
        o.sample_type = PERF_SAMPLE_ID;
        int a1 = peo(&o, 0, -1, -1, 0), a2 = peo(&o, 0, -1, -1, 0);
        uint64_t id1 = 0, id2 = 0;
        ioctl(a1, PERF_EVENT_IOC_ID, &id1);
        ioctl(a2, PERF_EVENT_IOC_ID, &id2);
        char *r1 = mmap(NULL, 9 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, a1, 0);
        printf("set_output: %s\n", en(ioctl(a2, PERF_EVENT_IOC_SET_OUTPUT, a1)));
        trymap("map redirected, same size", a2, 9 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, 0);
        trymap("map redirected, other size", a2, 5 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, 0);
        char *pages = mmap(NULL, 3 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        ioctl(a1, PERF_EVENT_IOC_ENABLE, 0);
        ioctl(a2, PERF_EVENT_IOC_ENABLE, 0);
        touch(pages, 3);
        ioctl(a1, PERF_EVENT_IOC_DISABLE, 0);
        ioctl(a2, PERF_EVENT_IOC_DISABLE, 0);
        struct perf_event_mmap_page *u1 = (void *)r1;
        // (Linux 7.0 gives every record of one fault the ID of the
        // event that fired first, so only the total is compared.)
        int c1 = 0, c2 = 0;
        for (uint64_t t = 0; t < u1->data_head;) {
            struct perf_event_header hd;
            uint64_t id;
            memcpy(&hd, r1 + PG + t, sizeof hd);
            memcpy(&id, r1 + PG + t + 8, 8);
            c1 += hd.type == PERF_RECORD_SAMPLE;
            c2 += id == id1 || id == id2;
            t += hd.size;
        }
        printf("shared ring: samples %d with an event id %d\n", c1, c2);
        // Closing an event leaves its mapped buffer readable; no more
        // records come.
        uint64_t before = u1->data_head;
        close(a1);
        ioctl(a2, PERF_EVENT_IOC_ENABLE, 0);
        touch(pages, 3);
        pages[PG] = 2;
        char *more = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        touch(more, 2);
        ioctl(a2, PERF_EVENT_IOC_DISABLE, 0);
        printf("after close: grew by second %d\n", u1->data_head != before);
        munmap(r1, 9 * PG);
        trymap("map after the ring is gone", a2, 5 * PG, PROT_READ | PROT_WRITE, MAP_SHARED, 0);
        munmap(pages, 3 * PG);
        munmap(more, 2 * PG);
        close(a2);
    }

    // 9. Locked-memory limits: perf_event_mlock_kb per CPU for the user,
    // then RLIMIT_MEMLOCK; root (CAP_IPC_LOCK) is exempt.
    {
        struct rlimit rl = {64 << 10, 64 << 10};
        setrlimit(RLIMIT_MEMLOCK, &rl);
        struct perf_event_attr m = sw(PERF_COUNT_SW_PAGE_FAULTS);
        int rf = peo(&m, 0, -1, -1, 0);
        trymap("root 1+1024 pages", rf, 1025 * PG, PROT_READ, MAP_SHARED, 0);
        close(rf);
        FILE *pp = fopen("/proc/sys/kernel/perf_event_paranoid", "r");
        int paranoid = 2;
        if (pp) {
            if (fscanf(pp, "%d", &paranoid) != 1)
                paranoid = 2;
            fclose(pp);
        }
        pp = fopen("/proc/sys/kernel/perf_event_paranoid", "w");
        fprintf(pp, "2");
        fclose(pp);
        for (int big = 0; big < 2; big++) {
            FILE *k = fopen("/proc/sys/kernel/perf_event_mlock_kb", "w");
            fprintf(k, "%d", big ? 8192 : 516);
            fclose(k);
            pid_t c = fork();
            if (c == 0) {
                if (setgid(65534) || setuid(65534))
                    _exit(1);
                int f = peo(&m, 0, -1, -1, 0);
                printf("user open: %s\n", en(f));
                const char *tag = big ? "mlock_kb 8192" : "mlock_kb 516";
                char w[64];
                snprintf(w, sizeof w, "user 1+64 pages, %s", tag);
                trymap(w, f, 65 * PG, PROT_READ, MAP_SHARED, 0);
                snprintf(w, sizeof w, "user 1+1024 pages, %s", tag);
                trymap(w, f, 1025 * PG, PROT_READ, MAP_SHARED, 0);
                _exit(0);
            }
            waitpid(c, NULL, 0);
        }
        FILE *k = fopen("/proc/sys/kernel/perf_event_mlock_kb", "w");
        fprintf(k, "516");
        fclose(k);
        pp = fopen("/proc/sys/kernel/perf_event_paranoid", "w");
        fprintf(pp, "%d", paranoid);
        fclose(pp);
    }

    // 10. Group reads stay within 16 KiB.
    {
        struct perf_event_attr g = sw(PERF_COUNT_SW_PAGE_FAULTS);
        g.read_format = PERF_FORMAT_GROUP | PERF_FORMAT_ID | PERF_FORMAT_LOST | PERF_FORMAT_TOTAL_TIME_ENABLED |
                        PERF_FORMAT_TOTAL_TIME_RUNNING;
        g.sample_type = PERF_SAMPLE_READ;
        g.sample_period = 1;
        int fds[800], nf = 0;
        fds[nf++] = peo(&g, 0, -1, -1, 0);
        long r;
        while (nf < 800 && (r = peo(&g, 0, -1, fds[0], 0)) >= 0)
            fds[nf++] = r;
        printf("group members %d then %s\n", nf, en(r));
        while (nf)
            close(fds[--nf]);
    }

    // 11. One page (no data pages): samples go nowhere. Mixed
    // write_backward redirects fail; the ring can't grow.
    {
        struct perf_event_attr o = sw(PERF_COUNT_SW_PAGE_FAULTS);
        o.sample_period = 1;
        o.sample_type = PERF_SAMPLE_IP;
        int f1 = peo(&o, 0, -1, -1, 0);
        struct perf_event_mmap_page *u1 = mmap(0, PG, PROT_READ | PROT_WRITE, MAP_SHARED, f1, 0);
        ioctl(f1, PERF_EVENT_IOC_ENABLE, 0);
        char *p1 = mmap(0, 4 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        touch(p1, 4);
        ioctl(f1, PERF_EVENT_IOC_DISABLE, 0);
        printf("one page: mapped %s head %llu\n", u1 == MAP_FAILED ? "no" : "yes",
               u1 == MAP_FAILED ? 0ULL : (unsigned long long)u1->data_head);
        munmap(p1, 4 * PG);
        o.write_backward = 1;
        int f2 = peo(&o, 0, -1, -1, 0);
        long r = ioctl(f2, PERF_EVENT_IOC_SET_OUTPUT, f1);
        printf("set_output backward->forward: %s\n", en(r));
        void *g = mremap(u1, PG, 3 * PG, 0);
        printf("mremap grow: %s\n", g == MAP_FAILED ? strerrorname_np(errno) : "ok");
        void *mv = mremap(u1, PG, 3 * PG, MREMAP_MAYMOVE);
        printf("mremap grow maymove: %s\n", mv == MAP_FAILED ? strerrorname_np(errno) : "ok");
        close(f2);
        munmap(u1, PG);
        close(f1);
    }

    // 6. No ring: POLLHUP.
    a = sw(PERF_COUNT_SW_PAGE_FAULTS);
    fd = peo(&a, 0, -1, -1, 0);
    pf.fd = fd;
    pf.revents = 0;
    { int pr_ = poll(&pf, 1, 0); printf("poll no ring: %d revents %x\n", pr_, pf.revents); }
    close(fd);
    printf("TEST PASS perfring\n");
    return 0;
}
