// x86-64 modify_ldt(2): read, default read, legacy (1) vs modern (0x11) write,
// exact 64-bit descriptor encoding, clear, fork inheritance and 32-bit return ABI;
// the CPU using the table (lar/lsl, %gs loads through LDT selectors across
// context switches and from another thread) and stale selectors nulled.
#define _GNU_SOURCE
#include <asm/ldt.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)

static int mldt(int func, void *ptr, unsigned long bytecount) {
    // Linux x86-64 modify_ldt returns a 32-bit int zero-extended to 64 bits.
    return (int)(uint32_t)syscall(SYS_modify_ldt, func, ptr, bytecount);
}

static inline unsigned short get_gs(void) {
    unsigned short s;
    __asm__ volatile("mov %%gs, %0" : "=r"(s));
    return s;
}

static inline void set_gs(unsigned short s) {
    __asm__ volatile("mov %0, %%gs" ::"r"(s));
}

static inline unsigned gs_read(unsigned off) {
    unsigned v;
    __asm__ volatile("movl %%gs:(%1), %0" : "=r"(v) : "r"((unsigned long)off));
    return v;
}

static volatile int go;
static volatile unsigned thread_val;

static void *reader(void *arg) {
    (void)arg;
    while (!go)
        ;
    // Loaded with no context switch since the LDT was installed.
    set_gs(0x17);
    thread_val = gs_read(0);
    set_gs(0);
    return 0;
}

static void write_data(int entry, unsigned base, unsigned limit) {
    struct user_desc d;
    memset(&d, 0, sizeof d);
    d.entry_number = entry;
    d.base_addr = base;
    d.limit = limit;
    d.seg_32bit = 1;
    d.contents = MODIFY_LDT_CONTENTS_DATA;
    d.useable = 1;
    CHECK(mldt(0x11, &d, sizeof d) == 0);
}

static void hw_tests(void) {
    // A spinning thread on another CPU must see the LDT installed below.
    pthread_t th;
    CHECK(pthread_create(&th, 0, reader, 0) == 0);
    unsigned *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    CHECK(p != MAP_FAILED);
    p[0] = 0x11223344;
    p[1] = 0x55667788;
    write_data(2, (unsigned)(unsigned long)p, 0xfff);

    // Selector 0x17: index 2, TI=1 (LDT), RPL 3.
    unsigned lim = 0, ar = 0;
    unsigned char zf = 0;
    __asm__ volatile("lsl %2, %0; setz %1" : "=r"(lim), "=q"(zf) : "r"(0x17u));
    CHECK(zf && lim == 0xfff);
    __asm__ volatile("lar %2, %0; setz %1" : "=r"(ar), "=q"(zf) : "r"(0x17u));
    CHECK(zf && ar == 0x0050f300);
    // Index 3 is beyond nothing but empty: lar fails.
    __asm__ volatile("lar %2, %0; setz %1" : "=r"(ar), "=q"(zf) : "r"(0x1fu));
    CHECK(!zf);

    set_gs(0x17);
    CHECK(get_gs() == 0x17);
    CHECK(gs_read(0) == 0x11223344);
    // Sleeping switches away and back: the selector and base survive.
    usleep(20000);
    sched_yield();
    CHECK(get_gs() == 0x17);
    CHECK(gs_read(4) == 0x55667788);
    puts("gs ok");

    go = 1;
    CHECK(pthread_join(th, 0) == 0);
    CHECK(thread_val == 0x11223344);
    puts("thread ok");

    // A modified entry takes effect on the next load.
    write_data(2, (unsigned)(unsigned long)p + 4, 0xfff);
    set_gs(0x17);
    CHECK(gs_read(0) == 0x55667788);

    // Clearing the entry under a loaded selector: the kernel nulls it when
    // reloading after a context switch instead of faulting.
    struct user_desc d;
    memset(&d, 0, sizeof d);
    d.entry_number = 2;
    d.read_exec_only = 1;
    d.seg_not_present = 1;
    CHECK(mldt(0x11, &d, sizeof d) == 0);
    usleep(20000);
    CHECK(get_gs() == 0);
    puts("stale ok");

    // exec-free fork child keeps the selector and its LDT.
    write_data(2, (unsigned)(unsigned long)p, 0xfff);
    set_gs(0x17);
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        if (get_gs() != 0x17 || gs_read(0) != 0x11223344)
            _exit(1);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    set_gs(0);
    puts("fork gs ok");
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    unsigned char buf[64];
    memset(buf, 0xaa, sizeof buf);
    CHECK(mldt(0, buf, sizeof buf) == 0);
    CHECK(mldt(2, buf, 64) == 64);
    for (int i = 0; i < 64; i++)
        CHECK(buf[i] == 0);
    CHECK(mldt(2, buf, 16) == 16);

    // Negative errnos come back as 32-bit negative values in the low 32 bits of rax.
    CHECK(mldt(3, buf, 16) == -ENOSYS);
    CHECK(mldt(1, buf, 4) == -EINVAL);
    CHECK(mldt(0x11, (void *)8, sizeof(struct user_desc)) == -EFAULT);

    struct user_desc ud;
    memset(&ud, 0, sizeof ud);
    ud.entry_number = 8192;
    CHECK(mldt(0x11, &ud, sizeof ud) == -EINVAL);

    // func == 1 (oldmode): useable bit is ignored -> 0x1240f33456780100.
    memset(&ud, 0, sizeof ud);
    ud.entry_number = 0;
    ud.base_addr = 0x12345678;
    ud.limit = 0x100;
    ud.seg_32bit = 1;
    ud.contents = MODIFY_LDT_CONTENTS_DATA;
    ud.useable = 1;
    CHECK(mldt(1, &ud, sizeof ud) == 0);

    memset(buf, 0, sizeof buf);
    CHECK(mldt(0, buf, sizeof buf) >= 8);
    uint64_t e0 = 0;
    memcpy(&e0, buf, 8);
    CHECK(e0 == 0x1240f33456780100ULL);

    // func == 0x11 (modern): useable bit is encoded -> 0x1250f33456780100.
    ud.entry_number = 1;
    CHECK(mldt(0x11, &ud, sizeof ud) == 0);
    memset(buf, 0, sizeof buf);
    CHECK(mldt(0, buf, sizeof buf) >= 16);
    uint64_t e1 = 0;
    memcpy(&e1, buf + 8, 8);
    CHECK(e1 == 0x1250f33456780100ULL);
    puts("write ok");

    // Clear entry 0 with LDT_empty.
    memset(&ud, 0, sizeof ud);
    ud.entry_number = 0;
    ud.read_exec_only = 1;
    ud.seg_not_present = 1;
    CHECK(mldt(0x11, &ud, sizeof ud) == 0);
    memset(buf, 0xff, sizeof buf);
    CHECK(mldt(0, buf, sizeof buf) >= 16);
    memcpy(&e0, buf, 8);
    memcpy(&e1, buf + 8, 8);
    CHECK(e0 == 0 && e1 == 0x1250f33456780100ULL);

    // fork inherits the LDT.
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        unsigned char cbuf[64] = {0};
        CHECK(mldt(0, cbuf, sizeof cbuf) >= 16);
        uint64_t ce1 = 0;
        memcpy(&ce1, cbuf + 8, 8);
        CHECK(ce1 == 0x1250f33456780100ULL);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("fork ok");

    // Reads return the whole zero-filled table up to bytecount (64 KiB).
    static unsigned char big[70000];
    memset(big, 0xaa, sizeof big);
    CHECK(mldt(0, big, 8192) == 8192);
    CHECK(mldt(0, big, sizeof big) == 65536);
    memcpy(&e1, big + 8, 8);
    CHECK(e1 == 0x1250f33456780100ULL);
    for (int i = 16; i < 65536; i++)
        CHECK(big[i] == 0);
    CHECK(big[65536] == 0xaa);
    // The default LDT reads as 128 zero bytes.
    CHECK(mldt(2, big, 8192) == 128);

    // contents == 3 is only allowed in modern mode for not-present segments.
    memset(&ud, 0, sizeof ud);
    ud.entry_number = 4;
    ud.base_addr = 0x1000;
    ud.limit = 0x10;
    ud.contents = 3;
    CHECK(mldt(1, &ud, sizeof ud) == -EINVAL);
    CHECK(mldt(0x11, &ud, sizeof ud) == -EINVAL);
    ud.seg_not_present = 1;
    CHECK(mldt(1, &ud, sizeof ud) == -EINVAL);
    CHECK(mldt(0x11, &ud, sizeof ud) == 0);
    // lm is never encoded (L bit stays clear).
    memset(&ud, 0, sizeof ud);
    ud.entry_number = 5;
    ud.base_addr = 0x1000;
    ud.limit = 0x10;
    ud.lm = 1;
    CHECK(mldt(0x11, &ud, sizeof ud) == 0);
    CHECK(mldt(0, big, 64) == 64);
    uint64_t e4, e5;
    memcpy(&e4, big + 32, 8);
    memcpy(&e5, big + 40, 8);
    printf("e4=%016llx e5=%016llx\n", (unsigned long long)e4, (unsigned long long)e5);
    CHECK(e4 == 0x00007f0010000010ULL);
    CHECK(e5 == 0x0000f30010000010ULL);
    puts("semantics ok");

    hw_tests();

    puts("TEST PASS ldt");
    return 0;
}
