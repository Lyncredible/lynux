// x86-64 modify_ldt(2): read, default read, legacy (1) vs modern (0x11) write,
// exact 64-bit descriptor encoding, clear, fork inheritance and 32-bit return ABI.
#define _GNU_SOURCE
#include <asm/ldt.h>
#include <errno.h>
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

    puts("TEST PASS ldt");
    return 0;
}
