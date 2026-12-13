#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/prctl.h>
// prctl(PR_SET_MM): every option's checks, /proc/PID/{stat,cmdline,auxv}
// effects, setproctitle-style cmdline, PR_GET_AUXV size. Identical to
// Linux 7.0 (printf arguments evaluate right to left, as on Linux).
static int pm(long opt, unsigned long v) { return prctl(PR_SET_MM, opt, v, 0, 0) ? errno : 0; }
static char *cmdline(void) { static char b[256]; int fd = open("/proc/self/cmdline", O_RDONLY); int n = read(fd, b, 255); close(fd); if (n < 0) n = 0; b[n] = 0; for (int i = 0; i < n; i++) if (!b[i]) b[i] = '|'; return b; }
static unsigned long statf(int k) {
    char b[2048]; int fd = open("/proc/self/stat", O_RDONLY); int n = read(fd, b, sizeof b - 1); close(fd); b[n] = 0;
    char *p = strrchr(b, ')') + 2; for (int i = 3; i < k; i++) p = strchr(p, ' ') + 1; return strtoul(p, 0, 10);
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char *m = mmap(0, 4 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    unsigned long b = (unsigned long)m;
    printf("bad opt %d\n", pm(99, 0));
    printf("arg4 nonzero %d\n", prctl(PR_SET_MM, PR_SET_MM_ARG_START, b, 1, 0) ? errno : 0);
    strcpy(m, "hello"); strcpy(m + 6, "world"); strcpy(m + 100, "E=1");
    printf("arg_start %d\n", pm(PR_SET_MM_ARG_START, b));
    printf("arg_end %d\n", pm(PR_SET_MM_ARG_END, b + 12));
    printf("cmdline %s\n", cmdline());
    printf("arg_end below start %d\n", pm(PR_SET_MM_ARG_END, b - 4096));
    printf("arg_start unmapped %d\n", pm(PR_SET_MM_ARG_START, 4096));
    printf("env_start %d env_end %d\n", pm(PR_SET_MM_ENV_START, b + 100), pm(PR_SET_MM_ENV_END, b + 104));
    printf("stat arg %d env %d\n", statf(48) == b, statf(50) == b + 100);
    unsigned long brk0 = statf(47);
    printf("start_brk %d\n", pm(PR_SET_MM_START_BRK, brk0));
    printf("brk below start %d\n", pm(PR_SET_MM_BRK, brk0 - 4096));
    printf("start_code %d end_code %d\n", pm(PR_SET_MM_START_CODE, statf(26)), pm(PR_SET_MM_END_CODE, statf(27)));
    printf("start_stack %d\n", pm(PR_SET_MM_START_STACK, statf(28)));
    printf("start_data unmapped %d\n", pm(PR_SET_MM_START_DATA, 8192));
    printf("auxv small %d\n", prctl(PR_SET_MM, PR_SET_MM_AUXV, m, 8, 0) ? errno : 0);
    unsigned long av[4] = {AT_PAGESZ, 4096, AT_NULL, 0};
    printf("auxv %d\n", prctl(PR_SET_MM, PR_SET_MM_AUXV, av, sizeof av, 0) ? errno : 0);
    int fd = open("/proc/self/auxv", O_RDONLY); char ab[512]; int n = read(fd, ab, sizeof ab); close(fd); printf("auxv len %d\n", n);
    printf("auxv huge %d\n", prctl(PR_SET_MM, PR_SET_MM_AUXV, av, 4096, 0) ? errno : 0);
    unsigned int sz = 0; printf("map_size %d %u\n", prctl(PR_SET_MM, PR_SET_MM_MAP_SIZE, &sz, 0, 0) ? errno : 0, sz);
    struct prctl_mm_map mp; memset(&mp, 0, sizeof mp);
    mp.start_code = statf(26); mp.end_code = statf(27); mp.start_stack = statf(28); mp.start_brk = brk0; mp.brk = (unsigned long)sbrk(0);
    mp.arg_start = b; mp.arg_end = b + 6; mp.env_start = b + 100; mp.env_end = b + 104; mp.exe_fd = -1;
    mp.start_data = statf(45); mp.end_data = statf(46);
    printf("map %d\n", prctl(PR_SET_MM, PR_SET_MM_MAP, &mp, sizeof mp, 0) ? errno : 0);
    printf("cmdline %s\n", cmdline());
    printf("map bad size %d\n", prctl(PR_SET_MM, PR_SET_MM_MAP, &mp, sizeof mp - 8, 0) ? errno : 0);
    mp.arg_end = b - 1; printf("map bad args %d\n", prctl(PR_SET_MM, PR_SET_MM_MAP, &mp, sizeof mp, 0) ? errno : 0);
    mp.arg_end = b + 6;
    int ef = open("/proc/self/exe", O_RDONLY);
    printf("exe_file same %d\n", pm(PR_SET_MM_EXE_FILE, ef));
    int df = open("/", O_RDONLY | O_DIRECTORY);
    printf("exe_file dir %d\n", pm(PR_SET_MM_EXE_FILE, df));
    printf("exe_file badfd %d\n", pm(PR_SET_MM_EXE_FILE, 999));
    if (!fork()) { setuid(1000); printf("user arg_start %d\n", pm(PR_SET_MM_ARG_START, b)); printf("user map_size %d\n", prctl(PR_SET_MM, PR_SET_MM_MAP_SIZE, &sz, 0, 0) ? errno : 0); printf("user map %d\n", prctl(PR_SET_MM, PR_SET_MM_MAP, &mp, sizeof mp, 0) ? errno : 0); _exit(0); }
    wait(0);
    (void)argc; (void)argv;
    char ab2[8]; printf("get_auxv size %d\n", prctl(PR_GET_AUXV, ab2, sizeof ab2, 0, 0));
    memcpy(m + 200, "helloXworld!MORE\0", 17);
    printf("proc args %d %d\n", pm(PR_SET_MM_ARG_START, b + 200), pm(PR_SET_MM_ARG_END, b + 212));
    printf("cmdline title %s\n", cmdline());
    printf("proc env %d %d\n", pm(PR_SET_MM_ENV_START, b + 212), pm(PR_SET_MM_ENV_END, b + 220));
    printf("cmdline title env %s\n", cmdline());
    m[205] = 0; printf("cmdline title nul %s\n", cmdline());
    printf("TEST PASS setmm\n");
    return 0;
}
