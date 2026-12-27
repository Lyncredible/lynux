// Opening /proc/PID/mem and the like, process_vm_readv and pidfd_getfd while
// the process execs a set-user-ID program: never its new memory.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define SECRET ((char *)0x7000000000)
#define NF 200
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
int main(int c, char **v) {
    if (c > 1) { // set-user-ID root
        char *p = mmap(SECRET, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); strcpy(p, "secret");
        dup2(open("/tmp/own", O_RDWR), 7); usleep(400000); _exit(strcmp(p, "secret") ? 9 : geteuid() ? 8 : 0);
    }
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), chmod("/tmp", 0777);
    if (fork()) { while (wait(0) > 0); return 0; }
    close(open("/tmp/own", O_CREAT | O_RDWR, 0600));
    char b[70000], self[200] = {0}; readlink("/proc/self/exe", self, 199);
    int in = open(self, O_RDONLY), out = open("/tmp/suid", O_CREAT | O_WRONLY, 0755), n; while ((n = read(in, b, 65536)) > 0) write(out, b, n); close(out), chmod("/tmp/suid", 04755);
    static const char *const names[] = {"mem", "maps", "environ", "auxv", "pagemap", "process_vm_readv", "pidfd_getfd"};
    for (int w = 0; w < 7; w++) {
        fflush(stdout); int u = fork(), st;
        if (!u) {
            setgroups(0, 0), setresgid(1000, 1000, 1000), setresuid(1000, 1000, 1000), prctl(PR_SET_DUMPABLE, 1);
            int got = 0, ran = 0, bad = 0, tries = 0;
            for (int r = 0; r < 12; r++) {
                int go[2]; pipe(go); int k = fork();
                if (!k) { size_t z = 200 << 20; char *p = mmap(0, z, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0); write(go[1], p, 1); usleep(20000); execl("/tmp/suid", "suid", "x", NULL); _exit(7); }
                read(go[0], b, 1), close(go[0]), close(go[1]);
                int f[NF], nf = 0; char p[60]; sprintf(p, "/proc/%d/%s", k, names[w]); double end = now() + 0.25;
                int pf = syscall(SYS_pidfd_open, k, 0);
                while (now() < end) {
                    tries++;
                    if (w < 5) { int x = open(p, w ? O_RDONLY : O_RDWR); if (x >= 0) { if (nf == NF) close(f[tries % NF]), f[tries % NF] = x; else f[nf++] = x; } else if (nf) { if (now() < end - 0.02) end = now() + 0.02; } }
                    else if (w == 5) { struct iovec l = {b, 6}, m = {SECRET, 6}; if (process_vm_readv(k, &l, 1, &m, 1, 0) == 6) got++; }
                    else { int x = syscall(SYS_pidfd_getfd, pf, 7, 0); if (x >= 0) got++, close(x); }
                }
                usleep(50000);
                for (int i = 0; i < nf; i++) {
                    if (w == 0) got += pread(f[i], b, 6, (long)SECRET) == 6;
                    else if (w == 4) { long e = 0; got += pread(f[i], &e, 8, (long)SECRET / 4096 * 8) == 8 && e; }
                    else got += w != 3 && pread(f[i], b, 4000, 0) > 0;
                    close(f[i]);
                }
                ran += nf > 0 || w > 4, close(pf), waitpid(k, &st, 0), bad += st != 0;
            }
            printf("  %s: reached the new program %d times%s%s\n", names[w], got, ran == 12 ? "" : ", never open before", bad ? ", it failed" : ""), fflush(stdout), _exit(0);
        }
        waitpid(u, &st, 0);
    }
    puts("TEST PASS execwin"), fflush(stdout);
}
