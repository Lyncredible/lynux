// A file's page mapped more than 65536 times: still nobody else's to write.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); umask(0); mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0); int f = open("/tmp/ro", O_CREAT | O_RDWR, 0644), st; write(f, "secret", 6), ftruncate(f, 4096), close(f);
    static const int total[] = {65533, 65534, 65535, 65536, 65537, 131071};
    for (int t = 0; t < 6; t++) {
        int k = fork(); if (!k) {
            setresgid(1000, 1000, 1000), setresuid(1000, 1000, 1000); f = open("/tmp/ro", O_RDONLY); int up[2], down[2]; pipe(up), pipe(down); char c, *mine = mmap(0, 4096, 3, MAP_PRIVATE, f, 0); volatile char v = *mine;
            int left = total[t], kids = 0, bad = 0; while (left > 0) { int n = left > 4096 ? 4096 : left; left -= n, kids++; if (!fork()) { munmap(mine, 4096); for (int i = 0; i < n; i++) { char *q = mmap(0, 4096, 1, MAP_SHARED, f, 0); if (q == MAP_FAILED) { bad = 1; break; } v = *q; } close(down[1]); write(up[1], bad ? "x" : ".", 1); read(down[0], &c, 1); _exit(bad); } }
            for (int i = 0; i < kids; i++) read(up[0], &c, 1), bad |= c != '.'; *mine = 'X'; char b[7] = ""; pread(f, b, 6, 0); printf("  %d more: the file %s, mine %.6s%s\n", total[t], b, mine, bad ? ", not all mapped" : ""); fflush(stdout); close(down[1]); while (wait(&st) > 0) if (st) printf("  status %x\n", st); fflush(stdout), _exit(0);
        }
        waitpid(k, &st, 0); if (st) printf("  status %x\n", st);
    }
    char b[7] = ""; f = open("/tmp/ro", 0), read(f, b, 6); printf("  at the end %s\n", b); puts("TEST PASS manyrefs"); return 0;
}
