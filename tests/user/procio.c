#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
// /proc/PID/io (syscall and byte counts), syscall, wchan, stack: contents,
// modes and access checks. Identical to Linux 7.0.
static char buf[8192];
static int rd(const char *p) { int fd = open(p, O_RDONLY); if (fd < 0) return -errno; int n = read(fd, buf, sizeof buf - 1); int e = errno; close(fd); if (n < 0) return -e; buf[n] = 0; return n; }
static long field(const char *k) { char *p = strstr(buf, k); return p ? atol(p + strlen(k)) : -1; }
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    rd("/proc/self/io");
    long r0 = field("rchar: "), w0 = field("wchar: "), sr0 = field("syscr: "), sw0 = field("syscw: ");
    char *names[] = {"rchar", "wchar", "syscr", "syscw", "read_bytes", "write_bytes", "cancelled_write_bytes"};
    for (int i = 0; i < 7; i++) { char k[40]; sprintf(k, "%s: ", names[i]); printf("io has %s %d\n", names[i], field(k) >= 0); }
    int fd = open("/tmp/iof", O_CREAT | O_RDWR | O_TRUNC, 0600); write(fd, buf, 1000); write(fd, buf, 24); lseek(fd, 0, 0); read(fd, buf + 4096, 100); pread(fd, buf + 4096, 50, 0); close(fd);
    rd("/proc/self/io");
    // The read of /proc/self/io itself counts as one syscall + its bytes; measure precisely: compare two consecutive reads.
    long r1 = field("rchar: "), w1 = field("wchar: "), sr1 = field("syscr: "), sw1 = field("syscw: ");
    printf("delta wchar %ld syscw %ld syscr %ld\n", w1 - w0, sw1 - sw0, sr1 - sr0);
    printf("delta rchar minus io read %d\n", (int)(r1 - r0 - 150 > 0));
    struct stat st; stat("/proc/self/io", &st); printf("io mode %o\n", st.st_mode & 0777);
    // syscall / wchan / stack of a sleeping child.
    pid_t c = fork();
    if (!c) { struct timespec t = {30, 0}; nanosleep(&t, 0); _exit(0); }
    usleep(200000);
    char p[64]; sprintf(p, "/proc/%d/syscall", c); int n = rd(p);
    if (n > 0) { long nr; unsigned long a0; sscanf(buf, "%ld 0x%lx", &nr, &a0); int words = 0; for (char *q = strtok(buf, " \n"); q; q = strtok(0, " \n")) words++; printf("child syscall nr %ld words %d\n", nr, words); } else printf("child syscall err %d\n", n);
    sprintf(p, "/proc/%d/wchan", c); n = rd(p); printf("child wchan %s\n", n > 0 ? buf : "?");
    sprintf(p, "/proc/%d/stack", c); n = rd(p); printf("child stack ok %d first %.4s\n", n > 0, n > 0 ? buf : "");
    n = rd("/proc/self/syscall"); printf("self syscall %.8s\n", buf);
    n = rd("/proc/self/wchan"); printf("self wchan %s\n", buf);
    stat("/proc/self/syscall", &st); printf("syscall mode %o\n", st.st_mode & 0777);
    stat("/proc/self/stack", &st); printf("stack mode %o\n", st.st_mode & 0777);
    stat("/proc/self/wchan", &st); printf("wchan mode %o\n", st.st_mode & 0777);
    kill(c, SIGSTOP); usleep(100000);
    sprintf(p, "/proc/%d/wchan", c); n = rd(p); printf("stopped wchan %s\n", buf);
    kill(c, SIGKILL); waitpid(c, 0, 0);
    pid_t c2 = fork();
    if (!c2) { int pf[2]; pipe(pf); read(pf[0], buf, 1); _exit(0); }
    usleep(200000);
    sprintf(p, "/proc/%d/wchan", c2); rd(p); printf("pipe wchan %s\n", buf);
    sprintf(p, "/proc/%d/syscall", c2); rd(p); printf("pipe syscall %.2s\n", buf);
    kill(c2, SIGKILL); waitpid(c2, 0, 0);
    pid_t c3 = fork();
    if (!c3) { pause(); _exit(0); }
    usleep(200000);
    sprintf(p, "/proc/%d/wchan", c3); rd(p); printf("pause wchan %s\n", buf);
    kill(c3, SIGKILL); waitpid(c3, 0, 0);
    pid_t c4 = fork();
    if (!c4) { pid_t g = fork(); if (!g) { pause(); } waitpid(g, 0, 0); _exit(0); }
    usleep(200000);
    sprintf(p, "/proc/%d/wchan", c4); rd(p); printf("wait wchan %s\n", buf);
    kill(c4, SIGKILL); waitpid(c4, 0, 0);
    if (!fork()) { setresuid(1000, 1000, 1000); printf("user io of 1: %d\n", rd("/proc/1/io")); printf("user syscall of 1: %d\n", rd("/proc/1/syscall")); printf("user wchan of 1: %d %s\n", rd("/proc/1/wchan"), buf); printf("user stack self: %d\n", rd("/proc/self/stack")); _exit(0); }
    wait(0);
    printf("TEST PASS procio\n");
    return 0;
}
