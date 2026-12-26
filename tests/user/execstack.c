// Executable stacks (PT_GNU_STACK) and personality(2)'s READ_IMPLIES_EXEC.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/personality.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

// The mapping that holds `p`.
static void perms(const char *what, void *p) {
    char l[512], m[8] = "none";
    FILE *f = fopen("/proc/self/maps", "r");
    unsigned long a, b;
    while (fgets(l, sizeof l, f))
        if (sscanf(l, "%lx-%lx", &a, &b) == 2 && (unsigned long)p >= a && (unsigned long)p < b)
            sscanf(l, "%*s %7s", m);
    fclose(f), printf("  %s: %s\n", what, m);
}
static int apply(int (*f)(int), int x) { return f(x); }
static void *thread(void *x) {
    int k = 5;
    int add(int y) { return y + k; }
    perms("a thread's stack", &k), printf("  nested in a thread: %d\n", apply(add, 1));
    return x;
}
static void maps(const char *what) {
    int fd = open("/proc/self/exe", O_RDONLY), n = open("/tmp/noexec/f", O_RDWR | O_CREAT, 0600);
    void *p;
    ftruncate(n, 4096), printf(" %s\n", what);
    perms("read", mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    perms("write", mmap(0, 4096, PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    perms("none", p = mmap(0, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    printf("  mprotect: %d\n", mprotect(p, 4096, PROT_READ)), perms("then", p), mprotect(p, 4096, PROT_WRITE), perms("to write", p);
    perms("a file", mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0));
    errno = 0, p = mmap(0, 4096, PROT_READ, MAP_PRIVATE, n, 0), printf("  a noexec mount's: %d\n", errno), perms("it", p);
    errno = 0, printf("  mprotect: %d", mprotect(p, 4096, PROT_READ | PROT_WRITE)), printf(" %d\n", errno), perms("then", p);
    int id = shmget(IPC_PRIVATE, 4096, 0600);
    perms("shmat", shmat(id, 0, 0)), perms("shmat, read only", shmat(id, 0, SHM_RDONLY)), perms("shmat, exec", shmat(id, 0, SHM_EXEC)), shmctl(id, IPC_RMID, 0);
    p = sbrk(0), brk((char *)p + 65536), perms("brk", (char *)p + 32768), close(fd), close(n);
}
static void run(const char *what, char *mode, unsigned long per) {
    fflush(stdout), printf("case: %s\n", what);
    pid_t c = fork();
    if (!c)
        personality(per), execl(mode[0] == 's' ? "/tmp/suid" : "/proc/self/exe", "execstack", mode, NULL), _exit(9);
    int st;
    waitpid(c, &st, 0), st ? printf("  status %x\n", st) : 0;
}
int main(int c, char **v) {
    int k = 3;
    int add(int y) { return y + k; }
    setvbuf(stdout, 0, _IONBF, 0);
    if (c > 1) {
        printf("  personality %x\n", personality(-1)), perms("stack", &k), printf("  nested: %d\n", apply(add, 1));
        if (v[1][0] == 'm')
            maps("as it is"), personality(READ_IMPLIES_EXEC), maps("READ_IMPLIES_EXEC"), perms("stack", &k);
        return 0;
    }
    alarm(40);
    mkdir("/tmp/noexec", 0755), mount("t", "/tmp/noexec", "tmpfs", MS_NOEXEC, "");
    puts("case: here"), perms("stack", &k), printf("  nested: %d\n", apply(add, 1));
    pthread_t t;
    pthread_create(&t, 0, thread, 0), pthread_join(t, 0);
    run("exec", "e", 0), run("exec with READ_IMPLIES_EXEC", "e", READ_IMPLIES_EXEC), run("exec with ADDR_NO_RANDOMIZE", "e", ADDR_NO_RANDOMIZE), run("exec with more", "e", 0xff80000), run("mappings", "m", 0);
    // Set-user-ID.
    int in = open("/proc/self/exe", O_RDONLY), out = open("/tmp/suid", O_WRONLY | O_CREAT | O_TRUNC, 0755), n;
    static char b[65536];
    while ((n = read(in, b, sizeof b)) > 0)
        write(out, b, n);
    close(out), chmod("/tmp/suid", 04755);
    run("set-user-ID, as root", "s", 0xff80000);
    if (!fork())
        setresuid(1000, 1000, 1000), run("set-user-ID, as another", "s", 0xff80000), _exit(0);
    wait(0), chmod("/tmp/suid", 0755);
    if (!fork())
        setresuid(1000, 1000, 1000), run("another without it", "s", 0xff80000), _exit(0);
    wait(0), unlink("/tmp/suid"), umount("/tmp/noexec"), rmdir("/tmp/noexec");
    puts("TEST PASS execstack");
}
