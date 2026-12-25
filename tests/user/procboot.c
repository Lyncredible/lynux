// Remounting the /proc that was mounted first with hidepid and subset.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void look(void) {
    static const char *const f[] = {"/proc/1/status", "/proc/self/status", "/proc/uptime"};
    char b[4096], *p;
    fflush(stdout);
    if (fork() == 0) {
        if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000))
            _exit(1);
        for (int i = 0; i < 3; i++)
            printf("%s: %s\n", f[i], access(f[i], R_OK) ? strerrorname_np(errno) : "ok");
        int fd = open("/proc/self/mounts", O_RDONLY), n = read(fd, b, sizeof b - 1);
        b[n > 0 ? n : 0] = 0;
        for (p = strtok(b, "\n"); p; p = strtok(0, "\n"))
            if (strstr(p, " /proc proc "))
                printf("options %s\n", strstr(p, " /proc proc ") + 12);
        _exit(0);
    }
    wait(0);
}

int main(void) {
    static const char *const o[] = {"hidepid=2", "hidepid=1", "hidepid=0,subset=pid", "gid=1000,hidepid=invisible"};
    mkdir("/proc", 0555);
    if (access("/proc/self", F_OK))
        mount("proc", "/proc", "proc", 0, NULL);
    look();
    for (int i = 0; i < 4; i++) {
        printf("remount %s: %s\n", o[i],
               mount("proc", "/proc", "proc", MS_REMOUNT, o[i]) ? strerrorname_np(errno) : "ok");
        look();
    }
    puts("TEST PASS procboot");
    return 0;
}
