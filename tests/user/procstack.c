// proc mounted over /proc doesn't take over the other proc mounts, whose
// options change by every route.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static void show(const char *w, const char *at) {
    char l[512]; struct stat s; FILE *f = fopen("/proc/self/mountinfo", "r");
    stat(at, &s);
    while (fgets(l, sizeof l, f)) { char *p = strstr(l, at); if (p && p[strlen(at)] == ' ') printf("%s:%s", w, strstr(l, " - ") + 2); }
    fclose(f);
}
int main(void) {
    setbuf(stdout, 0);
    mkdir("/proc", 0755); mount("proc", "/proc", "proc", 0, 0);
    mkdir("/m", 0755); mount("t", "/m", "tmpfs", 0, 0); mkdir("/m/a", 0755); mkdir("/m/b", 0755);
    int f = syscall(SYS_fsopen, "proc", 0);
    syscall(SYS_fsconfig, f, 1, "hidepid", "2", 0);
    syscall(SYS_fsconfig, f, 6, 0, 0, 0);
    int m = syscall(SYS_fsmount, f, 0, 0);
    printf("move %ld\n", syscall(SYS_move_mount, m, "", AT_FDCWD, "/m/a", 4));
    show("fsmount", "/m/a");
    mount("proc", "/m/b", "proc", 0, "hidepid=2"); show("mount", "/m/b");
    for (int k = 0; k < 2; k++) {
        const char *at = k ? "/m/b" : "/m/a";
        int t = syscall(SYS_open_tree, AT_FDCWD, at, O_CLOEXEC);
        int p = syscall(SYS_fspick, t, "", 8 | 1);
        printf("set %ld", syscall(SYS_fsconfig, p, 1, "hidepid", "0", 0));
        printf(" reconf %ld\n", syscall(SYS_fsconfig, p, 7, 0, 0, 0));
        show("fd", at);
        p = syscall(SYS_fspick, AT_FDCWD, at, 0);
        syscall(SYS_fsconfig, p, 1, "hidepid", "1", 0);
        printf("reconf %ld\n", syscall(SYS_fsconfig, p, 7, 0, 0, 0)); show("path", at);
        printf("remount %d\n", mount("proc", at, "proc", MS_REMOUNT, "hidepid=4")); show("remount", at);
    }
    puts("TEST PASS procstack");
}
