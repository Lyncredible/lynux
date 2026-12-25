// ".." inside a restricted proc mount stays inside it (subset=pid, hidepid).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void try(const char *p) {
    int fd = open(p, O_RDONLY);
    printf("%s: %s\n", p, fd < 0 ? strerrorname_np(errno) : "ok");
    if (fd >= 0)
        close(fd);
}

static void all(const char *what) {
    static const char *const up[] = {
        "", "self/../", "self/fd/../../", "self/ns/../../", "self/net/../../", "self/task/../../",
        "self/attr/../../", "self/fdinfo/../../", "self/map_files/../../", "thread-self/../../../",
        "thread-self/fd/../../../../",
    };
    char p[128];
    printf("== %s\n", what);
    for (unsigned i = 0; i < sizeof up / sizeof *up; i++) {
        static const char *const end[] = {"sys/kernel/ostype", "uptime", "1/status"};
        for (int k = 0; k < 3; k++) {
            snprintf(p, sizeof p, "/tmp/p/%s%s", up[i], end[k]);
            try(p);
        }
    }
    struct stat a, b;
    int r = stat("/tmp/p", &a) | stat("/tmp/p/self/..", &b);
    printf("same root: %d %d\n", r, a.st_dev == b.st_dev && a.st_ino == b.st_ino);
    fflush(stdout);
}

static void as_user(const char *what) {
    fflush(stdout);
    if (fork() == 0) {
        if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000))
            _exit(1);
        all(what);
        _exit(0);
    }
    wait(0);
}

int main(void) {
    mkdir("/tmp", 0777);
    mkdir("/tmp/p", 0755);
    if (mount("p", "/tmp/p", "proc", 0, "subset=pid"))
        printf("mount: %s\n", strerrorname_np(errno));
    all("subset=pid");
    umount("/tmp/p");
    mount("p", "/tmp/p", "proc", 0, "hidepid=2");
    as_user("hidepid=2");
    // Remounting where ".." leads.
    if (chdir("/tmp/p/self/..") || mount("p", ".", "proc", MS_REMOUNT, "hidepid=0"))
        printf("remount: %s\n", strerrorname_np(errno));
    as_user("hidepid=0");
    puts("TEST PASS procup");
    return 0;
}
