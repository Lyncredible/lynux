// PID 1 for the server image: mounts the pseudo filesystems, runs
// /etc/lynux/rc, keeps a root shell on the console and reaps orphans.
// As `poweroff` or `reboot` (argv[0]), or on SIGTERM/SIGPWR to PID 1,
// it syncs and powers off.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stop;

static void on_stop(int sig) {
    (void)sig;
    stop = 1;
}

static void mnt(const char *src, const char *dir, const char *type, const char *opts) {
    mkdir(dir, 0755);
    if (mount(src, dir, type, 0, opts) < 0 && errno != EBUSY)
        fprintf(stderr, "init: mount %s: %s\n", dir, strerror(errno));
}

static pid_t run(char *const argv[], int console) {
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
    setsid();
    if (console) {
        int fd = open("/dev/console", O_RDWR);
        if (fd >= 0) {
            ioctl(fd, TIOCSCTTY, 1);
            dup2(fd, 0);
            dup2(fd, 1);
            dup2(fd, 2);
            if (fd > 2)
                close(fd);
        }
        if (chdir("/root") < 0)
            perror("init: chdir");
    }
    execv(argv[0], argv);
    _exit(127);
}

static void power_off(void) {
    kill(-1, SIGTERM);
    sleep(1);
    kill(-1, SIGKILL);
    sync();
    reboot(RB_POWER_OFF);
}

int main(int argc, char **argv) {
    (void)argc;
    const char *me = strrchr(argv[0], '/') ? strrchr(argv[0], '/') + 1 : argv[0];
    if (getpid() != 1) {
        if (strcmp(me, "poweroff") && strcmp(me, "reboot") && strcmp(me, "halt")) {
            fprintf(stderr, "usage: poweroff\n");
            return 2;
        }
        if (kill(1, SIGTERM) < 0) {
            perror("poweroff");
            return 1;
        }
        return 0;
    }
    setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
    setenv("HOME", "/root", 1);
    setenv("TERM", "linux", 0);
    mnt("proc", "/proc", "proc", NULL);
    mnt("sysfs", "/sys", "sysfs", NULL);
    mnt("devpts", "/dev/pts", "devpts", NULL);
    mnt("tmpfs", "/run", "tmpfs", "mode=0755");
    mnt("tmpfs", "/tmp", "tmpfs", "mode=1777");
    chmod("/tmp", 01777);
    mnt("cgroup2", "/sys/fs/cgroup", "cgroup2", NULL);
    char host[64] = "lynux";
    int hf = open("/etc/hostname", O_RDONLY);
    if (hf >= 0) {
        ssize_t n = read(hf, host, sizeof host - 1);
        close(hf);
        host[n > 0 ? n : 0] = 0;
        host[strcspn(host, "\n")] = 0;
    }
    if (sethostname(host, strlen(host)) < 0)
        perror("init: sethostname");

    struct sigaction sa = {.sa_handler = on_stop};
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGPWR, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    char *rc[] = {"/bin/sh", "/etc/lynux/rc", NULL};
    pid_t rcpid = run(rc, 0);
    char *sh[] = {"/bin/bash", "-l", NULL};
    pid_t con = -1;
    time_t last = 0;
    for (;;) {
        if (stop)
            power_off();
        if (con < 0 && rcpid < 0 && time(NULL) - last >= 2) {
            last = time(NULL);
            con = run(sh, 1);
        }
        pid_t p = waitpid(-1, NULL, 0);
        if (p == con)
            con = -1;
        if (p == rcpid)
            rcpid = -1;
        if (p < 0 && errno == ECHILD)
            sleep(1);
    }
}
