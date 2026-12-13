// /proc/PID/fdinfo per file type, statx mount IDs and attributes, and the
// open flags files keep (F_GETFL). Values that differ between boots
// (mount IDs, inode numbers, pids) are checked against statx, fstat and
// mountinfo instead of printed.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>

// Newer than some build hosts' headers.
#ifndef STATX_MNT_ID_UNIQUE
#define STATX_MNT_ID_UNIQUE 0x4000U
#endif
#ifndef STATX_ATTR_MOUNT_ROOT
#define STATX_ATTR_MOUNT_ROOT 0x2000
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

static unsigned long long mnt_of(int fd, const char *p) {
    struct statx x;
    if (statx(fd, p, p[0] ? 0 : AT_EMPTY_PATH, STATX_BASIC_STATS, &x)) return 0;
    return x.stx_mnt_id;
}

static unsigned long kdev(dev_t d) { return (unsigned long)major(d) << 20 | minor(d); }

static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }

// fdinfo of `fd`, with mnt_id/ino checked against statx/fstat, timer
// nanoseconds dropped and epoll lines sorted.
static void show(const char *what, int fd) {
    char p[64], b[8192];
    sprintf(p, "/proc/self/fdinfo/%d", fd);
    int f = open(p, O_RDONLY);
    int n = read(f, b, sizeof b - 1);
    close(f);
    b[n < 0 ? 0 : n] = 0;
    struct stat st;
    fstat(fd, &st);
    printf("== %s\n", what);
    char *lines[64];
    int nl = 0;
    for (char *s = strtok(b, "\n"); s; s = strtok(NULL, "\n")) lines[nl++] = s;
    qsort(lines, nl, sizeof *lines, cmp);
    for (int i = 0; i < nl; i++) {
        char *l = lines[i];
        unsigned long long v;
        long a, c;
        if (sscanf(l, "mnt_id:\t%llu", &v) == 1) {
            printf("mnt_id: %s\n", v == mnt_of(fd, "") ? "== statx" : "!= statx");
        } else if (sscanf(l, "ino:\t%llu", &v) == 1) {
            printf("ino: %s\n", v == st.st_ino ? "== fstat" : "!= fstat");
        } else if (sscanf(l, "it_value: (%ld, %ld)", &a, &c) == 2) {
            printf("it_value: (%ld, _)\n", a);
        } else if (!strncmp(l, "Pid:", 4) || !strncmp(l, "NSpid:", 6)) {
            continue;
        } else if (!strncmp(l, "tfd:", 4) || !strncmp(l, "inotify", 7)) {
            // ino:/sdev: of the target are checked by the caller.
            char *x = strstr(l, " ino:");
            if (x) *x = 0;
            puts(l);
        } else {
            puts(l);
        }
    }
}

static void field(int fd, const char *key, char *out) {
    char p[64], b[8192];
    sprintf(p, "/proc/self/fdinfo/%d", fd);
    int f = open(p, O_RDONLY);
    int n = read(f, b, sizeof b - 1);
    close(f);
    b[n < 0 ? 0 : n] = 0;
    char *s = strstr(b, key);
    out[0] = 0;
    if (s) sscanf(s + strlen(key), "%255[^\n]", out);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    mkdir("/tmp", 01777);
    int f = open("/tmp/x", O_CREAT | O_TRUNC | O_RDWR | O_APPEND | O_CLOEXEC, 0644);
    if (write(f, "hello", 5) != 5) return 1;
    show("file", f);
    int d = open("/tmp", O_RDONLY | O_DIRECTORY);
    show("dir", d);
    int pp[2];
    if (pipe2(pp, O_NONBLOCK)) return 1;
    show("pipe read", pp[0]);
    show("pipe write", pp[1]);
    int e = eventfd(5, EFD_SEMAPHORE | EFD_NONBLOCK);
    show("eventfd", e);
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGUSR1);
    sigaddset(&m, SIGTERM);
    int s = signalfd(-1, &m, 0);
    show("signalfd", s);
    int t = timerfd_create(CLOCK_MONOTONIC, 0);
    struct itimerspec it = {{1, 500}, {100, 0}};
    timerfd_settime(t, 0, &it, 0);
    show("timerfd", t);
    int t2 = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK);
    it.it_value.tv_sec = 2000000000;
    timerfd_settime(t2, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET, &it, 0);
    it.it_value.tv_sec = 0;
    it.it_interval.tv_sec = 0;
    it.it_interval.tv_nsec = 0;
    timerfd_settime(t2, TFD_TIMER_ABSTIME, &it, 0);
    show("timerfd disarmed abstime", t2);
    int ep = epoll_create1(0);
    struct epoll_event ev = {EPOLLIN | EPOLLET, {.u64 = 0x1234}};
    epoll_ctl(ep, EPOLL_CTL_ADD, e, &ev);
    ev.events = EPOLLOUT;
    ev.data.u64 = 7;
    epoll_ctl(ep, EPOLL_CTL_ADD, pp[1], &ev);
    show("epoll", ep);
    char v[256];
    struct stat st;
    fstat(e, &st);
    char want[128];
    sprintf(want, "ino:%lx sdev:%lx", (unsigned long)st.st_ino, kdev(st.st_dev));
    field(ep, "data:             1234  pos:0 ", v);
    printf("epoll eventfd target %s\n", !strcmp(v, want) ? "== fstat" : v);
    int in = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(in, "/tmp", IN_CREATE | IN_DELETE);
    show("inotify", in);
    stat("/tmp", &st);
    struct {
        struct file_handle h;
        unsigned char b[128];
    } fh = {.h.handle_bytes = 128};
    int mid;
    name_to_handle_at(AT_FDCWD, "/tmp", &fh.h, &mid, 0);
    sprintf(want, "%lx sdev:%lx mask:300 ignored_mask:0 fhandle-bytes:%x fhandle-type:%x f_handle:",
            (unsigned long)st.st_ino, kdev(st.st_dev), fh.h.handle_bytes, fh.h.handle_type);
    for (unsigned i = 0; i < fh.h.handle_bytes; i++) sprintf(want + strlen(want), "%02x", fh.b[i]);
    field(in, "inotify wd:1 ino:", v);
    printf("inotify watch %s\n", !strcmp(v, want) ? "== stat, name_to_handle_at" : v);
    pid_t c = fork();
    if (!c) {
        pause();
        _exit(0);
    }
    int pf = syscall(SYS_pidfd_open, c, 0);
    show("pidfd", pf);
    field(pf, "Pid:\t", v);
    printf("pidfd Pid %s\n", atoi(v) == c ? "== child" : v);
    kill(c, SIGKILL);
    waitpid(c, 0, 0);
    field(pf, "Pid:\t", v);
    printf("reaped pidfd Pid %s\n", v);
    field(pf, "NSpid:\t", v);
    printf("reaped pidfd NSpid %s\n", v);
    int mf = memfd_create("mm", MFD_ALLOW_SEALING);
    show("memfd", mf);
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    show("unix socket", sv[0]);
    char cb[CMSG_SPACE(2 * sizeof(int))];
    struct iovec io = {"x", 1};
    struct msghdr mh = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
    struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(2 * sizeof(int));
    memcpy(CMSG_DATA(cm), (int[]){f, d}, 2 * sizeof(int));
    sendmsg(sv[1], &mh, 0);
    field(sv[0], "scm_fds: ", v);
    printf("unix socket with 2 in flight: scm_fds %s\n", v);
    int op = open("/tmp/x", O_PATH | O_NOFOLLOW);
    show("O_PATH", op);
    int pr = open("/proc/self/status", O_RDONLY);
    show("proc file", pr);

    // The directory lists exactly the open descriptors.
    DIR *dd = opendir("/proc/self/fdinfo");
    int same = 1, cnt = 0;
    struct dirent *de;
    while ((de = readdir(dd))) {
        if (de->d_name[0] == '.') continue;
        cnt++;
        if (fcntl(atoi(de->d_name), F_GETFD) < 0 && atoi(de->d_name) != dirfd(dd)) same = 0;
    }
    closedir(dd);
    printf("fdinfo lists open fds: %d (%d)\n", same, cnt > 15);
    errno = 0;
    int r = open("/proc/self/fdinfo/999", O_RDONLY);
    int er = errno;
    printf("fdinfo/999: %d errno %d\n", r, er);

    // statx: mount IDs, MOUNT_ROOT, attribute masks, requested fields.
    FILE *mi = fopen("/proc/self/mountinfo", "r");
    char line[512];
    unsigned long long root_id = 0, proc_id = 0;
    static char mps[64][256];
    int nmp = 0;
    while (fgets(line, sizeof line, mi)) {
        unsigned long long id;
        char mp[256];
        if (sscanf(line, "%llu %*u %*s %*s %255s", &id, mp) == 2) {
            if (!strcmp(mp, "/")) root_id = id;
            if (!strcmp(mp, "/proc")) proc_id = id;
            if (nmp < 64) strcpy(mps[nmp++], mp);
        }
    }
    fclose(mi);
    printf("statx / mnt_id == mountinfo: %d\n", mnt_of(AT_FDCWD, "/") == root_id);
    printf("statx /proc mnt_id == mountinfo: %d\n", mnt_of(AT_FDCWD, "/proc") == proc_id);
    printf("statx /proc/self/status mnt_id == mountinfo: %d\n", mnt_of(AT_FDCWD, "/proc/self/status") == proc_id);
    const char *paths[] = {"/", "/tmp", "/tmp/x", "/proc", "/proc/self/status"};
    for (int i = 0; i < 5; i++) {
        struct statx x;
        statx(AT_FDCWD, paths[i], 0, STATX_BASIC_STATS, &x);
        int is_mnt = 0;
        for (int j = 0; j < nmp; j++) is_mnt |= !strcmp(mps[j], paths[i]);
        int root = !!(x.stx_attributes & STATX_ATTR_MOUNT_ROOT);
        printf("statx %-18s mask %#x MOUNT_ROOT == mountinfo: %d other attributes %#llx attributes_mask %#llx\n",
               paths[i], x.stx_mask, root == is_mnt, (unsigned long long)(x.stx_attributes & ~STATX_ATTR_MOUNT_ROOT),
               (unsigned long long)x.stx_attributes_mask);
    }
    struct statx x;
    memset(&x, 0xff, sizeof x);
    statx(AT_FDCWD, "/tmp/x", 0, 0, &x);
    printf("statx mask 0: %#x mtime %lld ctime %lld\n", x.stx_mask, (long long)x.stx_mtime.tv_sec,
           (long long)x.stx_ctime.tv_sec);
    statx(AT_FDCWD, "/tmp/x", 0, STATX_MNT_ID_UNIQUE, &x);
    printf("statx MNT_ID_UNIQUE: mask %#x\n", x.stx_mask);
    statx(e, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &x);
    printf("statx eventfd mask %#x attributes_mask %#llx mnt_id != root: %d\n", x.stx_mask,
           (unsigned long long)x.stx_attributes_mask, x.stx_mnt_id != root_id);
    puts("TEST PASS fdinfo");
    return 0;
}
