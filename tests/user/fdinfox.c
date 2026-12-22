// /proc/self/fdinfo of fanotify and userfaultfd descriptors. Values that
// differ between machines (inode numbers, devices, mount ids, handles)
// are checked against stat/statx/name_to_handle_at and replaced by names.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static char *fdinfo(int fd) {
    static char b[4096];
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fdinfo/%d", fd);
    int f = open(p, O_RDONLY);
    int n = f < 0 ? -1 : read(f, b, sizeof b - 1);
    if (n < 0) {
        snprintf(b, sizeof b, "fdinfo errno %d\n", errno);
        return b;
    }
    b[n] = 0;
    close(f);
    return b;
}

// Print the lines after pos/flags/mnt_id/ino.
static void tail(const char *label, int fd) {
    printf("-- %s\n", label);
    for (char *l = strtok(fdinfo(fd), "\n"); l; l = strtok(0, "\n"))
        if (strncmp(l, "pos:", 4) && strncmp(l, "flags:", 6) && strncmp(l, "mnt_id:", 7) &&
            strncmp(l, "ino:", 4)) {
            // The ioctls Linux lists include ones Lynux lacks (checked
            // separately).
            char *c = strncmp(l, "API:", 4) ? 0 : strrchr(l, ':');
            if (c)
                printf("%.*s:IOCTLS\n", (int)(c - l), l);
            else
                printf("%s\n", l);
        }
}

struct known {
    char ino[32], dev[32], mnt[32], fh[300];
};
static struct known k[4];
static int nk;

static void learn(const char *path) {
    struct stat st;
    struct statx sx;
    if (stat(path, &st) || statx(AT_FDCWD, path, 0, STATX_MNT_ID, &sx)) {
        printf("stat %s: errno %d\n", path, errno);
        exit(1);
    }
    struct known *x = &k[nk++];
    snprintf(x->ino, sizeof x->ino, "%lx", (unsigned long)st.st_ino);
    snprintf(x->dev, sizeof x->dev, "%x", (major(st.st_dev) << 20) | minor(st.st_dev));
    snprintf(x->mnt, sizeof x->mnt, "%x", (unsigned)sx.stx_mnt_id);
    static uint64_t buf[(sizeof(struct file_handle) + 128) / 8];
    struct file_handle *fh = (struct file_handle *)buf;
    fh->handle_bytes = 128;
    int mid;
    if (name_to_handle_at(AT_FDCWD, path, fh, &mid, 0) == 0) {
        char *o = x->fh;
        unsigned char *b = (unsigned char *)(fh + 1);
        for (unsigned i = 0; i < fh->handle_bytes; i++) o += sprintf(o, "%02x", b[i]);
    }
}

// Replace a field's value by NAME if it matches a known one.
static void subst(char *l, const char *key, int which, const char *name) {
    char *p = strstr(l, key);
    if (!p)
        return;
    p += strlen(key);
    char *e = p + strcspn(p, " ");
    for (int i = 0; i < nk; i++) {
        const char *v = which == 0 ? k[i].ino : which == 1 ? k[i].dev : which == 2 ? k[i].mnt : k[i].fh;
        if (*v && (size_t)(e - p) == strlen(v) && !strncmp(p, v, e - p)) {
            char rest[1024];
            snprintf(rest, sizeof rest, "%s%d%s", name, i, e);
            strcpy(p, rest);
            return;
        }
    }
}

static void fan_tail(const char *label, int fd) {
    printf("-- %s\n", label);
    for (char *l = strtok(fdinfo(fd), "\n"); l; l = strtok(0, "\n")) {
        if (strncmp(l, "fanotify", 8))
            continue;
        char line[1024];
        snprintf(line, sizeof line, "%s", l);
        subst(line, "ino:", 0, "INO");
        subst(line, "sdev:", 1, "DEV");
        subst(line, "mnt_id:", 2, "MNT");
        subst(line, "f_handle:", 3, "FH");
        printf("%s|\n", line);
    }
}

static char *page;
static void *toucher(void *a) {
    (void)a;
    return (void *)(intptr_t)page[0];
}

static void uffd(void) {
    int u = syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
    if (u < 0) {
        printf("userfaultfd: errno %d\n", errno);
        return;
    }
    tail("uffd before API", u);
    struct uffdio_api api = {.api = UFFD_API, .features = UFFD_FEATURE_THREAD_ID};
    if (ioctl(u, UFFDIO_API, &api)) {
        printf("UFFDIO_API: errno %d\n", errno);
        return;
    }
    page = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct uffdio_register r = {.range = {(uintptr_t)page, 4096}, .mode = UFFDIO_REGISTER_MODE_MISSING};
    if (ioctl(u, UFFDIO_REGISTER, &r)) {
        printf("UFFDIO_REGISTER: errno %d\n", errno);
        return;
    }
    // "API:\taa:<features>:<ioctls>": the ioctls field lists at least what
    // UFFDIO_API and UFFDIO_REGISTER reported.
    unsigned long long a, f, io;
    char *api_line = strstr(fdinfo(u), "API:\t");
    if (!api_line || sscanf(api_line, "API:\t%llx:%llx:%llx", &a, &f, &io) != 3) {
        printf("no API line\n");
        return;
    }
    unsigned long long want = api.ioctls | r.ioctls;
    printf("API %llx features %llx ioctls cover API|REGISTER: %d\n", a, f, (io & want) == want);
    tail("uffd registered", u);
    pthread_t t;
    pthread_create(&t, 0, toucher, 0);
    // Wait for the fault to be queued, and look before reading it.
    struct pollfd pf = {.fd = u, .events = POLLIN};
    if (poll(&pf, 1, 5000) != 1) {
        printf("poll: no fault\n");
        return;
    }
    tail("uffd fault queued", u);
    struct uffd_msg m;
    if (read(u, &m, sizeof m) != sizeof m) {
        printf("read: errno %d\n", errno);
        return;
    }
    tail("uffd fault read", u);
    static char src[4096] = {7};
    struct uffdio_copy c = {.dst = (uintptr_t)page, .src = (uintptr_t)src, .len = 4096};
    if (ioctl(u, UFFDIO_COPY, &c))
        printf("UFFDIO_COPY: errno %d\n", errno);
    void *v;
    pthread_join(t, &v);
    printf("thread read %d\n", (int)(intptr_t)v);
    tail("uffd fault resolved", u);
    // A fault resolved before its message is read: the message goes away
    // with the waiter.
    page += 4096;
    struct uffdio_register r2 = {.range = {(uintptr_t)page, 4096}, .mode = UFFDIO_REGISTER_MODE_MISSING};
    if (ioctl(u, UFFDIO_REGISTER, &r2)) {
        printf("second page: errno %d\n", errno);
        return;
    }
    pthread_create(&t, 0, toucher, 0);
    if (poll(&pf, 1, 5000) != 1) {
        printf("poll: no second fault\n");
        return;
    }
    tail("uffd second fault queued", u);
    struct uffdio_zeropage z = {.range = {(uintptr_t)page, 4096}};
    if (ioctl(u, UFFDIO_ZEROPAGE, &z))
        printf("UFFDIO_ZEROPAGE: errno %d\n", errno);
    pthread_join(t, &v);
    printf("thread read %d\n", (int)(intptr_t)v);
    tail("uffd resolved before read", u);
    printf("poll after join: %d\n", poll(&pf, 1, 0));
    int n = read(u, &m, sizeof m);
    printf("read after join: %d errno %d\n", n, n < 0 ? errno : 0);
    close(u);
}

static void fan(void) {
    mkdir("/tmp", 01777);
    mkdir("/tmp/fx", 0755);
    if (mount("tmpfs", "/tmp/fx", "tmpfs", 0, 0)) {
        printf("mount: errno %d\n", errno);
        return;
    }
    mkdir("/tmp/fx/d", 0755);
    close(open("/tmp/fx/f", O_CREAT | O_WRONLY, 0644));
    learn("/tmp/fx/f");
    learn("/tmp/fx/d");
    learn("/tmp/fx");
    int g = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, O_RDONLY | O_LARGEFILE);
    if (g < 0) {
        printf("fanotify_init: errno %d\n", errno);
        return;
    }
    fan_tail("fanotify no marks", g);
    int e = 0;
    e |= fanotify_mark(g, FAN_MARK_ADD, FAN_MODIFY | FAN_CLOSE_WRITE, AT_FDCWD, "/tmp/fx/f");
    e |= fanotify_mark(g, FAN_MARK_ADD, FAN_OPEN | FAN_EVENT_ON_CHILD | FAN_ONDIR, AT_FDCWD, "/tmp/fx/d");
    e |= fanotify_mark(g, FAN_MARK_ADD | FAN_MARK_IGNORED_MASK | FAN_MARK_IGNORED_SURV_MODIFY, FAN_ACCESS,
                       AT_FDCWD, "/tmp/fx/d");
    e |= fanotify_mark(g, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN, AT_FDCWD, "/tmp/fx");
    e |= fanotify_mark(g, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_CLOSE_NOWRITE, AT_FDCWD, "/tmp/fx");
    if (e)
        printf("fanotify_mark: errno %d\n", errno);
    fan_tail("fanotify marks", g);
    // Adding to an existing mark keeps its place.
    fanotify_mark(g, FAN_MARK_ADD, FAN_ACCESS, AT_FDCWD, "/tmp/fx/f");
    fanotify_mark(g, FAN_MARK_REMOVE | FAN_MARK_MOUNT, FAN_OPEN, AT_FDCWD, "/tmp/fx");
    fan_tail("fanotify after add and remove", g);
    close(g);
    g = fanotify_init(FAN_CLASS_CONTENT | FAN_UNLIMITED_QUEUE, O_RDWR | O_APPEND);
    fan_tail("fanotify content group", g);
    close(g);
}

int main(void) {
    uffd();
    fan();
    printf("TEST PASS fdinfox\n");
    return 0;
}
