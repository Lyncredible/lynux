// Linux fanotify(7): fanotify_init(2), fanotify_mark(2), inode & mount marks,
// event coalescing, delivered event fd, FIONREAD, poll, remove and flush.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

// fanotify_init flag combinations and fanotify_mark mask validation.
static void validation(void) {
    int fd;
    // FID reporting is a notification-class feature.
    CHECK((fd = fanotify_init(FAN_CLASS_NOTIF | FAN_REPORT_FID, O_RDONLY)) >= 0);
    close(fd);
    CHECK((fd = fanotify_init(FAN_REPORT_DIR_FID | FAN_REPORT_NAME, O_RDONLY)) >= 0);
    close(fd);
    ERR(fanotify_init(FAN_CLASS_CONTENT | FAN_REPORT_FID, O_RDONLY), EINVAL);
    ERR(fanotify_init(FAN_REPORT_NAME, O_RDONLY), EINVAL);
    ERR(fanotify_init(FAN_REPORT_TARGET_FID | FAN_REPORT_FID, O_RDONLY), EINVAL);
    ERR(fanotify_init(FAN_REPORT_PIDFD | FAN_REPORT_TID, O_RDONLY), EINVAL);
    ERR(fanotify_init(0x8000000, O_RDONLY), EINVAL);
    ERR(fanotify_init(0, O_ACCMODE), EINVAL);

    // Dir-entry and other inode events need a fid group; unknown bits fail.
    int nf = fanotify_init(FAN_CLASS_NOTIF, O_RDONLY);
    CHECK(nf >= 0);
    unsigned long dirent[] = {FAN_CREATE, FAN_DELETE, FAN_MOVED_FROM, FAN_MOVED_TO, FAN_ATTRIB, FAN_DELETE_SELF, FAN_MOVE_SELF};
    for (unsigned i = 0; i < sizeof dirent / sizeof dirent[0]; i++) {
        ERR(fanotify_mark(nf, FAN_MARK_ADD, dirent[i], AT_FDCWD, "/tmp"), EINVAL);
        ERR(fanotify_mark(nf, FAN_MARK_ADD, dirent[i] | FAN_EVENT_ON_CHILD | FAN_ONDIR, AT_FDCWD, "/tmp"), EINVAL);
        ERR(fanotify_mark(nf, FAN_MARK_ADD | FAN_MARK_MOUNT, dirent[i], AT_FDCWD, "/tmp"), EINVAL);
        ERR(fanotify_mark(nf, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, dirent[i], AT_FDCWD, "/tmp"), EINVAL);
    }
    ERR(fanotify_mark(nf, FAN_MARK_ADD, 0x8000, AT_FDCWD, "/tmp"), EINVAL);   // FS_ERROR on an inode
    ERR(fanotify_mark(nf, FAN_MARK_ADD, 0x80000000ul, AT_FDCWD, "/tmp"), EINVAL);
    ERR(fanotify_mark(nf, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, "/tmp"), EINVAL); // notif class
    ERR(fanotify_mark(nf, FAN_MARK_ADD | FAN_MARK_MOUNT | FAN_MARK_FILESYSTEM, FAN_OPEN, AT_FDCWD, "/tmp"), EINVAL);
    // Legacy ignored masks drop event flags before validation.
    CHECK(fanotify_mark(nf, FAN_MARK_ADD | FAN_MARK_IGNORED_MASK, FAN_OPEN | FAN_ONDIR, AT_FDCWD, "/tmp") == 0);

    // Mount and filesystem marks are flushed separately.
    CHECK(fanotify_mark(nf, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN, AT_FDCWD, "/") == 0);
    CHECK(fanotify_mark(nf, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_OPEN, AT_FDCWD, "/") == 0);
    CHECK(fanotify_mark(nf, FAN_MARK_FLUSH | FAN_MARK_MOUNT, 0, AT_FDCWD, NULL) == 0);
    CHECK(fanotify_mark(nf, FAN_MARK_REMOVE | FAN_MARK_FILESYSTEM, FAN_OPEN, AT_FDCWD, "/") == 0);
    ERR(fanotify_mark(nf, FAN_MARK_REMOVE | FAN_MARK_MOUNT, FAN_OPEN, AT_FDCWD, "/"), ENOENT);
    close(nf);

    // A fid group still rejects inode events on mount marks.
    int ff = fanotify_init(FAN_CLASS_NOTIF | FAN_REPORT_FID, O_RDONLY);
    CHECK(ff >= 0);
    ERR(fanotify_mark(ff, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_CREATE, AT_FDCWD, "/tmp"), EINVAL);
    close(ff);

    // Unprivileged: only fid groups, and no unlimited queue.
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(setresuid(1000, 1000, 1000) == 0);
        ERR(fanotify_init(FAN_CLASS_NOTIF, O_RDONLY), EPERM);
        ERR(fanotify_init(FAN_REPORT_FID | FAN_UNLIMITED_QUEUE, O_RDONLY), EPERM);
        int u = fanotify_init(FAN_REPORT_FID, O_RDONLY);
        CHECK(u >= 0);
        ERR(fanotify_mark(u, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN, AT_FDCWD, "/"), EPERM);
        _exit(0);
    }
    int st;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("validation ok");
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    // Init validation and CAP_SYS_ADMIN requirement.
    ERR(fanotify_init(0x80000000U, O_RDONLY), EINVAL);
    ERR(fanotify_init(FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT, O_RDONLY), EINVAL);
    ERR(fanotify_init(FAN_CLASS_NOTIF, O_CREAT), EINVAL);

    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(setgid(1000) == 0 && setuid(1000) == 0);
        ERR(fanotify_init(FAN_CLASS_NOTIF, O_RDONLY), EPERM);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

    int ffd = fanotify_init(FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_NOTIF, O_RDONLY | O_CLOEXEC);
    CHECK(ffd >= 0 && fcntl(ffd, F_GETFD) == FD_CLOEXEC);

    mkdir("/mnt", 0755);
    CHECK(mount("fantmp", "/mnt", "tmpfs", 0, 0) == 0);
    int f = open("/mnt/f1", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(f >= 0);
    CHECK(write(f, "hello", 5) == 5);
    close(f);

    // Mark validation.
    ERR(fanotify_mark(99, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, "/mnt/f1"), EBADF);
    ERR(fanotify_mark(0, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, "/mnt/f1"), EINVAL);
    ERR(fanotify_mark(ffd, 0, FAN_OPEN, AT_FDCWD, "/mnt/f1"), EINVAL);
    ERR(fanotify_mark(ffd, FAN_MARK_ADD | FAN_MARK_REMOVE, FAN_OPEN, AT_FDCWD, "/mnt/f1"), EINVAL);
    ERR(fanotify_mark(ffd, FAN_MARK_ADD, 0, AT_FDCWD, "/mnt/f1"), EINVAL);
    ERR(fanotify_mark(ffd, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, "/mnt/nope"), ENOENT);
    ERR(fanotify_mark(ffd, FAN_MARK_ADD | FAN_MARK_ONLYDIR, FAN_OPEN, AT_FDCWD, "/mnt/f1"), ENOTDIR);
    puts("args ok");

    // Inode mark: OPEN + MODIFY + ACCESS + CLOSE_WRITE coalesce and deliver a readable fd.
    CHECK(fanotify_mark(ffd, FAN_MARK_ADD,
                        FAN_OPEN | FAN_MODIFY | FAN_ACCESS | FAN_CLOSE_WRITE,
                        AT_FDCWD, "/mnt/f1") == 0);
    struct stat orig;
    CHECK(stat("/mnt/f1", &orig) == 0);

    f = open("/mnt/f1", O_RDWR);
    CHECK(f >= 0);
    CHECK(pwrite(f, "WORLD", 5, 0) == 5);
    char b[8] = {0};
    CHECK(pread(f, b, 5, 0) == 5);
    close(f);

    struct pollfd pf = { .fd = ffd, .events = POLLIN };
    CHECK(poll(&pf, 1, 1000) == 1 && (pf.revents & POLLIN));
    int avail = 0;
    CHECK(ioctl(ffd, FIONREAD, &avail) == 0 && avail >= (int)sizeof(struct fanotify_event_metadata));

    // Short read when data is queued returns EINVAL.
    char tiny[8];
    ERR(read(ffd, tiny, sizeof tiny), EINVAL);

    struct fanotify_event_metadata ev[8];
    ssize_t n = read(ffd, ev, sizeof ev);
    CHECK(n >= (ssize_t)sizeof(struct fanotify_event_metadata) && (n % 24) == 0);
    uint64_t got_mask = 0;
    for (ssize_t off = 0; off < n; off += 24) {
        struct fanotify_event_metadata *m = (struct fanotify_event_metadata *)((char *)ev + off);
        CHECK(m->vers == FANOTIFY_METADATA_VERSION && m->metadata_len == 24 && m->event_len == 24);
        CHECK(m->pid == getpid() && m->fd >= 0);
        CHECK(fcntl(m->fd, F_GETFD) == FD_CLOEXEC);
        struct stat es;
        CHECK(fstat(m->fd, &es) == 0 && es.st_dev == orig.st_dev && es.st_ino == orig.st_ino);
        char rb[8] = {0};
        CHECK(pread(m->fd, rb, 5, 0) == 5 && memcmp(rb, "WORLD", 5) == 0);
        got_mask |= m->mask;
        close(m->fd);
    }
    CHECK((got_mask & (FAN_OPEN | FAN_MODIFY | FAN_ACCESS | FAN_CLOSE_WRITE)) ==
          (FAN_OPEN | FAN_MODIFY | FAN_ACCESS | FAN_CLOSE_WRITE));
    ERR(read(ffd, ev, sizeof ev), EAGAIN);

    // Remove and flush marks stop further events.
    CHECK(fanotify_mark(ffd, FAN_MARK_REMOVE, FAN_OPEN | FAN_MODIFY | FAN_ACCESS | FAN_CLOSE_WRITE,
                        AT_FDCWD, "/mnt/f1") == 0);
    f = open("/mnt/f1", O_RDONLY);
    CHECK(f >= 0);
    close(f);
    ERR(read(ffd, ev, sizeof ev), EAGAIN);
    puts("inode ok");

    // Mount-wide mark catches events on newly created files on /mnt.
    CHECK(fanotify_mark(ffd, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN | FAN_CLOSE_WRITE,
                        AT_FDCWD, "/mnt") == 0);
    f = open("/mnt/f2", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(f >= 0);
    CHECK(write(f, "xy", 2) == 2);
    close(f);
    n = read(ffd, ev, sizeof ev);
    CHECK(n >= 24);
    got_mask = 0;
    for (ssize_t off = 0; off < n; off += 24) {
        struct fanotify_event_metadata *m = (struct fanotify_event_metadata *)((char *)ev + off);
        got_mask |= m->mask;
        if (m->fd >= 0)
            close(m->fd);
    }
    CHECK((got_mask & (FAN_OPEN | FAN_CLOSE_WRITE)) == (FAN_OPEN | FAN_CLOSE_WRITE));

    CHECK(fanotify_mark(ffd, FAN_MARK_FLUSH | FAN_MARK_MOUNT, 0, AT_FDCWD, NULL) == 0);
    f = open("/mnt/f2", O_RDONLY);
    CHECK(f >= 0);
    close(f);
    ERR(read(ffd, ev, sizeof ev), EAGAIN);
    close(ffd);
    puts("mount ok");

    validation();
    puts("TEST PASS fanotify");
    return 0;
}
