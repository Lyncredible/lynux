// inotify: file and directory events, names, cookies, ONESHOT, rm_watch,
// MASK_ADD/MASK_CREATE, DELETE_SELF + IGNORED, FIONREAD, short reads, poll.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

struct ev { int wd; unsigned mask, cookie; char name[64]; };
static struct ev evs[64];
static int nev;

// Read all queued events (nonblocking fd).
static void drain(int fd) {
    char buf[4096] __attribute__((aligned(8)));
    nev = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0) {
            CHECK(errno == EAGAIN);
            return;
        }
        for (char *p = buf; p < buf + n;) {
            struct inotify_event *e = (void *)p;
            CHECK(nev < 64);
            evs[nev].wd = e->wd, evs[nev].mask = e->mask, evs[nev].cookie = e->cookie;
            snprintf(evs[nev].name, 64, "%s", e->len ? e->name : "");
            CHECK(e->len % 16 == 0);
            nev++;
            p += sizeof *e + e->len;
        }
    }
}

// Index of the first event from `from` matching (wd, mask, name), or -1.
static int find(int from, int wd, unsigned mask, const char *name) {
    for (int k = from; k < nev; k++)
        if (evs[k].wd == wd && evs[k].mask == mask && !strcmp(evs[k].name, name)) return k;
    return -1;
}

static void dump(void) {
    for (int k = 0; k < nev; k++) printf("  ev wd=%d mask=%#x cookie=%u name=%s\n", evs[k].wd, evs[k].mask, evs[k].cookie, evs[k].name);
}
#define HAS(wd, m, n) do { if (find(0, wd, m, n) < 0) { dump(); CHECK(find(0, wd, m, n) >= 0); } } while (0)
#define NOT(wd, m, n) do { if (find(0, wd, m, n) >= 0) { dump(); CHECK(find(0, wd, m, n) < 0); } } while (0)

int main(void) {
    const char *D = "/tmp/ino";
    mkdir(D, 0755);
    CHECK(chdir(D) == 0);
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    CHECK(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC));
    CHECK(inotify_init1(0x12345) == -1 && errno == EINVAL);
    CHECK(read(fd, evs, sizeof evs) == -1 && errno == EAGAIN);

    // Errors.
    CHECK(inotify_add_watch(fd, D, 0) == -1 && errno == EINVAL);
    CHECK(inotify_add_watch(fd, "/nonexistent", IN_ALL_EVENTS) == -1 && errno == ENOENT);
    CHECK(inotify_add_watch(0, D, IN_ALL_EVENTS) == -1 && errno == EINVAL);
    CHECK(inotify_rm_watch(fd, 999) == -1 && errno == EINVAL);
    CHECK(inotify_add_watch(fd, D, IN_ALL_EVENTS | IN_MASK_ADD | IN_MASK_CREATE) == -1 && errno == EINVAL);
    int t = open("plain", O_CREAT | O_WRONLY, 0644);
    close(t);
    CHECK(inotify_add_watch(fd, "plain", IN_ALL_EVENTS | IN_ONLYDIR) == -1 && errno == ENOTDIR);

    // Directory watch: create/modify/close/attrib/rename/delete with names.
    int wd = inotify_add_watch(fd, D, IN_ALL_EVENTS);
    CHECK(wd > 0);
    CHECK(inotify_add_watch(fd, D, IN_ALL_EVENTS) == wd); // same inode: same wd
    CHECK(inotify_add_watch(fd, D, IN_ALL_EVENTS | IN_MASK_CREATE) == -1 && errno == EEXIST);
    drain(fd);
    t = open("a", O_CREAT | O_WRONLY, 0644);
    CHECK(write(t, "hello", 5) == 5);
    close(t);
    chmod("a", 0600);
    rename("a", "b");
    mkdir("sub", 0755);
    unlink("b");
    rmdir("sub");
    drain(fd);
    HAS(wd, IN_CREATE, "a");
    HAS(wd, IN_OPEN, "a");
    HAS(wd, IN_MODIFY, "a");
    HAS(wd, IN_CLOSE_WRITE, "a");
    HAS(wd, IN_ATTRIB, "a");
    int f = find(0, wd, IN_MOVED_FROM, "a"), to = find(0, wd, IN_MOVED_TO, "b");
    CHECK(f >= 0 && to == f + 1 && evs[f].cookie && evs[f].cookie == evs[to].cookie);
    HAS(wd, IN_CREATE | IN_ISDIR, "sub");
    HAS(wd, IN_DELETE, "b");
    HAS(wd, IN_DELETE | IN_ISDIR, "sub");
    CHECK(find(0, wd, IN_CREATE, "a") < find(0, wd, IN_MODIFY, "a"));

    // Identical consecutive events merge.
    t = open("plain", O_WRONLY);
    drain(fd);
    for (int k = 0; k < 5; k++) CHECK(write(t, "x", 1) == 1);
    drain(fd);
    CHECK(nev == 1 && evs[0].mask == IN_MODIFY && !strcmp(evs[0].name, "plain"));
    close(t);

    // File watch (tail -f style): MODIFY without name; read-only close.
    int wf = inotify_add_watch(fd, "plain", IN_MODIFY | IN_CLOSE_NOWRITE | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF);
    CHECK(wf > 0 && wf != wd);
    drain(fd);
    t = open("plain", O_WRONLY | O_APPEND);
    CHECK(write(t, "more", 4) == 4);
    close(t);
    t = open("plain", O_RDONLY);
    close(t);
    drain(fd);
    HAS(wf, IN_MODIFY, "");
    HAS(wf, IN_CLOSE_NOWRITE, "");
    NOT(wf, IN_OPEN, ""); // not in this watch's mask
    HAS(wd, IN_MODIFY, "plain");

    // FIONREAD and too-small reads.
    t = open("plain", O_WRONLY | O_APPEND);
    CHECK(write(t, "y", 1) == 1);
    int avail = 0;
    CHECK(ioctl(fd, FIONREAD, &avail) == 0 && avail > 0);
    char small[8];
    CHECK(read(fd, small, sizeof small) == -1 && errno == EINVAL);
    struct pollfd pf = {.fd = fd, .events = POLLIN};
    CHECK(poll(&pf, 1, 0) == 1 && (pf.revents & POLLIN));
    drain(fd);
    CHECK(poll(&pf, 1, 0) == 0);
    close(t);
    drain(fd);

    // Move and delete of the watched file itself.
    rename("plain", "moved");
    drain(fd);
    HAS(wf, IN_MOVE_SELF, "");
    unlink("moved");
    drain(fd);
    HAS(wf, IN_ATTRIB, "");
    HAS(wf, IN_DELETE_SELF, "");
    HAS(wf, IN_IGNORED, "");
    CHECK(inotify_rm_watch(fd, wf) == -1 && errno == EINVAL); // already gone

    // DELETE_SELF waits for the last open descriptor.
    t = open("held", O_CREAT | O_RDWR, 0644);
    int wh = inotify_add_watch(fd, "held", IN_DELETE_SELF | IN_ATTRIB);
    unlink("held");
    drain(fd);
    HAS(wh, IN_ATTRIB, "");
    NOT(wh, IN_DELETE_SELF, "");
    close(t);
    drain(fd);
    HAS(wh, IN_DELETE_SELF, "");
    HAS(wh, IN_IGNORED, "");

    // ONESHOT: one event, then IGNORED.
    t = open("one", O_CREAT | O_WRONLY, 0644);
    int wo = inotify_add_watch(fd, "one", IN_MODIFY | IN_ONESHOT);
    drain(fd);
    CHECK(write(t, "1", 1) == 1);
    CHECK(write(t, "2", 1) == 1);
    CHECK(fsync(t) == 0);
    close(t);
    t = open("one", O_WRONLY);
    CHECK(write(t, "3", 1) == 1);
    close(t);
    drain(fd);
    int c = 0;
    for (int k = 0; k < nev; k++) c += evs[k].wd == wo && evs[k].mask == IN_MODIFY;
    CHECK(c == 1);
    HAS(wo, IN_IGNORED, "");

    // MASK_ADD widens; plain re-add replaces.
    int wm = inotify_add_watch(fd, "one", IN_ATTRIB);
    CHECK(inotify_add_watch(fd, "one", IN_MODIFY | IN_MASK_ADD) == wm);
    drain(fd);
    t = open("one", O_WRONLY);
    CHECK(write(t, "4", 1) == 1);
    close(t);
    chmod("one", 0640);
    drain(fd);
    HAS(wm, IN_MODIFY, "");
    HAS(wm, IN_ATTRIB, "");
    CHECK(inotify_add_watch(fd, "one", IN_ATTRIB) == wm);
    t = open("one", O_WRONLY);
    CHECK(write(t, "5", 1) == 1);
    close(t);
    drain(fd);
    NOT(wm, IN_MODIFY, "");

    // rm_watch queues IGNORED; nothing after.
    CHECK(inotify_rm_watch(fd, wm) == 0);
    drain(fd);
    HAS(wm, IN_IGNORED, "");
    chmod("one", 0600);
    drain(fd);
    NOT(wm, IN_ATTRIB, "");

    // A descriptor held across a rename reports under the new entry.
    mkdir("dst", 0755);
    int wdst = inotify_add_watch(fd, "dst", IN_ALL_EVENTS);
    t = open("ren", O_CREAT | O_WRONLY, 0644);
    CHECK(rename("ren", "dst/ren2") == 0);
    drain(fd);
    CHECK(write(t, "r", 1) == 1);
    close(t);
    drain(fd);
    HAS(wdst, IN_MODIFY, "ren2");
    HAS(wdst, IN_CLOSE_WRITE, "ren2");
    NOT(wd, IN_MODIFY, "ren");
    NOT(wd, IN_CLOSE_WRITE, "ren");

    // Hard links in two watched directories: each descriptor reports
    // through its own entry, and renaming one alias moves only that one.
    mkdir("h1", 0755);
    mkdir("h2", 0755);
    close(open("h1/x", O_CREAT | O_WRONLY, 0644));
    CHECK(link("h1/x", "h2/y") == 0);
    int w1 = inotify_add_watch(fd, "h1", IN_MODIFY | IN_CLOSE_WRITE);
    int w2 = inotify_add_watch(fd, "h2", IN_MODIFY | IN_CLOSE_WRITE);
    int fx = open("h1/x", O_WRONLY), fy = open("h2/y", O_WRONLY);
    drain(fd);
    CHECK(write(fx, "1", 1) == 1);
    drain(fd);
    HAS(w1, IN_MODIFY, "x");
    NOT(w2, IN_MODIFY, "y");
    CHECK(write(fy, "2", 1) == 1);
    drain(fd);
    HAS(w2, IN_MODIFY, "y");
    NOT(w1, IN_MODIFY, "x");
    CHECK(rename("h2/y", "h2/z") == 0);
    drain(fd);
    CHECK(write(fx, "3", 1) == 1);
    CHECK(write(fy, "4", 1) == 1);
    drain(fd);
    HAS(w1, IN_MODIFY, "x");
    HAS(w2, IN_MODIFY, "z");
    NOT(w2, IN_MODIFY, "y");
    close(fx);
    close(fy);
    drain(fd);
    HAS(w1, IN_CLOSE_WRITE, "x");
    HAS(w2, IN_CLOSE_WRITE, "z");

    // rename between two names of one inode: a no-op, with no events.
    close(open("s1", O_CREAT | O_WRONLY, 0644));
    CHECK(link("s1", "s2") == 0);
    int fs1 = open("s1", O_WRONLY);
    drain(fd);
    CHECK(rename("s1", "s2") == 0);
    CHECK(access("s1", F_OK) == 0 && access("s2", F_OK) == 0);
    drain(fd);
    NOT(wd, IN_MOVED_FROM, "s1");
    NOT(wd, IN_MOVED_TO, "s2");
    CHECK(write(fs1, "s", 1) == 1);
    drain(fd);
    HAS(wd, IN_MODIFY, "s1");
    NOT(wd, IN_MODIFY, "s2");
    close(fs1);

    // Unlink, then link the inode back under the same name: a new open gets
    // a new entry; renaming it doesn't move the old descriptor's.
    close(open("u1", O_CREAT | O_WRONLY, 0644));
    int fu_old = open("u1", O_WRONLY);
    CHECK(link("u1", "keep") == 0 && unlink("u1") == 0 && link("keep", "u1") == 0);
    int fu_new = open("u1", O_WRONLY);
    CHECK(rename("u1", "u2") == 0);
    drain(fd);
    CHECK(write(fu_new, "n", 1) == 1);
    drain(fd);
    HAS(wd, IN_MODIFY, "u2");
    CHECK(write(fu_old, "o", 1) == 1);
    drain(fd);
    HAS(wd, IN_MODIFY, "u1");
    NOT(wd, IN_MODIFY, "u2");
    close(fu_old);
    close(fu_new);

    // Read variants: pread, readv, preadv, sendfile (ACCESS in, MODIFY out).
    t = open("rd", O_CREAT | O_RDWR, 0644);
    CHECK(write(t, "abcdef", 6) == 6);
    int wr = inotify_add_watch(fd, "rd", IN_ACCESS);
    drain(fd);
    char rb[4];
    CHECK(pread(t, rb, 2, 0) == 2);
    drain(fd);
    HAS(wr, IN_ACCESS, "");
    HAS(wd, IN_ACCESS, "rd");
    struct iovec iv = {rb, 2};
    CHECK(lseek(t, 0, SEEK_SET) == 0 && readv(t, &iv, 1) == 2);
    drain(fd);
    HAS(wr, IN_ACCESS, "");
    CHECK(preadv(t, &iv, 1, 2) == 2);
    drain(fd);
    HAS(wr, IN_ACCESS, "");
    int so = open("sf", O_CREAT | O_WRONLY, 0644);
    off_t so_off = 0;
    CHECK(sendfile(so, t, &so_off, 3) == 3);
    drain(fd);
    HAS(wr, IN_ACCESS, "");
    HAS(wd, IN_MODIFY, "sf");
    close(so);
    close(t);

    // An O_PATH descriptor as the last reference: DELETE_SELF at its close.
    close(open("op", O_CREAT | O_WRONLY, 0644));
    int op = open("op", O_PATH);
    CHECK(op >= 0);
    int wp = inotify_add_watch(fd, "op", IN_DELETE_SELF);
    CHECK(unlink("op") == 0);
    drain(fd);
    NOT(wp, IN_DELETE_SELF, "");
    close(op);
    drain(fd);
    HAS(wp, IN_DELETE_SELF, "");
    HAS(wp, IN_IGNORED, "");

    // Blocking read wakes on an event from a child.
    int bfd = inotify_init();
    CHECK(inotify_add_watch(bfd, D, IN_CREATE) > 0);
    if (fork() == 0) {
        usleep(50000);
        close(open("late", O_CREAT | O_WRONLY, 0644));
        _exit(0);
    }
    char buf[256];
    ssize_t n = read(bfd, buf, sizeof buf);
    struct inotify_event *e = (void *)buf;
    CHECK(n > 0 && e->mask == IN_CREATE && !strcmp(e->name, "late"));
    printf("TEST PASS inotify\n");
    return 0;
}
