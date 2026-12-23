// binfmt_misc, as Linux 7.0's fs/binfmt_misc.c: the mount point under
// /proc/sys/fs, the filesystem (status, register, one file per entry),
// registration syntax and errors, entry and global enable/disable/remove,
// and exec through an entry: magic (offset, mask) or extension matching,
// newest entry first and ahead of #!, argv rewriting (P keeps argv[0]),
// O (AT_EXECFD), C (credentials from the binary), F (interpreter opened
// at registration), comm and /proc/self/exe; unmounting drops the entries.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>
#define B "/proc/sys/fs/binfmt_misc"

static int wr(const char *p, const char *s, size_t n) {
    int f = open(p, O_WRONLY);
    if (f < 0) return -errno;
    ssize_t r = write(f, s, n);
    int e = errno;
    close(f);
    return r < 0 ? -e : (int)r;
}
static int ws(const char *p, const char *s) { return wr(p, s, strlen(s)); }
static void cat(const char *p) {
    char b[512] = "";
    int f = open(p, O_RDONLY);
    if (f < 0) { printf("  open: %d\n", -errno); return; }
    int n = read(f, b, sizeof b - 1);
    int e = errno;
    close(f);
    if (n < 0) { printf("  read: %d\n", -e); return; }
    b[n] = 0;
    for (char *t = strtok(b, "\n"); t; t = strtok(0, "\n")) printf("  %s\n", t);
}
static void ls(void) {
    DIR *d = opendir(B);
    if (!d) { printf("ls: %d\n", -errno); return; }
    struct dirent *e;
    char *n[32];
    int k = 0;
    while ((e = readdir(d)) && k < 32)
        if (e->d_name[0] != '.') n[k++] = strdup(e->d_name);
    closedir(d);
    for (int i = 0; i < k; i++)
        for (int j = i + 1; j < k; j++)
            if (strcmp(n[i], n[j]) > 0) { char *t = n[i]; n[i] = n[j]; n[j] = t; }
    printf("ls:");
    for (int i = 0; i < k; i++) {
        struct stat st;
        char p[128];
        snprintf(p, sizeof p, B "/%s", n[i]);
        stat(p, &st);
        printf(" %s:%o:%ld:%d", n[i], st.st_mode & 07777, (long)st.st_size, (int)st.st_nlink);
        free(n[i]);
    }
    printf("\n");
}
// Run `path` (uid: as that user, -1: as root).
static void run(const char *path, const char *a0, int uid) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        if (uid >= 0 && setuid(uid)) { printf("setuid failed\n"); _exit(9); }
        char *av[] = {(char *)a0, "x1", 0};
        char *ev[] = {"BM_INTERP=1", 0};
        execve(path, a0 ? av : (char *[]){0}, ev);
        printf("exec %s: errno %d\n", path, errno);
        fflush(stdout);
        _exit(9);
    }
    int st;
    waitpid(p, &st, 0);
}
// Run `path` with fd 3 close-on-exec and fd 4 inherited.
static void run_cloexec(const char *path) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        close(3);
        close(4);
        if (open("/dev/null", O_RDONLY | O_CLOEXEC) != 3 || open("/dev/null", O_RDONLY) != 4) _exit(8);
        char *av[] = {"c", 0};
        char *ev[] = {"BM_INTERP=1", "BM_FD4=1", 0};
        execve(path, av, ev);
        printf("exec %s: errno %d\n", path, errno);
        fflush(stdout);
        _exit(9);
    }
    int st;
    waitpid(p, &st, 0);
}
static atomic_int *opened;
static void *opener(void *a) {
    (void)a;
    // Steadily, for longer than an exec takes.
    for (int i = 0; i < 900; i++) {
        if (open("/dev/null", O_RDONLY) >= 0) atomic_fetch_add(opened, 1);
        for (volatile int j = 0; j < 3000; j++) {}
    }
    return 0;
}
static int delay;
static void *clearer(void *a) {
    (void)a;
    for (volatile int j = 0; j < delay; j++) {}
    fcntl(3, F_SETFD, 0);
    atomic_store(&opened[1], 1);
    return 0;
}
// Run `path` with fd 3 close-on-exec while a sibling clears that after
// `d` spins: whether fd 3 is kept when the clear came first.
static int run_clear(const char *path, int d) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        int c = open("/bm/count", O_RDWR | O_CREAT | O_TRUNC, 0644);
        ftruncate(c, 4096);
        opened = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, c, 0);
        close(c);
        close(3);
        if (open("/dev/null", O_RDONLY | O_CLOEXEC) != 3) _exit(8);
        delay = d;
        pthread_t t;
        pthread_create(&t, 0, clearer, 0);
        char *av[] = {"t", 0};
        char *ev[] = {"BM_INTERP=1", "BM_COUNT=/bm/count", "BM_CLEAR=1", 0};
        execve(path, av, ev);
        _exit(9);
    }
    int st;
    waitpid(p, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}
// Run `path` while another thread opens files: whether none is lost to
// AT_EXECFD.
static int run_threads(const char *path) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        int c = open("/bm/count", O_RDWR | O_CREAT | O_TRUNC, 0644);
        ftruncate(c, 4096);
        opened = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, c, 0);
        close(c);
        pthread_t t;
        pthread_create(&t, 0, opener, 0);
        while (atomic_load(opened) < 5) {}
        char *av[] = {"t", 0};
        char *ev[] = {"BM_INTERP=1", "BM_COUNT=/bm/count", 0};
        execve(path, av, ev);
        _exit(9);
    }
    int st;
    waitpid(p, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}
static void mk(const char *p, const char *content, int mode) {
    int f = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    write(f, content, strlen(content));
    close(f);
    chmod(p, mode);
}
static void copy(const char *from, const char *to) {
    int a = open(from, O_RDONLY), b = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    char buf[65536];
    ssize_t n;
    while ((n = read(a, buf, sizeof buf)) > 0) write(b, buf, n);
    close(a);
    close(b);
}
static void reg(const char *what, const char *line) {
    printf("register %s %d\n", what, ws(B "/register", line));
}

static int interp(int argc, char **argv) {
    // run_threads: no file the thread opened is lost; the exit status says.
    char *cnt = getenv("BM_COUNT");
    if (cnt) {
        int c = open(cnt, O_RDONLY), done = 0;
        read(c, &done, sizeof done);
        close(c);
        errno = 0;
        long fd = getauxval(AT_EXECFD);
        if (errno) return 2;
        int nulls = 0, bins = 0;
        for (int i = 3; i < 1024; i++) {
            char l[64] = "", p[32];
            snprintf(p, sizeof p, "/proc/self/fd/%d", i);
            if (readlink(p, l, sizeof l - 1) < 0) continue;
            if (!strcmp(l, "/dev/null")) nulls++;
            else if (i == fd && !strcmp(l, "/bm/openme")) bins++;
        }
        // run_clear: once the sibling cleared fd 3's close-on-exec, fd 3
        // survives as /dev/null.
        if (getenv("BM_CLEAR")) {
            char l[64] = "";
            int cleared = 0;
            c = open(cnt, O_RDONLY);
            pread(c, &cleared, sizeof cleared, 4);
            close(c);
            readlink("/proc/self/fd/3", l, sizeof l - 1);
            return bins == 1 && (!cleared || !strcmp(l, "/dev/null")) ? 0 : 1;
        }
        return bins == 1 && nulls >= done ? 0 : 1;
    }
    char exe[256] = "", comm[32] = "";
    readlink("/proc/self/exe", exe, sizeof exe - 1);
    int f = open("/proc/self/comm", O_RDONLY);
    int n = read(f, comm, sizeof comm - 1);
    close(f);
    if (n > 0 && comm[n - 1] == '\n') comm[n - 1] = 0;
    printf("  interp argc %d:", argc);
    for (int i = 0; i < argc; i++) printf(" [%s]", argv[i]);
    printf("\n  exe %s comm %s euid %d secure %lu", exe, comm, geteuid(), getauxval(AT_SECURE));
    errno = 0;
    long fd = getauxval(AT_EXECFD);
    if (errno == 0) {
        char b[8] = "";
        pread(fd, b, 5, 0);
        int fl = fcntl(fd, F_GETFD);
        printf(" execfd %ld reads %s cloexec %d", fd, b, fl & FD_CLOEXEC);
    }
    printf("\n");
    // run_cloexec: fd 4 inherited.
    if (getenv("BM_FD4")) printf("  fd 4 open %d\n", fcntl(4, F_GETFD) >= 0);
    return 0;
}

int main(int argc, char **argv) {
    if (getenv("BM_INTERP")) return interp(argc, argv);
    struct stat st;
    int r = stat(B, &st);
    printf("mount point %d mode %o nlink %d\n", r, st.st_mode, (int)st.st_nlink);
    printf("mount %d\n", mount("binfmt_misc", B, "binfmt_misc", 0, 0) ? -errno : 0);
    stat(B, &st);
    struct statfs sf;
    statfs(B, &sf);
    printf("root mode %o nlink %d uid %d magic %lx\n", st.st_mode, (int)st.st_nlink, st.st_uid, (long)sf.f_type);
    char line[256];
    FILE *m = fopen("/proc/self/mounts", "r");
    while (fgets(line, sizeof line, m))
        if (strstr(line, "binfmt")) printf("mounts: %s", line);
    fclose(m);
    ls();
    printf("status:\n");
    cat(B "/status");
    printf("read register:\n");
    cat(B "/register");

    mkdir("/bm", 0755);
    mount("tmpfs", "/bm", "tmpfs", 0, "mode=755");
    copy("/proc/self/exe", "/bm/interp");
    copy("/proc/self/exe", "/bm/interp2");
    mk("/bm/hello", "HELLOworld", 0755);
    mk("/bm/prog.foo", "anything", 0755);
    mk("/bm/dir.foo", "x", 0755);
    mkdir("/bm/d.foo", 0755);
    mk("/bm/d.foo/plain", "x", 0755);
    mk("/bm/zz.zzz", "x", 0755);
    mk("/bm/abll", "xxllzz", 0755);
    mk("/bm/abmn", "xxmnzz", 0755);
    mk("/bm/script", "#!/bm/interp\n", 0755);
    mk("/bm/openme", "OPENbinary", 0755);
    mk("/bm/suid", "SUIDbinary", 04755);
    mk("/bm/chain", "CHAIN", 0755);
    mk("/bm/chained", "#!/bm/interp\n", 0755);
    mk("/bm/odd", "ODDfile", 0755);
    mk("/bm/odb", "ODBfile", 0755);
    mk("/bm/badchain", "#!/nonexistent\n", 0755);

    reg("magic", ":hello:M::HELLO::/bm/interp:");
    reg("again", ":hello:M::HELLO::/bm/interp:");
    reg("ext", ":ext:E::foo::/bm/interp:P");
    reg("mask", ";mask;M;2;\\x6c\\x6c;\\xff\\x00;/bm/interp;\n");
    reg("mask length", ":m2:M::\\x6c\\x6c:\\xff:/bm/interp:");
    reg("bad", "garbage");
    reg("bad type", ":x:Q::a::/bin/sh:");
    reg("no magic", ":x:M::::/bin/sh:");
    reg("slash name", ":a/b:M::a::/bin/sh:");
    reg("dot name", ":..:M::a::/bin/sh:");
    reg("slash ext", ":x:E::a/b::/bin/sh:");
    reg("no interp", ":x:M::a:::");
    reg("bad flag", ":x:M::a::/bin/sh:Z");
    reg("bad offset", ":x:M:-1:a::/bin/sh:");
    reg("offset too far", ":x:M:255:ab::/bin/sh:");
    reg("bad escape", ":x:M::\\xZZ::/bin/sh:");
    char big[2000];
    memset(big, 'a', sizeof big);
    memcpy(big, ":big:E::", 8);
    printf("register short %d long %d\n", wr(B "/register", ":a:E::b::", 9), wr(B "/register", big, sizeof big));
    reg("named status", ":status:E::st1::/bm/interp:");
    reg("named register", ":register:E::st2::/bm/interp:");
    reg("missing interp", ":gone:E::zzz::/nonexistent:");
    reg("F missing interp", ":gonef:E::yyy::/nonexistent:F");
    reg("script", ":script:M::#!/bm::/bm/interp:");
    reg("open", ":open:M::OPEN::/bm/interp:O");
    reg("suid C", ":suid:M::SUID::/bm/interp:C");
    reg("chain", ":chain:M::CHAIN::/bm/chained:");
    reg("open chain", ":odd:M::ODD::/bm/chained:O");
    reg("open bad chain", ":odb:M::ODB::/bm/badchain:O");
    reg("F", ":fixed:M::FIX::/bm/interp2:F");
    ls();
    printf("hello entry:\n");
    cat(B "/hello");
    printf("ext entry:\n");
    cat(B "/ext");
    printf("mask entry:\n");
    cat(B "/mask");
    printf("suid entry:\n");
    cat(B "/suid");
    printf("fixed entry:\n");
    cat(B "/fixed");

    printf("run hello:\n");
    run("/bm/hello", "hello-arg0", -1);
    printf("run hello, no argv:\n");
    run("/bm/hello", 0, -1);
    printf("run prog.foo (P):\n");
    run("/bm/prog.foo", "foo-arg0", -1);
    printf("run d.foo/plain:\n");
    run("/bm/d.foo/plain", "p", -1);
    printf("run relative:\n");
    chdir("/bm");
    run("prog.foo", "rel", -1);
    chdir("/");
    printf("run zz.zzz:\n");
    run("/bm/zz.zzz", "z", -1);
    printf("run abll (mask):\n");
    run("/bm/abll", "a", -1);
    printf("run abmn:\n");
    run("/bm/abmn", "a", -1);
    printf("run script (entry before #!):\n");
    run("/bm/script", "s", -1);
    printf("run openme (O):\n");
    run("/bm/openme", "o", -1);
    printf("run openme, fd 3 close-on-exec (O):\n");
    run_cloexec("/bm/openme");
    printf("run openme while a thread opens files (O):\n");
    int good = 0;
    for (int i = 0; i < 20; i++) good += run_threads("/bm/openme");
    printf("  %d of 20 kept every file\n", good);
    printf("run openme while a sibling clears fd 3's close-on-exec (O):\n");
    good = 0;
    for (int i = 0; i < 40; i++) good += run_clear("/bm/openme", i * 2000);
    printf("  %d of 40 kept fd 3 once cleared\n", good);
    printf("run suid as 1000 (C):\n");
    run("/bm/suid", "s", 1000);
    printf("run chain (interpreter a script):\n");
    run("/bm/chain", "c", -1);
    printf("run odd (O, interpreter a script):\n");
    run("/bm/odd", "o", -1);
    printf("run odb (O, interpreter a script with a missing interpreter):\n");
    run("/bm/odb", "o", -1);
    printf("run fixed after its interpreter is gone (F):\n");
    mk("/bm/fixme", "FIXme", 0755);
    unlink("/bm/interp2");
    run("/bm/fixme", "f", -1);

    reg("newer hello", ":hello2:M::HEL::/bm/interp:P");
    printf("run hello (newest first):\n");
    run("/bm/hello", "hello-arg0", -1);
    printf("remove hello2 %d\n", ws(B "/hello2", "-1\n"));

    printf("disable %d\n", ws(B "/hello", "0"));
    printf("hello entry:\n");
    cat(B "/hello");
    run("/bm/hello", "hello-arg0", -1);
    printf("enable %d\n", ws(B "/hello", "1\n"));
    run("/bm/hello", "hello-arg0", -1);
    printf("entry writes %d %d %d %d\n", ws(B "/hello", "7"), ws(B "/hello", "1111"),
           ws(B "/hello", ""), ws(B "/hello", "-1x"));
    printf("status off %d\n", ws(B "/status", "0"));
    printf("status:\n");
    cat(B "/status");
    run("/bm/hello", "hello-arg0", -1);
    printf("status on %d\n", ws(B "/status", "1"));
    printf("remove %d\n", ws(B "/hello", "-1"));
    ls();
    run("/bm/hello", "hello-arg0", -1);
    printf("hello after removal:\n");
    cat(B "/hello");

    pid_t p = fork();
    if (p == 0) {
        setuid(1000);
        printf("user register %d\n", ws(B "/register", ":u:E::uuu::/bin/sh:"));
        printf("user status %d\n", ws(B "/status", "0"));
        fflush(stdout);
        _exit(0);
    }
    waitpid(p, 0, 0);

    printf("status off before umount %d\n", ws(B "/status", "0"));
    printf("umount %d\n", umount(B) ? -errno : 0);
    printf("remount %d\n", mount("binfmt_misc", B, "binfmt_misc", 0, 0) ? -errno : 0);
    ls();
    printf("status:\n");
    cat(B "/status");
    reg("ext again", ":ext:E::foo::/bm/interp:");
    printf("remove all %d\n", ws(B "/status", "-1"));
    ls();
    run("/bm/prog.foo", "foo-arg0", -1);
    printf("umount %d\n", umount(B) ? -errno : 0);
    umount("/bm");
    printf("TEST PASS binfmt\n");
    return 0;
}
