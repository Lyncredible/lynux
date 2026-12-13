// /proc/self/maps line format: widths, device numbers, name column and
// escaping, " (deleted)" and shared anonymous memory.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)

static char maps[65536];

static void load(void) {
    int fd = open("/proc/self/maps", O_RDONLY), n = 0, r;
    CHECK(fd >= 0);
    while ((r = read(fd, maps + n, sizeof maps - 1 - n)) > 0)
        n += r;
    maps[n] = 0;
    close(fd);
}

// The maps line for the mapping at `a`, without its newline.
static void line_of(void *a, char *out) {
    char key[32];
    snprintf(key, sizeof key, "%08lx-", (unsigned long)a);
    char *p = strstr(maps, key);
    CHECK(p && (p == maps || p[-1] == '\n'));
    char *e = strchr(p, '\n');
    memcpy(out, p, e - p);
    out[e - p] = 0;
}

// Check the line for [a, a + len) of `fd` (-1: anonymous), named `name`.
static void expect(void *a, size_t len, const char *perm, unsigned long off, int fd, const char *name) {
    char want[1024], got[1024];
    unsigned maj = 0, min = 0;
    unsigned long ino = 0;
    if (fd >= 0) {
        struct stat st;
        CHECK(fstat(fd, &st) == 0);
        maj = major(st.st_dev);
        min = minor(st.st_dev);
        ino = st.st_ino;
    }
    int n = snprintf(want, sizeof want, "%08lx-%08lx %s %08lx %02x:%02x %lu ", (unsigned long)a,
                     (unsigned long)a + len, perm, off, maj, min, ino);
    if (name) {
        while (n < 72)
            want[n++] = ' ';
        snprintf(want + n, sizeof want - n, " %s", name);
    }
    line_of(a, got);
    if (strcmp(got, want)) {
        printf("want [%s]\ngot  [%s]\n", want, got);
        CHECK(0);
    }
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    mkdir("/mnt", 0755);
    CHECK(mount("t", "/mnt", "tmpfs", 0, 0) == 0);
    // Guard pages keep the mappings from merging with their neighbors.
    char *area = mmap(0, 32 * 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED);
#define AT(i) (area + (i) * 2 * 4096)
#define FIX (MAP_FIXED)
    char *anon = mmap(AT(1), 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | FIX, -1, 0);
    char *shanon = mmap(AT(2), 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | FIX, -1, 0);
    int fd = open("/mnt/file with space", O_RDWR | O_CREAT, 0600);
    CHECK(fd >= 0 && ftruncate(fd, 3 * 4096) == 0);
    char *file = mmap(AT(3), 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | FIX, fd, 2 * 4096);
    char *fshared = mmap(AT(4), 4096, PROT_READ, MAP_SHARED | FIX, fd, 0);
    int gone = open("/mnt/gone", O_RDWR | O_CREAT, 0600);
    CHECK(gone >= 0 && ftruncate(gone, 4096) == 0);
    char *del = mmap(AT(5), 4096, PROT_READ, MAP_SHARED | FIX, gone, 0);
    CHECK(unlink("/mnt/gone") == 0);
    int mfd = memfd_create("hello", 0);
    CHECK(mfd >= 0 && ftruncate(mfd, 4096) == 0);
    char *memfd = mmap(AT(6), 4096, PROT_READ, MAP_SHARED | FIX, mfd, 0);
    int nl = open("/mnt/nl\nname", O_RDWR | O_CREAT, 0600);
    CHECK(nl >= 0 && ftruncate(nl, 4096) == 0);
    char *nlmap = mmap(AT(7), 4096, PROT_READ, MAP_PRIVATE | FIX, nl, 0);
    char *rw = mmap(AT(8), 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | FIX, -1, 0);
    CHECK(anon == AT(1) && shanon == AT(2) && file == AT(3) && fshared == AT(4) && del == AT(5) &&
          memfd == AT(6) && nlmap == AT(7) && rw == AT(8));
    load();
    expect(area, 2 * 4096, "---p", 0, -1, 0);
    expect(anon, 4096, "rw-p", 0, -1, 0);
    expect(file, 4096, "r-xp", 2 * 4096, fd, "/mnt/file with space");
    expect(fshared, 4096, "r--s", 0, fd, "/mnt/file with space");
    expect(del, 4096, "r--s", 0, gone, "/mnt/gone (deleted)");
    expect(memfd, 4096, "r--s", 0, mfd, "/memfd:hello (deleted)");
    expect(nlmap, 4096, "r--p", 0, nl, "/mnt/nl\\012name");
    // Shared anonymous memory: an unlinked /dev/zero file.
    char got[1024];
    line_of(shanon, got);
    CHECK(strstr(got, " rw-s 00000000 "));
    CHECK(strlen(got) == 73 + strlen("/dev/zero (deleted)"));
    CHECK(strcmp(got + 73, "/dev/zero (deleted)") == 0 && got[72] == ' ');
    puts("TEST PASS procmaps");
    return 0;
}
