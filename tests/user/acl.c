#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
// POSIX ACLs on tmpfs: validation, mode equivalence, permission checks,
// chmod, default ACL inheritance. Identical to Linux 7.0.
struct ent { uint16_t tag, perm; uint32_t id; };
#define UO 1
#define U 2
#define GO 4
#define G 8
#define M 0x10
#define O 0x20
#define UND 0xffffffffu
static int setacl(const char *p, const char *name, struct ent *e, int n) {
    char b[4 + 8 * 32]; uint32_t v = 2; memcpy(b, &v, 4); memcpy(b + 4, e, 8 * n);
    return setxattr(p, name, b, 4 + 8 * n, 0) ? errno : 0;
}
static void show(const char *p, const char *name) {
    char b[512]; int n = getxattr(p, name, b, sizeof b); struct stat st; stat(p, &st);
    printf("  %s %s mode %o:", p, name + 17, st.st_mode & 07777);
    if (n < 0) { printf(" err %d\n", errno); return; }
    for (int i = 4; i < n; i += 8) { struct ent e; memcpy(&e, b + i, 8); printf(" %x:%o:%d", e.tag, e.perm, e.id == UND ? -1 : (int)e.id); }
    printf("\n");
}
static int as_user(uid_t u, const char *p, int fl) {
    pid_t c = fork();
    if (!c) { setresgid(u, u, u); setresuid(u, u, u); int fd = open(p, fl); _exit(fd < 0 ? errno : 0); }
    int st; waitpid(c, &st, 0); return WEXITSTATUS(st);
}
#define A "system.posix_acl_access"
#define D "system.posix_acl_default"
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    umask(022);
    mkdir("/tmp/a", 0755);
    int fd = open("/tmp/a/f", O_CREAT | O_WRONLY, 0600); close(fd);
    show("/tmp/a/f", A);
    printf("user read no acl %d\n", as_user(1000, "/tmp/a/f", O_RDONLY));
    struct ent e1[] = {{UO, 6, UND}, {U, 4, 1000}, {GO, 0, UND}, {M, 4, UND}, {O, 0, UND}};
    printf("set %d\n", setacl("/tmp/a/f", A, e1, 5)); show("/tmp/a/f", A);
    printf("user 1000 read %d write %d; 1001 read %d\n", as_user(1000, "/tmp/a/f", O_RDONLY), as_user(1000, "/tmp/a/f", O_WRONLY), as_user(1001, "/tmp/a/f", O_RDONLY));
    printf("chmod 600 %d\n", chmod("/tmp/a/f", 0600)); show("/tmp/a/f", A);
    printf("user 1000 read after mask --- %d\n", as_user(1000, "/tmp/a/f", O_RDONLY));
    chmod("/tmp/a/f", 0640);
    struct ent e2[] = {{UO, 6, UND}, {U, 4, 1000}, {GO, 0, UND}, {O, 0, UND}};
    printf("no mask %d\n", setacl("/tmp/a/f", A, e2, 4));
    struct ent e3[] = {{UO, 6, UND}, {GO, 4, UND}, {O, 4, UND}};
    printf("base only %d\n", setacl("/tmp/a/f", A, e3, 3)); show("/tmp/a/f", A);
    struct ent e4[] = {{UO, 6, UND}, {U, 4, 1000}, {U, 4, 1000}, {GO, 0, UND}, {M, 4, UND}, {O, 0, UND}};
    printf("dup %d\n", setacl("/tmp/a/f", A, e4, 6));
    struct ent e5[] = {{UO, 6, UND}, {GO, 0, UND}, {U, 4, 1000}, {M, 4, UND}, {O, 0, UND}};
    printf("unsorted %d\n", setacl("/tmp/a/f", A, e5, 5));
    struct ent e6[] = {{UO, 6, UND}, {G, 6, 1000}, {GO, 4, UND}, {M, 7, UND}, {O, 0, UND}};
    printf("group entry %d\n", setacl("/tmp/a/f", A, e6, 5)); show("/tmp/a/f", A);
    printf("group 1000 write %d\n", as_user(1000, "/tmp/a/f", O_WRONLY));
    printf("default on file %d\n", setacl("/tmp/a/f", D, e1, 5));
    printf("bad version %d\n", setxattr("/tmp/a/f", A, "\1\0\0\0", 4, 0) ? errno : 0);
    printf("empty %d\n", setxattr("/tmp/a/f", A, "\2\0\0\0", 4, 0) ? errno : 0); show("/tmp/a/f", A);
    char l[256]; int n = listxattr("/tmp/a/f", l, sizeof l); printf("list %d\n", n);
    setacl("/tmp/a/f", A, e1, 5); n = listxattr("/tmp/a/f", l, sizeof l); printf("list %d %s\n", n, l);
    if (!fork()) { setresuid(1000, 1000, 1000); printf("non-owner set %d\n", setacl("/tmp/a/f", A, e1, 5)); _exit(0); } wait(0);
    printf("remove %d\n", removexattr("/tmp/a/f", A) ? errno : 0); show("/tmp/a/f", A);
    // Default ACLs.
    mkdir("/tmp/a/d", 0755);
    struct ent ed[] = {{UO, 7, UND}, {U, 5, 1000}, {GO, 5, UND}, {M, 7, UND}, {O, 0, UND}};
    printf("set default %d\n", setacl("/tmp/a/d", D, ed, 5)); show("/tmp/a/d", D); show("/tmp/a/d", A);
    fd = open("/tmp/a/d/f", O_CREAT | O_WRONLY, 0666); close(fd); show("/tmp/a/d/f", A); show("/tmp/a/d/f", D);
    fd = open("/tmp/a/d/g", O_CREAT | O_WRONLY, 0600); close(fd); show("/tmp/a/d/g", A);
    mkdir("/tmp/a/d/sub", 0777); show("/tmp/a/d/sub", A); show("/tmp/a/d/sub", D);
    mkdir("/tmp/a/d/sub2", 0700); show("/tmp/a/d/sub2", A);
    struct ent ed2[] = {{UO, 7, UND}, {GO, 5, UND}, {O, 5, UND}};
    printf("default base only %d\n", setacl("/tmp/a/d", D, ed2, 3)); show("/tmp/a/d", D);
    umask(077); fd = open("/tmp/a/d/h", O_CREAT | O_WRONLY, 0666); close(fd); show("/tmp/a/d/h", A); umask(022);
    printf("remove default %d\n", removexattr("/tmp/a/d", D) ? errno : 0);
    fd = open("/tmp/a/d/i", O_CREAT | O_WRONLY, 0666); close(fd); show("/tmp/a/d/i", A);
    printf("TEST PASS acl\n");
    return 0;
}
