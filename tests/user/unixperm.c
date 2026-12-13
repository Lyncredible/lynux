#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
// AF_UNIX path permissions: connect/sendto need write on the socket file,
// bind needs write+search on the directory (EADDRINUSE first). Identical
// to Linux 7.0.
static int sk(int type) { return socket(AF_UNIX, type, 0); }
static struct sockaddr_un ad(const char *p) { struct sockaddr_un a = {AF_UNIX}; strcpy(a.sun_path, p); return a; }
static int con(const char *p, int type) { int s = sk(type); struct sockaddr_un a = ad(p); int r = connect(s, (void *)&a, sizeof a) ? errno : 0; close(s); return r; }
static int snd(const char *p) { int s = sk(SOCK_DGRAM); struct sockaddr_un a = ad(p); int r = sendto(s, "x", 1, 0, (void *)&a, sizeof a) < 0 ? errno : 0; close(s); return r; }
static int bnd(const char *p) { int s = sk(SOCK_STREAM); struct sockaddr_un a = ad(p); int r = bind(s, (void *)&a, sizeof a) ? errno : 0; close(s); return r; }
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    mkdir("/tmp/u", 0755); mkdir("/tmp/u/closed", 0700); mkdir("/tmp/u/ro", 0555);
    int ls = sk(SOCK_STREAM); struct sockaddr_un a = ad("/tmp/u/s"); bind(ls, (void *)&a, sizeof a); listen(ls, 5);
    int ds = sk(SOCK_DGRAM); a = ad("/tmp/u/d"); bind(ds, (void *)&a, sizeof a);
    int cs = sk(SOCK_STREAM); a = ad("/tmp/u/closed/s"); bind(cs, (void *)&a, sizeof a); listen(cs, 5);
    struct stat st; stat("/tmp/u/s", &st); printf("socket mode %o\n", st.st_mode & 07777);
    umask(077); int us = sk(SOCK_STREAM); a = ad("/tmp/u/um"); bind(us, (void *)&a, sizeof a); listen(us, 5); stat("/tmp/u/um", &st); printf("umask socket mode %o\n", st.st_mode & 07777); umask(022);
    chmod("/tmp/u/d", 0755);
    if (!fork()) {
        setresgid(1000, 1000, 1000); setresuid(1000, 1000, 1000);
        printf("connect 755 %d\n", con("/tmp/u/s", SOCK_STREAM));
        printf("connect 700 %d\n", con("/tmp/u/um", SOCK_STREAM));
        printf("connect closed dir %d\n", con("/tmp/u/closed/s", SOCK_STREAM));
        printf("sendto 755 %d\n", snd("/tmp/u/d"));
        printf("connect dgram 755 %d\n", con("/tmp/u/d", SOCK_DGRAM));
        printf("bind ro dir %d\n", bnd("/tmp/u/ro/x"));
        printf("bind closed dir %d\n", bnd("/tmp/u/closed/x"));
        printf("bind existing %d\n", bnd("/tmp/u/s"));
        printf("connect missing %d\n", con("/tmp/u/nope", SOCK_STREAM));
        printf("connect regular %d\n", con("/tmp/u", SOCK_STREAM));
        _exit(0);
    }
    wait(0);
    printf("TEST PASS unixperm\n");
    return 0;
}
