// /proc/dynamic_debug/control: the layout, and how writes are parsed
// (Linux's ddebug_exec_queries). No query here matches a call site on
// either kernel.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static void put(const char *v) {
    int fd = open("/proc/dynamic_debug/control", O_WRONLY);
    int r = fd < 0 ? -1 : write(fd, v, strlen(v));
    char shown[41] = {0};
    for (int i = 0; i < 40 && v[i]; i++)
        shown[i] = v[i] == '\n' ? '|' : v[i];
    printf("write '%s': %d errno %d\n", shown, r, r < 0 ? errno : 0);
    close(fd);
}

int main(void) {
    mount("proc", "/proc", "proc", 0, NULL);
    struct stat st;
    stat("/proc/dynamic_debug", &st);
    printf("dir %o nlink %lu\n", st.st_mode & 07777, (unsigned long)st.st_nlink);
    stat("/proc/dynamic_debug/control", &st);
    printf("control %o\n", st.st_mode & 07777);
    char b[200] = {0};
    int fd = open("/proc/dynamic_debug/control", O_RDONLY);
    if (read(fd, b, sizeof b - 1) > 0 && strchr(b, '\n'))
        *strchr(b, '\n') = 0;
    close(fd);
    printf("first: %s\n", b);
    const char *q[] = {
        "module nosuchmod +p", "file nosuch.c +p", "func nosuchfn -p", "format \"no such\" =_", "class NOSUCH +p",
        "bogus", "module nosuchmod +z", "module nosuchmod", "module +p", "+p", "", "  ", "# comment",
        "module nosuchmod +p; func nosuch -p", "module a +p\nbogus\nfunc b -p", "line 1-2 module x =p",
        "module x line 9-1 +p", "line 5- module x +p", "line -5 module x +p", "line x module x +p",
        "module a module b +p", "module 'quoted name' +mflt", "module \"unclosed +p", "func a file b module c format d line 1 +p",
        "func a file b module c format d line 1 class e +p", "MODULE x +p", "module x +P", "module x =", "module x +p # trailing",
        // file NAME:TAIL: a function name or a line range.
        "file nosuch.c:5 +p", "file nosuch.c:5-9 +p", "file nosuch.c:9-5 +p", "file nosuch.c:5- +p",
        "file nosuch.c:-5 +p", "file nosuch.c:x +p", "file nosuch.c: +p", "file nosuch.c:5 line 6 +p",
        "line 6 file nosuch.c:5 +p", "file a:b:5 +p", "file a:fn func g +p", "file a:*x +p", "file a:?x +p",
        "func f:5 +p", "module m:5 +p", "line 5-5 +p", "line 0 +p", "line 0 line 5 +p", "line 5 line 0 +p",
        "line 4294967295 +p", "line 4294967296 +p", "line 1-2-3 +p", "line - +p", "line +5 +p", "line 05 +p",
        "line 0x5 +p", "line -0 +p",
    };
    for (unsigned i = 0; i < sizeof q / sizeof *q; i++)
        put(q[i]);
    char *big = malloc(5000);
    memset(big, ' ', 4999);
    big[4999] = 0;
    memcpy(big, "+p", 2);
    put(big);
    big[4095] = 0;
    put(big);
    printf("TEST PASS procddebug\n");
    return 0;
}
