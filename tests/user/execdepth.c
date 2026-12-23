// How many interpreter rewrites one exec allows, as Linux 7.0's
// exec_binprm (depth > 5: ELOOP): a chain of n #! scripts ending in this
// program runs for n <= 5; with 6 it fails with ELOOP, also when the last
// script's interpreter is missing (the sixth is never opened), while a
// missing interpreter within the limit gives ENOENT.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void mk(const char *p, const char *content) {
    int f = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    write(f, content, strlen(content));
    close(f);
}
// s1 -> s2 -> ... -> sn -> last.
static void chain(int n, const char *last) {
    char p[32], c[64];
    for (int i = 1; i <= n; i++) {
        snprintf(p, sizeof p, "/ed/s%d", i);
        if (i < n) snprintf(c, sizeof c, "#!/ed/s%d\n", i + 1);
        else snprintf(c, sizeof c, "#!%s\n", last);
        mk(p, c);
    }
}
static void run(int n) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        char *av[] = {"s1", 0};
        char *ev[] = {"ED_CHILD=1", 0};
        execve("/ed/s1", av, ev);
        printf("errno %d\n", errno);
        fflush(stdout);
        _exit(9);
    }
    int st;
    waitpid(p, &st, 0);
    (void)n;
}
int main(int argc, char **argv) {
    if (getenv("ED_CHILD")) {
        printf("ran, argc %d\n", argc);
        return 0;
    }
    (void)argv;
    mkdir("/ed", 0755);
    mount("tmpfs", "/ed", "tmpfs", 0, 0);
    int f = open("/proc/self/exe", O_RDONLY), g = open("/ed/prog", O_WRONLY | O_CREAT, 0755);
    char b[65536];
    ssize_t r;
    while ((r = read(f, b, sizeof b)) > 0) write(g, b, r);
    close(f);
    close(g);
    for (int n = 1; n <= 7; n++) {
        printf("%d scripts: ", n);
        chain(n, "/ed/prog");
        run(n);
    }
    for (int n = 5; n <= 6; n++) {
        printf("%d scripts, last interpreter missing: ", n);
        chain(n, "/ed/nonexistent");
        run(n);
    }
    umount("/ed");
    printf("TEST PASS execdepth\n");
    return 0;
}
