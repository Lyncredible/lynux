// /proc/kallsyms: "%px %c %s" lines by address; real addresses for
// CAP_SYSLOG, zeros for others.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// Reads the table: its symbol count, whether every line parses with a
// known type, whether addresses ascend, whether all are zero, and the
// addresses of a few markers.
static void scan(const char *who) {
    FILE *f = fopen("/proc/kallsyms", "r");
    if (!f) {
        printf("%s: open errno %d\n", who, errno);
        return;
    }
    char line[1024];
    unsigned long long prev = 0, text = 0, stext = 0, etext = 0, end = 0;
    int n = 0, fmt = 1, asc = 1, zero = 1;
    while (fgets(line, sizeof line, f)) {
        unsigned long long a;
        char t, name[512];
        int k = 0;
        if (sscanf(line, "%16llx %c %511s%n", &a, &t, name, &k) != 3 || strlen(line) < 20 || line[16] != ' ' ||
            !strchr("TtDdBbRrWwVvUu", t))
            fmt = 0;
        // Module symbols follow in no address order.
        if (!strchr(line, '[')) {
            asc &= a >= prev;
            prev = a;
        }
        zero &= a == 0;
        if (!strcmp(name, "_text"))
            text = a;
        if (!strcmp(name, "_stext"))
            stext = a;
        if (!strcmp(name, "_etext"))
            etext = a;
        if (!strcmp(name, "_end"))
            end = a;
        n++;
    }
    fclose(f);
    printf("%s: over 1000 symbols %d, format %d, ascending %d, all zero %d\n", who, n > 1000, fmt, asc, zero);
    printf("%s: _text %d _stext %d _etext %d _end %d\n", who, text != 0, stext != 0, etext != 0, end != 0);
    if (!zero)
        printf("%s: _text == _stext %d, _stext < _etext %d, _etext < _end %d, kernel half %d\n", who, text == stext,
               stext < etext, etext < end, (long long)stext < 0);
}

// Whether the first line's address is all zeros (-1: unreadable).
static int zeroed(int fd) {
    char b[32] = {0};
    if (fd < 0 || pread(fd, b, 16, 0) != 16)
        return -1;
    return strspn(b, "0") == 16;
}

int main(void) {
    struct stat st;
    stat("/proc/kallsyms", &st);
    printf("mode %o size %lld\n", st.st_mode, (long long)st.st_size);
    scan("root");
    // Visibility is the opener's: kept through privilege drops, rewinds
    // and dups; a fresh open or a reopen by /proc/self/fd checks again.
    int fd = open("/proc/kallsyms", O_RDONLY);
    printf("root fd zeroed %d\n", zeroed(fd));
    if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) {
        printf("setresuid: errno %d\n", errno);
        return 1;
    }
    lseek(fd, 0, SEEK_SET);
    char b[32] = {0};
    printf("rewound read zeroed %d\n", read(fd, b, 16) == 16 ? strspn(b, "0") == 16 : -1);
    int n = dup(fd);
    printf("dup zeroed %d\n", zeroed(n));
    close(n);
    n = open("/proc/kallsyms", O_RDONLY);
    printf("fresh zeroed %d\n", zeroed(n));
    close(n);
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    n = open(p, O_RDONLY);
    printf("reopened zeroed %d\n", zeroed(n));
    close(n);
    scan("nobody");
    printf("TEST PASS kallsyms\n");
    return 0;
}
