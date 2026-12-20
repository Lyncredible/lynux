// execve arguments are bytes. Check MAX_ARG_STRLEN and RLIMIT_STACK accounting.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)
#define BAD "\xff\xc0\x80"
#define ENV "XYZ=\xfe\xed\xa0\x80"

static const char exe[] = "/proc/self/exe";
static char arg[131073];
static char *many[70001];

static void proc_bytes(const char *path, const char *want, size_t len) {
    int fd = open(path, O_RDONLY);
    char buf[128];
    CHECK(fd >= 0 && read(fd, buf, sizeof buf) == (ssize_t)len);
    CHECK(!memcmp(buf, want, len));
    close(fd);
}

static void attempt(char **args, char **env, int error) {
    int p = fork(), st;
    CHECK(p >= 0);
    if (!p) {
        syscall(SYS_execve, exe, args, env);
        if (errno == error && error) _exit(77);
        printf("exec errno %d, expected %d\n", errno, error);
        _exit(1);
    }
    CHECK(waitpid(p, &st, 0) == p);
    if (st != (error ? 77 << 8 : 0)) printf("child status %d expected errno %d\n", st, error);
    CHECK(st == (error ? 77 << 8 : 0));
}

int main(int argc, char **argv, char **envp) {
    setvbuf(stdout, NULL, _IONBF, 0);
    CHECK(argc > 0 && argv[argc] == NULL);
    if (!strcmp(argv[0], BAD)) {
        CHECK(argc == 3 && !strcmp(argv[1], "a" BAD "b") && !*argv[2]);
        CHECK(envp[0] && !strcmp(envp[0], ENV) && !envp[1]);
        const char cmd[] = BAD "\0a" BAD "b\0";
        proc_bytes("/proc/self/cmdline", cmd, sizeof cmd);
        proc_bytes("/proc/self/environ", ENV, sizeof ENV);
        return 0;
    }
    if (!*argv[0]) {
        CHECK(argc == 1 && envp[0] == NULL);
        proc_bytes("/proc/self/cmdline", "", 1);
        return 0;
    }
    if (!strcmp(argv[0], "large")) {
        CHECK(argc >= 2 && argv[1][0] == 'x');
        return 0;
    }
    if (!strcmp(argv[0], "many")) {
        CHECK(argc == 70000 && !*argv[argc - 1]);
        return 0;
    }
    attempt((char *[]){BAD, "a" BAD "b", "", NULL}, (char *[]){ENV, NULL}, 0);
    attempt(NULL, NULL, 0);
    attempt((char *[]){NULL}, (char *[]){NULL}, 0);
    puts("bytes and empty argv ok");

    memset(arg, 'x', sizeof arg - 1);
    char *args[] = {"large", arg, NULL};
    attempt(args, NULL, E2BIG);
    attempt((char *[]){"large", "x", NULL}, &args[1], E2BIG);
    arg[131071] = 0;
    attempt(args, NULL, 0);
    many[0] = "many";
    for (int i = 1; i < 70000; i++) many[i] = "";
    attempt(many, NULL, 0);
    puts("string and vector limits ok");

    struct rlimit stack;
    CHECK(getrlimit(RLIMIT_STACK, &stack) == 0);
    stack.rlim_cur = 32 * 1024 * 1024;
    CHECK(setrlimit(RLIMIT_STACK, &stack) == 0);
    char *large[50] = {"large"};
    for (int i = 1; i <= 47; i++) large[i] = arg;
    attempt(large, NULL, 0);
    large[48] = arg;
    attempt(large, NULL, E2BIG);
    stack.rlim_cur = 1024 * 1024;
    CHECK(setrlimit(RLIMIT_STACK, &stack) == 0);
    // Exact budget includes each NUL, the filename and the pointer slots.
    size_t room = 256 * 1024 - sizeof exe - 3 * sizeof(char *) - sizeof "large" - 131072;
    char *env[] = {arg + 131072 - room, NULL};
    attempt(args, env, 0);
    env[0]--;
    attempt(args, env, E2BIG);
    stack.rlim_cur = 256 * 1024;
    CHECK(setrlimit(RLIMIT_STACK, &stack) == 0);
    args[1] = arg + 131072 - 100000;
    attempt(args, NULL, 0);
    args[1] = arg;
    attempt(args, NULL, E2BIG);
    puts("shared stack budget ok");
    puts("TEST PASS execargs");
    return 0;
}
