// System administration syscalls and /proc/{swaps,modules,sys/kernel/acct}.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

struct fh {
    unsigned handle_bytes;
    int handle_type;
    unsigned char f_handle[16];
};

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    int rf = open("/tmp/sysadmin_f", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(rf >= 0);
    CHECK(write(rf, "not-an-elf-image", 16) == 16);
    int ro = open("/tmp/sysadmin_f", O_RDONLY);
    CHECK(ro >= 0);

    // Root checks.
    CHECK(syscall(SYS_vhangup) == 0);
    CHECK(syscall(SYS_acct, (void *)0) == 0);
    CHECK(syscall(SYS_acct, "/tmp/sysadmin_f") == 0);
    CHECK(syscall(SYS_acct, (void *)0) == 0);
    ERR(syscall(SYS_acct, "/nonexistent"), ENOENT);
    ERR(syscall(SYS_acct, "/"), EISDIR);
    ERR(syscall(SYS_acct, (void *)8), EFAULT);

    ERR(syscall(SYS_swapon, "/nonexistent", 0), ENOENT);
    ERR(syscall(SYS_swapon, "/tmp/sysadmin_f", 0), EINVAL);
    ERR(syscall(SYS_swapon, "/tmp/sysadmin_f", 0x80000), EINVAL);
    ERR(syscall(SYS_swapon, "/", 0), EISDIR);
    ERR(syscall(SYS_swapoff, "/tmp/sysadmin_f"), EINVAL);
    ERR(syscall(SYS_swapoff, "/nonexistent"), ENOENT);

    ERR(syscall(SYS_init_module, "junkjunkjunkjunk", 16, ""), ENOEXEC);
    ERR(syscall(SYS_init_module, "x", 0, ""), ENOEXEC);
    ERR(syscall(SYS_init_module, (void *)8, 64, ""), EFAULT);
    ERR(syscall(SYS_finit_module, 99, "", 0), EBADF);
    ERR(syscall(SYS_finit_module, rf, "", 8), EINVAL);
    ERR(syscall(SYS_finit_module, rf, "", 0), ETXTBSY);
    ERR(syscall(SYS_delete_module, "nonexistent", 0), ENOENT);
    ERR(syscall(SYS_delete_module, (void *)8, 0), EFAULT);

    CHECK(syscall(SYS_kexec_load, 0, 0, 0, 0) == 0);
    ERR(syscall(SYS_kexec_load, 0, 0, 0, 0x1234), EINVAL);
    ERR(syscall(SYS_kexec_file_load, -1, -1, 0, "", 2), EBADF);
    ERR(syscall(SYS_kexec_file_load, rf, -1, 0, "", 0x100), EINVAL);
    ERR(syscall(SYS_kexec_file_load, rf, -1, 0, "", 0), ETXTBSY);

    struct fh zfh = {0};
    struct fh h = { .handle_bytes = 8, .handle_type = 1 };
    int dfd = open("/", O_RDONLY);
    CHECK(dfd >= 0);
    ERR(syscall(SYS_open_by_handle_at, dfd, &zfh, O_RDONLY), EINVAL);
    ERR(syscall(SYS_open_by_handle_at, dfd, (void *)8, O_RDONLY), EFAULT);
    puts("root ok");

    // Unprivileged user checks: capabilities enforced (swapon validates flags first).
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(setgid(1000) == 0 && setuid(1000) == 0);
        ERR(syscall(SYS_vhangup), EPERM);
        ERR(syscall(SYS_acct, (void *)0), EPERM);
        ERR(syscall(SYS_acct, "/nonexistent"), EPERM);
        ERR(syscall(SYS_swapon, "/tmp/sysadmin_f", 0x80000), EINVAL);
        ERR(syscall(SYS_swapon, "/tmp/sysadmin_f", 0), EPERM);
        ERR(syscall(SYS_swapoff, "/tmp/sysadmin_f"), EPERM);
        ERR(syscall(SYS_init_module, "junkjunkjunkjunk", 16, ""), EPERM);
        ERR(syscall(SYS_finit_module, ro, "", 0), EPERM);
        ERR(syscall(SYS_delete_module, "x", 0), EPERM);
        ERR(syscall(SYS_kexec_load, 0, 0, 0, 0), EPERM);
        ERR(syscall(SYS_kexec_file_load, -1, -1, 0, "", 2), EPERM);
        ERR(syscall(SYS_open_by_handle_at, dfd, &zfh, O_RDONLY), EINVAL);
        ERR(syscall(SYS_open_by_handle_at, dfd, &h, O_RDONLY), EPERM);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("user ok");

    // /proc/swaps, /proc/modules, /proc/sys/kernel/acct.
    char buf[256] = {0};
    int fd = open("/proc/swaps", O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, buf, sizeof buf - 1);
    CHECK(n > 0 && strstr(buf, "Filename") && strstr(buf, "Priority"));
    close(fd);

    fd = open("/proc/modules", O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, sizeof buf) == 0);
    close(fd);

    memset(buf, 0, sizeof buf);
    fd = open("/proc/sys/kernel/acct", O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, sizeof buf - 1) > 0 && strcmp(buf, "4\t2\t30\n") == 0);
    close(fd);
    puts("proc ok");

    puts("TEST PASS sysadmin");
    return 0;
}
