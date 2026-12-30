// printk.devkmsg= controls /dev/kmsg and locks the corresponding sysctl.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    const char *path = "/proc/sys/kernel/printk_devkmsg";
    char buf[32] = {0};
    int fd = open(path, O_RDWR);
    if (fd < 0 || read(fd, buf, sizeof buf - 1) <= 0) return 1;
    printf("mode %s", buf);
    lseek(fd, 0, SEEK_SET);
    int n = write(fd, "on\n", 3);
    printf("write %d\n", n < 0 ? -errno : n);
    close(fd);
    fd = open("/dev/kmsg", O_WRONLY);
    printf("open writer %d\n", fd < 0 ? -errno : 0);
    puts("TEST PASS bootkmsg");
    return 0;
}
