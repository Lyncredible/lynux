// Init for tools/linux-ref.sh: mount proc and /tmp, run /test, power off.
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    mkdir("/proc", 0555);
    mkdir("/tmp", 01777);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777");
    // The bootloader can leave an unterminated line on the serial port.
    // Keep the first test observation on its own line.
    putchar('\n');
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        execl("/test", "/test", (char *)0);
        _exit(127);
    }
    int st;
    waitpid(p, &st, 0);
    printf("REF EXIT %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);
    return 0;
}
