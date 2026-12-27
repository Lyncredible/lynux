// SIGKILL to a stopped process: it never runs again, and nobody hears that
// it continued.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile int chld;
static void on(int s) { chld++; }
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    volatile int *ran = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    puts("case: stopped, then killed");
    for (int how = 0; how < 3; how++) {
        int killed = 0, other = 0;
        *ran = 0;
        for (int i = 0; i < 3000; i++) {
            int p = fork(), st;
            if (!p) {
                kill(getpid(), SIGSTOP), ++*ran;
                _exit(3);
            }
            waitpid(p, &st, WUNTRACED);
            if (how == 1) usleep(20);
            if (how == 2) syscall(SYS_tgkill, p, p, SIGKILL);
            else kill(p, SIGKILL);
            waitpid(p, &st, 0);
            if (WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL) killed++;
            else other++;
        }
        printf("  %s: killed %d, other %d, ran %d\n", how == 0 ? "at once" : how == 1 ? "later" : "its thread", killed, other, *ran);
    }
    puts("case: a stop nobody waited for");
    for (int how = 0; how < 3; how++) {
        int killed = 0, other = 0, state = 0;
        for (int i = 0; i < 300; i++) {
            int p = fork(), st;
            if (!p) pause(), _exit(3);
            kill(p, SIGSTOP), usleep(1000);
            if (how == 2) syscall(SYS_tgkill, p, p, SIGKILL);
            else kill(p, SIGKILL);
            if (how == 1) {
                siginfo_t si;
                memset(&si, 0, sizeof si);
                waitid(P_PID, p, &si, WSTOPPED | WCONTINUED | WEXITED);
                if (si.si_code == CLD_KILLED) killed++;
                else other++, waitpid(p, &st, 0);
                continue;
            }
            waitpid(p, &st, WUNTRACED);
            if (WIFSIGNALED(st)) killed++;
            else other++, waitpid(p, &st, 0);
        }
        printf("  %s: killed %d, other %d\n", how == 0 ? "waitpid" : how == 1 ? "waitid" : "its thread", killed, other);
    }
    puts("case: what the parent hears");
    signal(SIGCHLD, on);
    int p = fork(), st;
    if (!p) pause(), _exit(3);
    kill(p, SIGSTOP), waitpid(p, &st, WUNTRACED), usleep(20000), chld = 0;
    kill(p, SIGCONT), usleep(20000), printf("  SIGCONT: %d signals\n", chld);
    printf("  waited for: %d\n", waitpid(p, &st, WCONTINUED | WNOHANG) == p && WIFCONTINUED(st));
    kill(p, SIGSTOP), waitpid(p, &st, WUNTRACED), usleep(20000), chld = 0;
    kill(p, SIGKILL), usleep(20000), printf("  SIGKILL: %d signals\n", chld);
    siginfo_t si;
    memset(&si, 0, sizeof si);
    int r = waitid(P_PID, p, &si, WCONTINUED | WNOHANG);
    printf("  continued: %d %d, pid %s\n", r, r ? errno : 0, si.si_pid ? "told" : "none");
    r = waitpid(p, &st, 0), printf("  waited for: %d, status %x\n", r == p, st);
    puts("case: signals to its thread");
    if (!(p = fork())) pause(), _exit(3);
    syscall(SYS_tgkill, p, p, SIGSTOP), r = waitpid(p, &st, WUNTRACED), printf("  SIGSTOP: %d, status %x\n", r == p, st);
    usleep(20000), chld = 0, syscall(SYS_tgkill, p, p, SIGCONT), usleep(20000), printf("  SIGCONT: %d signals\n", chld);
    r = waitpid(p, &st, WCONTINUED | WNOHANG), printf("  waited for: %d, status %x\n", r == p, r == p ? st : 0);
    kill(p, SIGSTOP), waitpid(p, &st, WUNTRACED);
    syscall(SYS_tgkill, p, p, SIGTSTP), syscall(SYS_tgkill, p, p, SIGCONT), usleep(20000);
    r = waitpid(p, &st, WUNTRACED | WNOHANG), printf("  a pending stop goes: %d\n", r == 0);
    syscall(SYS_tgkill, p, p, SIGTERM), usleep(20000);
    r = waitpid(p, &st, WNOHANG), printf("  SIGTERM: %d, status %x\n", r == p, r == p ? st : 0);
    if (r != p) kill(p, SIGKILL), waitpid(p, &st, 0);
    puts("TEST PASS stopkill");
}
