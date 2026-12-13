// Restartable sequences (rseq(2)): registration, CPU tracking, signal abort,
// bad signature SIGSEGV, SMP migration and glibc startup integration.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/rseq.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/rseq.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

#define MY_SIG 0x53053053u

static struct rseq my_rseq __attribute__((aligned(64)));
static volatile int sig_hits;

static void usr1_handler(int s) {
    (void)s;
    sig_hits++;
}

// Run a critical section that sends SIGUSR1 to self while inside [start_ip, post_commit).
// Because a signal interrupts the CS, the kernel must redirect RIP to abort_ip and clear rseq_cs.
static int run_aborted_cs(uint32_t expected_sig, int bad_sig) {
    static struct rseq_cs cs __attribute__((aligned(32)));
    int aborted = 0;
    if (!bad_sig) {
        asm volatile(
            "leaq 1f(%%rip), %%rax\n\t"
            "movq %%rax, 8(%[cs])\n\t"
            "leaq 2f(%%rip), %%rdx\n\t"
            "subq %%rax, %%rdx\n\t"
            "movq %%rdx, 16(%[cs])\n\t"
            "leaq 3f(%%rip), %%rdx\n\t"
            "movq %%rdx, 24(%[cs])\n\t"
            "movq %[cs], 8(%[rs])\n\t"
            "1:\n\t"
            // Inside critical section: trigger SIGUSR1 to self via tgkill.
            "movl $234, %%eax\n\t"
            "movl %[pid], %%edi\n\t"
            "movl %[tid], %%esi\n\t"
            "movl %[sig], %%edx\n\t"
            "syscall\n\t"
            "movl $0, %[aborted]\n\t"
            "2:\n\t"
            "jmp 4f\n\t"
            ".long 0x53053053\n\t"
            "3:\n\t"
            "movl $1, %[aborted]\n\t"
            "4:\n\t"
            : [aborted] "=r"(aborted)
            : [cs] "r"(&cs), [rs] "r"(&my_rseq), [pid] "r"(getpid()), [tid] "r"((int)syscall(SYS_gettid)), [sig] "i"(SIGUSR1)
            : "rax", "rdi", "rsi", "rdx", "rcx", "r11", "memory");
    } else {
        (void)expected_sig;
        asm volatile(
            "leaq 1f(%%rip), %%rax\n\t"
            "movq %%rax, 8(%[cs])\n\t"
            "leaq 2f(%%rip), %%rdx\n\t"
            "subq %%rax, %%rdx\n\t"
            "movq %%rdx, 16(%[cs])\n\t"
            "leaq 3f(%%rip), %%rdx\n\t"
            "movq %%rdx, 24(%[cs])\n\t"
            "movq %[cs], 8(%[rs])\n\t"
            "1:\n\t"
            "movl $234, %%eax\n\t"
            "movl %[pid], %%edi\n\t"
            "movl %[tid], %%esi\n\t"
            "movl %[sig], %%edx\n\t"
            "syscall\n\t"
            "nop\n\t"
            "2:\n\t"
            "jmp 4f\n\t"
            ".long 0xdeadbeef\n\t"
            "3:\n\t"
            "4:\n\t"
            :
            : [cs] "r"(&cs), [rs] "r"(&my_rseq), [pid] "r"(getpid()), [tid] "r"((int)syscall(SYS_gettid)), [sig] "i"(SIGUSR1)
            : "rax", "rdi", "rsi", "rdx", "rcx", "r11", "memory");
    }
    return aborted;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    // Auxv exposes rseq feature size and alignment; glibc registers at startup.
    CHECK(getauxval(27) >= 28);
    CHECK(getauxval(28) >= 32);
    char *tp;
    asm volatile("mov %%fs:0, %0" : "=r"(tp));
    struct rseq *gr = (struct rseq *)(tp + __rseq_offset);
    CHECK(__rseq_size >= 28);
    size_t gr_len = __rseq_size < 32 ? 32 : __rseq_size;
    CHECK((int)gr->cpu_id >= 0 && gr->cpu_id == gr->cpu_id_start);
    CHECK((int)gr->cpu_id == sched_getcpu());

    // Unregister glibc's rseq and test registration / validation rules.
    CHECK(syscall(SYS_rseq, gr, gr_len, RSEQ_FLAG_UNREGISTER, RSEQ_SIG) == 0);
    CHECK((int)gr->cpu_id == RSEQ_CPU_ID_UNINITIALIZED);
    ERR(syscall(SYS_rseq, gr, gr_len, RSEQ_FLAG_UNREGISTER, RSEQ_SIG), EINVAL);

    ERR(syscall(SYS_rseq, &my_rseq, 32, 0x100, MY_SIG), EINVAL);
    ERR(syscall(SYS_rseq, &my_rseq, 16, 0, MY_SIG), EINVAL);
    ERR(syscall(SYS_rseq, (char *)&my_rseq + 4, 32, 0, MY_SIG), EINVAL);
    ERR(syscall(SYS_rseq, (void *)64, 32, 0, MY_SIG), EFAULT);

    memset(&my_rseq, 0, sizeof my_rseq);
    my_rseq.cpu_id = RSEQ_CPU_ID_UNINITIALIZED;
    CHECK(syscall(SYS_rseq, &my_rseq, 32, 0, MY_SIG) == 0);
    CHECK((int)my_rseq.cpu_id >= 0 && my_rseq.cpu_id == my_rseq.cpu_id_start);
    ERR(syscall(SYS_rseq, &my_rseq, 32, 0, MY_SIG), EBUSY);
    ERR(syscall(SYS_rseq, &my_rseq, 32, 0, MY_SIG ^ 1), EPERM);
    ERR(syscall(SYS_rseq, gr, 32, 0, MY_SIG), EINVAL);
    ERR(syscall(SYS_rseq, &my_rseq, 32, RSEQ_FLAG_UNREGISTER, MY_SIG ^ 1), EPERM);
    ERR(syscall(SYS_rseq, &my_rseq, 64, RSEQ_FLAG_UNREGISTER, MY_SIG), EINVAL);
    puts("reg ok");

    // Signal inside critical section aborts to abort_ip and clears rseq_cs.
    struct sigaction sa = {0};
    sa.sa_handler = usr1_handler;
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
    int ab = run_aborted_cs(MY_SIG, 0);
    CHECK(ab == 1 && sig_hits == 1 && my_rseq.rseq_cs == 0);

    // Bad signature before abort_ip kills the process with SIGSEGV.
    // fork() inherits rseq registration from the parent.
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        ERR(syscall(SYS_rseq, &my_rseq, 32, 0, MY_SIG), EBUSY);
        run_aborted_cs(MY_SIG, 1);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
    puts("abort ok");

    // SMP CPU migration updates cpu_id and cpu_id_start.
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    CHECK(sched_setaffinity(0, sizeof set, &set) == 0);
    CHECK(my_rseq.cpu_id == 0 && my_rseq.cpu_id_start == 0);
    if (sysconf(_SC_NPROCESSORS_ONLN) >= 2) {
        CPU_ZERO(&set);
        CPU_SET(1, &set);
        CHECK(sched_setaffinity(0, sizeof set, &set) == 0);
        CHECK(my_rseq.cpu_id == 1 && my_rseq.cpu_id_start == 1);
    }
    puts("cpu ok");

    // Unregister ours and restore glibc's rseq cleanly.
    CHECK(syscall(SYS_rseq, &my_rseq, 32, RSEQ_FLAG_UNREGISTER, MY_SIG) == 0);
    CHECK((int)my_rseq.cpu_id == RSEQ_CPU_ID_UNINITIALIZED);
    gr->cpu_id = RSEQ_CPU_ID_UNINITIALIZED;
    CHECK(syscall(SYS_rseq, gr, gr_len, 0, RSEQ_SIG) == 0);

    puts("TEST PASS rseq");
    return 0;
}
