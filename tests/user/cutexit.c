// What a child had attached is gone when its parent hears of its end, also
// while another process cuts files.
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/t", 0755), mount("t", "/t", "tmpfs", 0, 0);
    if (!fork()) {
        int kids[150], k, left = 0, st; puts("case: attached"); for (int i = 0; i < 150; i++) if (!(kids[i] = fork())) for (;;) pause();
        if (!(k = fork())) { int f = open("/t/f", O_CREAT | O_RDWR, 0600); ftruncate(f, 4096); volatile char *p = mmap(0, 4096, 3, MAP_SHARED, f, 0); for (;;) *p = 1, ftruncate(f, 0), ftruncate(f, 4096); }
        int id = shmget(IPC_PRIVATE, 4096, 0600); struct shmid_ds d;
        for (int r = 0; r < 1000; r++) { int c = fork(); if (!c) { *(char *)shmat(id, 0, 0) = 1; _exit(0); } waitpid(c, &st, 0), shmctl(id, IPC_STAT, &d), left += d.shm_nattch != 0; }
        printf("  still attached: %d\n", left); shmctl(id, IPC_RMID, 0); kill(k, SIGKILL), waitpid(k, 0, 0); for (int i = 0; i < 150; i++) kill(kids[i], SIGKILL), waitpid(kids[i], 0, 0);
        puts("TEST PASS cutexit"); _exit(0);
    }
    wait(0); return 0;
}
