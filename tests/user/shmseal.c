// shmdt of a sealed SysV shm attachment: it succeeds, but sealed parts
// stay mapped and attached; unsealed parts go.
#include <errno.h>
#include <stdio.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <unistd.h>

static long dtime(int id) {
    struct shmid_ds ds;
    shmctl(id, IPC_STAT, &ds);
    return ds.shm_dtime;
}

static unsigned long nattch(int id) {
    struct shmid_ds ds;
    shmctl(id, IPC_STAT, &ds);
    return ds.shm_nattch;
}

int main(void) {
    int id = shmget(IPC_PRIVATE, 8192, IPC_CREAT | 0600);
    char *p = shmat(id, 0, 0);
    if (id < 0 || p == (void *)-1) {
        printf("shm: errno %d\n", errno);
        return 1;
    }
    p[0] = 1;
    printf("mseal all: %ld\n", syscall(462, p, 8192, 0));
    int r = shmdt(p);
    printf("shmdt: %d errno %d\n", r, r ? errno : 0);
    printf("still mapped: %d, nattch %lu, dtime set %d\n", p[0], nattch(id), dtime(id) != 0);

    char *q = shmat(id, 0, 0);
    printf("mseal first page: %ld\n", syscall(462, q, 4096, 0));
    r = shmdt(q);
    printf("shmdt half sealed: %d errno %d\n", r, r ? errno : 0);
    unsigned char v[2];
    printf("nattch %lu, first page mapped %d, second %d, dtime set %d\n", nattch(id), mincore(q, 4096, v) == 0,
           mincore(q + 4096, 4096, v) == 0, dtime(id) != 0);
    r = shmdt(q);
    printf("shmdt again: %d errno %d, nattch %lu\n", r, r ? errno : 0, nattch(id));
    printf("TEST PASS shmseal\n");
    return 0;
}
