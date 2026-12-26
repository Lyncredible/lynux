// Reads and writes whose buffers fault part way, or lie outside user space:
// what is moved, what is told, and where the file's position ends up.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#define KERNEL ((char *)0xffff888000000000)
static char *page, data[200000], back[300000]; // page: 4096 bytes, then nothing
static long res(long r) { return r < 0 ? -errno : r; }
static struct iovec v[3];
static int vecs(int k) {
    char *edge = page + 4096;
    switch (k) {
    case 0: v[0] = (struct iovec){page, 10}, v[1] = (struct iovec){edge, 100}; return 2;
    case 1: v[0] = (struct iovec){page, 10}, v[1] = (struct iovec){edge - 20, 100}; return 2;
    case 2: v[0] = (struct iovec){edge, 10}, v[1] = (struct iovec){page, 10}; return 2;
    case 3: v[0] = (struct iovec){page, 10}, v[1] = (struct iovec){KERNEL, 10}; return 2;
    case 4: v[0] = (struct iovec){page, 10}, v[1] = (struct iovec){(void *)-1, 10}; return 2;
    case 5: v[0] = (struct iovec){page, 10}, v[1] = (struct iovec){KERNEL, 0}; return 2;
    case 6: v[0] = (struct iovec){page, 10}, v[1] = (struct iovec){page, -1L}; return 2;
    case 7: v[0] = (struct iovec){page, 10}, v[1] = (struct iovec){0, 0}, v[2] = (struct iovec){page + 100, 20}; return 3;
    case 8: v[0] = (struct iovec){edge - 20, 100}; return 1;
    case 9: v[0] = (struct iovec){KERNEL, 10}; return 1;
    case 10: v[0] = (struct iovec){page, 10}, v[1] = (struct iovec){back, 100000}, v[2] = (struct iovec){edge, 10}; return 3;
    case 11: v[0] = (struct iovec){back, 100000}, v[1] = (struct iovec){edge - 20, 100}; return 2;
    }
    return 0;
}
static const char *names[] = {"then unmapped", "then half mapped", "unmapped first", "then the kernel's", "then -1", "then the kernel's, empty", "then of length -1", "with an empty one", "half mapped", "the kernel's", "large, then unmapped", "large, then half mapped"};
static void file(const char *what, const char *path, int fl) {
    printf("case: %s\n", what);
    for (int k = 0; k < 12; k++) {
        int f = open(path, O_RDWR | O_CREAT | O_TRUNC | fl, 0600), n = vecs(k);
        if (f < 0) {
            printf("  open %d\n", errno);
            return;
        }
        write(f, data, sizeof data), lseek(f, 0, SEEK_SET);
        printf("  %s: readv %ld", names[k], res(readv(f, v, n)));
        printf(" at %ld, preadv %ld at %ld", (long)lseek(f, 0, SEEK_CUR), res(preadv(f, v, n, 5)), (long)lseek(f, 0, SEEK_CUR));
        if (n == 1)
            lseek(f, 0, SEEK_SET), printf(", read %ld", res(read(f, v->iov_base, v->iov_len))), printf(" at %ld", (long)lseek(f, 0, SEEK_CUR));
        ftruncate(f, 0), lseek(f, 0, SEEK_SET), printf(", writev %ld", res(writev(f, v, n)));
        printf(" at %ld size %ld", (long)lseek(f, 0, SEEK_CUR), (long)lseek(f, 0, SEEK_END));
        ftruncate(f, 0), lseek(f, 0, SEEK_SET);
        if (n == 1)
            printf(", write %ld", res(write(f, v->iov_base, v->iov_len))), printf(" at %ld", (long)lseek(f, 0, SEEK_CUR));
        puts(""), close(f), unlink(path);
    }
}
static long left(int fd) {
    long t = 0, n;
    fcntl(fd, F_SETFL, O_NONBLOCK);
    while ((n = read(fd, back, sizeof back)) > 0)
        t += n;
    return t;
}
static void stream(const char *what, int kind) {
    printf("case: %s\n", what);
    for (int k = 0; k < 10; k++) {
        int s[2], n = vecs(k), r;
        for (int w = 0; w < 2; w++) {
            if (kind < 0)
                pipe(s), r = s[0], s[0] = s[1], s[1] = r;
            else
                socketpair(AF_UNIX, kind, 0, s);
            if (w)
                printf(", writev %ld", res(writev(s[0], v, n))), printf(" there %ld", left(s[1]));
            else
                write(s[0], data, 300), printf("  %s: readv %ld", names[k], res(readv(s[1], v, n))), printf(" left %ld", left(s[1]));
            close(s[0]), close(s[1]);
        }
        puts("");
    }
}
int main(void) {
    setvbuf(stdout, 0, _IOFBF, 65536), signal(SIGPIPE, SIG_IGN);
    page = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), munmap(page + 4096, 4096);
    memset(data, 'd', sizeof data);
    file("tmpfs", "/tmp/iovfault", 0);
    stream("pipe", -1), stream("stream socket", SOCK_STREAM), stream("datagram socket", SOCK_DGRAM);
    puts("case: others");
    int z = open("/dev/zero", O_RDWR), n = open("/dev/null", O_RDWR), u = open("/proc/version", O_RDONLY);
    for (int k = 0; k < 10; k++) {
        int c = vecs(k);
        lseek(u, 0, SEEK_SET), printf("  %s: zero %ld", names[k], res(readv(z, v, c))), printf(", null %ld", res(readv(n, v, c))), printf(" %ld", res(writev(n, v, c)));
        printf(", proc %ld", res(readv(u, v, c))), printf(" at %ld\n", (long)lseek(u, 0, SEEK_CUR));
    }
    puts("case: recvmsg with an empty buffer");
    for (int k = 0; k < 2; k++) {
        int s[2];
        struct iovec e[4] = {{back, 5}, {0, 0}, {back + 5, 10}, {back + 15, 100}};
        struct msghdr m = {.msg_iov = e, .msg_iovlen = 4};
        socketpair(AF_UNIX, k ? SOCK_DGRAM : SOCK_STREAM, 0, s), memset(back, 0, 200), write(s[0], data, 60);
        long r = res(recvmsg(s[1], &m, 0));
        printf("  %ld %s\n", r, memcmp(back, data, 60) ? "wrong" : "right"), close(s[0]), close(s[1]);
    }
    puts("TEST PASS iovfault");
}
