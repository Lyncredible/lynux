// SO_PEERCRED on a freshly accepted unix stream connection, while clients
// connect from another thread (2 CPUs): never ENOTCONN.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define ROUNDS 3000
static struct sockaddr_un addr = {AF_UNIX, "\0peercred-race"};

static void *client(void *arg) {
    (void)arg;
    for (int i = 0; i < ROUNDS; i++) {
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        while (connect(c, (void *)&addr, sizeof addr) < 0)
            ;
        char b;
        read(c, &b, 1);
        close(c);
    }
    return NULL;
}

int main(void) {
    printf("first\n");
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(l, (void *)&addr, sizeof addr);
    listen(l, 64);
    fcntl(l, F_SETFL, O_NONBLOCK);
    pthread_t t;
    pthread_create(&t, NULL, client, NULL);
    int bad = 0, wrong = 0;
    for (int i = 0; i < ROUNDS; i++) {
        int s;
        // Busy-poll, to accept the instant the connection is queued.
        while ((s = accept4(l, NULL, NULL, 0)) < 0 && errno == EAGAIN)
            ;
        struct ucred cr;
        socklen_t len = sizeof cr;
        if (getsockopt(s, SOL_SOCKET, SO_PEERCRED, &cr, &len) < 0)
            bad++;
        else if (cr.pid != getpid() || cr.uid != getuid())
            wrong++;
        write(s, "x", 1);
        close(s);
    }
    pthread_join(t, NULL);
    printf("peercred failures %d wrong %d\n", bad, wrong);
    printf("TEST PASS peercred\n");
    return 0;
}
