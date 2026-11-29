#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    printf("hello from user space, argc=%d argv0=%s\n", argc, argv[0]);
    char *p = malloc(100000);
    memset(p, 'x', 100000);
    free(p);
    printf("TEST PASS hello\n");
    return 0;
}
