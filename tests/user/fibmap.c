// fibmap FILE LB...: print the physical block of each logical block (FIBMAP);
// "all" for every block of the file.
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>

int main(int argc, char **argv) {
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) return perror("open"), 1;
    if (argc == 3 && strcmp(argv[2], "all") == 0) {
        struct stat st;
        int bs;
        if (fstat(fd, &st) < 0 || ioctl(fd, FIGETBSZ, &bs) < 0) return perror("stat"), 1;
        for (long lb = 0; lb * bs < st.st_size; lb++) {
            int b = lb;
            if (ioctl(fd, FIBMAP, &b) < 0) return perror("FIBMAP"), 1;
            printf("%d\n", b);
        }
        return 0;
    }
    for (int i = 2; i < argc; i++) {
        int b = atoi(argv[i]);
        if (ioctl(fd, FIBMAP, &b) < 0) return perror("FIBMAP"), 1;
        printf("%d\n", b);
    }
    return 0;
}
