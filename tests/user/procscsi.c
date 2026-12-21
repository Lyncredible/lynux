// /proc/scsi: the files and their modes, the device-independent parts
// (headers, sg's settings, the device_info table), and writes to sg's
// settings. The devices differ: the reference VM has a CD-ROM, Lynux
// no SCSI device.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static char buf[16384];

static int slurp(const char *p) {
    int fd = open(p, O_RDONLY), n = 0, r;
    if (fd < 0)
        return -1;
    while ((r = read(fd, buf + n, sizeof buf - 1 - n)) > 0)
        n += r;
    close(fd);
    buf[n] = 0;
    return n;
}

static void first(const char *p) {
    struct stat st;
    stat(p, &st);
    int n = slurp(p);
    char *nl = strchr(buf, '\n');
    if (nl)
        *nl = 0;
    printf("%s %o: %s\n", p, st.st_mode & 07777, n > 0 ? buf : "(empty)");
}

static void put(const char *p, const char *v) {
    int fd = open(p, O_WRONLY);
    int r = fd < 0 ? -1 : write(fd, v, strlen(v));
    printf("write %s '%.*s': %d errno %d\n", p, (int)strcspn(v, "\n"), v, r, r < 0 ? errno : 0);
    if (fd >= 0)
        close(fd);
}

static void list(const char *p) {
    DIR *d = opendir(p);
    struct dirent *e;
    printf("%s:", p);
    while (d && (e = readdir(d)))
        if (e->d_name[0] != '.')
            printf(" %s%s", e->d_name, e->d_type == DT_DIR ? "/" : "");
    printf("\n");
    if (d)
        closedir(d);
}

int main(void) {
    mount("proc", "/proc", "proc", 0, NULL);
    list("/proc/scsi");
    list("/proc/scsi/sg");
    first("/proc/scsi/scsi");
    first("/proc/scsi/sg/allow_dio");
    first("/proc/scsi/sg/def_reserved_size");
    first("/proc/scsi/sg/device_hdr");
    first("/proc/scsi/sg/version");
    struct stat st;
    stat("/proc/scsi/sg/debug", &st);
    slurp("/proc/scsi/sg/debug");
    printf("debug %o: %s\n", st.st_mode & 07777, strstr(buf, "  def_reserved_size=") ? strstr(buf, "  def") : buf);
    stat("/proc/scsi/sg/devices", &st);
    printf("devices %o\n", st.st_mode & 07777);
    stat("/proc/scsi/sg/device_strs", &st);
    printf("device_strs %o\n", st.st_mode & 07777);
    stat("/proc/scsi/device_info", &st);
    int n = slurp("/proc/scsi/device_info");
    unsigned h = 5381, lines = 0;
    for (int i = 0; i < n; i++) {
        h = h * 33 + (unsigned char)buf[i];
        lines += buf[i] == '\n';
    }
    printf("device_info %o: %d bytes %u lines hash %08x\n", st.st_mode & 07777, n, lines, h);
    put("/proc/scsi/sg/def_reserved_size", "65536\n");
    first("/proc/scsi/sg/def_reserved_size");
    slurp("/proc/scsi/sg/debug");
    printf("debug after: %s", strstr(buf, "  def_reserved_size=") ? strstr(buf, "  def") : buf);
    put("/proc/scsi/sg/def_reserved_size", "1048577");
    put("/proc/scsi/sg/def_reserved_size", "-1");
    put("/proc/scsi/sg/def_reserved_size", "x");
    // Non-ASCII: a two-byte character straddling the prefix check.
    put("/proc/scsi/sg/def_reserved_size", "0\xc3\xa9");
    put("/proc/scsi/sg/allow_dio", "1\xc3\xa9");
    first("/proc/scsi/sg/def_reserved_size");
    first("/proc/scsi/sg/allow_dio");
    put("/proc/scsi/sg/def_reserved_size", "32768");
    put("/proc/scsi/sg/allow_dio", "1");
    first("/proc/scsi/sg/allow_dio");
    put("/proc/scsi/sg/allow_dio", "7");
    first("/proc/scsi/sg/allow_dio");
    put("/proc/scsi/sg/allow_dio", "x");
    put("/proc/scsi/sg/allow_dio", "0");
    put("/proc/scsi/scsi", "scsi add-single-device 9 0 0 0");
    if (fork() == 0) {
        // Without CAP_SYS_ADMIN and CAP_SYS_RAWIO, even with the file open.
        int fd = open("/proc/scsi/sg/allow_dio", O_WRONLY);
        setresgid(2000, 2000, 2000);
        setresuid(2000, 2000, 2000);
        int r = write(fd, "1", 1);
        printf("user write allow_dio %d errno %d\n", r, r < 0 ? errno : 0);
        return 0;
    }
    wait(NULL);
    printf("TEST PASS procscsi\n");
    return 0;
}
