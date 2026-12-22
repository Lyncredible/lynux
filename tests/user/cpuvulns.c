// /sys/devices/system/cpu/vulnerabilities: Linux 7.0's 19 files, mode
// 0444, each one line that reads "Not affected" exactly when its bug is
// missing from /proc/cpuinfo's bugs line (old_microcode may be Unknown on
// bare metal, where Lynux doesn't check the revision). What an affected
// file says depends on the mitigations in force, so it isn't compared.
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>

static const char *files[][2] = {
    {"gather_data_sampling", "gds"}, {"ghostwrite", ""}, {"indirect_target_selection", "its"},
    {"itlb_multihit", "itlb_multihit"}, {"l1tf", "l1tf"}, {"mds", "mds"}, {"meltdown", "cpu_meltdown"},
    {"mmio_stale_data", "mmio_stale_data"}, {"old_microcode", "old_microcode"},
    {"reg_file_data_sampling", "rfds"}, {"retbleed", "retbleed"}, {"spec_rstack_overflow", "srso"},
    {"spec_store_bypass", "spec_store_bypass"}, {"spectre_v1", "spectre_v1"},
    {"spectre_v2", "spectre_v2"}, {"srbds", "srbds"}, {"tsa", "tsa"}, {"tsx_async_abort", "taa"},
    {"vmscape", "vmscape"}};
#define N (int)(sizeof files / sizeof *files)
#define D "/sys/devices/system/cpu/vulnerabilities"

static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }

int main(void) {
    mkdir("/sys", 0755);
    mount("sysfs", "/sys", "sysfs", 0, 0);
    char bugs[4096] = " ", line[4096];
    FILE *f = fopen("/proc/cpuinfo", "r");
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, "bugs\t\t:", 7)) {
            strcat(bugs, line + 8);
            break;
        }
    fclose(f);
    bugs[strcspn(bugs, "\n")] = 0;
    strcat(bugs, " ");
    DIR *d = opendir(D);
    char *names[64];
    int k = 0;
    struct dirent *e;
    while (d && (e = readdir(d)) && k < 64)
        if (e->d_name[0] != '.')
            names[k++] = strdup(e->d_name);
    qsort(names, k, sizeof *names, cmp);
    int same = k == N;
    for (int i = 0; same && i < N; i++)
        same = !strcmp(names[i], files[i][0]);
    printf("files as Linux 7.0's: %d (%d)\n", same, k);
    int modes = 1, agree = 1, lines = 1;
    for (int i = 0; i < N; i++) {
        char p[128], v[512] = "", want[64];
        struct stat st;
        snprintf(p, sizeof p, D "/%s", files[i][0]);
        if (stat(p, &st) || (st.st_mode & 07777) != 0444)
            modes = 0;
        FILE *g = fopen(p, "r");
        if (!g || !fgets(v, sizeof v, g) || strlen(v) < 2 || v[strlen(v) - 1] != '\n') {
            lines = 0;
            printf("%s: unreadable or empty\n", files[i][0]);
        }
        if (g)
            fclose(g);
        snprintf(want, sizeof want, " %s ", files[i][1]);
        int affected = *files[i][1] && strstr(bugs, want);
        int unknown = !strcmp(files[i][0], "old_microcode") && !strncmp(v, "Unknown: ", 9);
        if (!unknown && affected == !strcmp(v, "Not affected\n")) {
            agree = 0;
            printf("%s: %s", files[i][0], v);
        }
    }
    printf("modes 0444: %d, each one nonempty line: %d\n", modes, lines);
    printf("Not affected iff not in cpuinfo bugs: %d\n", agree);
    printf("TEST PASS cpuvulns\n");
    return 0;
}
