// /proc/cpuinfo's bugs line as Linux 7.0's cpu_set_bug_bits, checked
// against what user space can see, so the output doesn't depend on the
// host: every name is one of Linux's X86_BUG names, in its bit order;
// spectre_v2 comes with spectre_v2_user; and the bugs whose rule needs only
// CPUID follow it: ibpb_no_ret (IBPB without IBPB_RET), bhi (in a guest,
// on any vendor without NO_BHI: Intel), vmscape (never in a guest), gds
// (only with AVX), spectre_v1 (every 64-bit CPU but the oldest Atoms).
#include <cpuid.h>
#include <stdio.h>
#include <string.h>

static const char *names[] = {
    "f00f", "fdiv", "coma", "tlb_mmatch", "apic_c1e", "11ap", "fxsave_leak", "clflush_monitor",
    "sysret_ss_attrs", "", "null_seg", "swapgs_fence", "monitor", "amd_e400", "cpu_meltdown",
    "spectre_v1", "spectre_v2", "spec_store_bypass", "l1tf", "mds", "msbds_only", "swapgs", "taa",
    "itlb_multihit", "srbds", "mmio_stale_data", "", "retbleed", "eibrs_pbrsb", "smt_rsb", "gds",
    "tdx_pw_mce", "srso", "div0", "rfds", "bhi", "ibpb_no_ret", "spectre_v2_user", "old_microcode",
    "its", "its_native_only", "tsa", "vmscape"};
#define N (int)(sizeof names / sizeof *names)

static int has[N];

static int bit(const char *name) {
    for (int i = 0; i < N; i++)
        if (!strcmp(names[i], name))
            return i;
    return -1;
}

int main(void) {
    char line[4096] = "", flags[4200] = "";
    FILE *f = fopen("/proc/cpuinfo", "r");
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "flags\t\t:", 8))
            strcpy(flags, line);
        if (!strncmp(line, "bugs\t\t:", 7))
            break;
    }
    fclose(f);
    printf("bugs line: %d\n", !strncmp(line, "bugs\t\t:", 7));
    int known = 1, ordered = 1, last = -1;
    for (char *t = strtok(line + 7, " \n"); t; t = strtok(0, " \n")) {
        int b = bit(t);
        if (b < 0 || !*t) {
            known = 0;
            printf("unknown bug: %s\n", t);
            continue;
        }
        ordered &= b > last;
        last = b;
        has[b] = 1;
    }
    printf("names known: %d, in Linux's order: %d\n", known, ordered);
    unsigned a, b, c, d, max, ext;
    __cpuid(0, max, b, c, d);
    int intel = b == 0x756e6547 && d == 0x49656e69 && c == 0x6c65746e;
    __cpuid(1, a, b, c, d);
    int hyper = c >> 31 & 1, avx = c >> 28 & 1;
    unsigned fam = (a >> 8) & 0xf, model = ((a >> 4) & 0xf) | ((a >> 12) & 0xf0);
    __cpuid(0x80000000, ext, b, c, d);
    unsigned ebx88 = 0;
    if (ext >= 0x80000008)
        __cpuid(0x80000008, a, ebx88, c, d);
    printf("spectre_v2 with spectre_v2_user: %d\n", has[bit("spectre_v2")] == has[bit("spectre_v2_user")]);
    printf("ibpb_no_ret agrees: %d\n", has[bit("ibpb_no_ret")] == ((ebx88 >> 12 & 1) && !(ebx88 >> 30 & 1)));
    // Saltwell and Bonnell parts have no speculation bugs.
    int old_atom = intel && fam == 6 && (model == 0x1c || model == 0x26 || model == 0x27 ||
                                         model == 0x35 || model == 0x36);
    printf("spectre_v1 agrees: %d\n", has[bit("spectre_v1")] == !old_atom);
    if (hyper)
        printf("bhi agrees: %d\n", has[bit("bhi")] == (intel && !old_atom));
    else
        printf("bhi agrees: %d\n", 1);
    printf("no vmscape in a guest: %d\n", !(hyper && has[bit("vmscape")]));
    printf("gds only with avx: %d\n", !has[bit("gds")] || (avx && strstr(flags, " avx ")));
    printf("TEST PASS cpubugs\n");
    return 0;
}
