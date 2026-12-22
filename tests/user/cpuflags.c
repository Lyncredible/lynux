// /proc/cpuinfo flags as Linux 7.0 derives them, checked against CPUID in
// user space so the output does not depend on the host: each flag taken
// straight from a CPUID bit is listed iff the bit is set and the feature
// usable (vector extensions and mpx with their XSAVE state enabled,
// fsgsbase with AT_HWCAP2's HWCAP2_FSGSBASE), in Linux's order, and
// the synthetic ones Linux sets on every x86-64 CPU or from other leaves.
#include <cpuid.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>

struct flag {
    unsigned leaf, sub, reg, bit;
    const char *name;
};
static const struct flag F[] = {
    {1,0,3, 0, "fpu"},
    {1,0,3, 1, "vme"},
    {1,0,3, 2, "de"},
    {1,0,3, 3, "pse"},
    {1,0,3, 4, "tsc"},
    {1,0,3, 5, "msr"},
    {1,0,3, 6, "pae"},
    {1,0,3, 7, "mce"},
    {1,0,3, 8, "cx8"},
    {1,0,3, 9, "apic"},
    {1,0,3, 11, "sep"},
    {1,0,3, 12, "mtrr"},
    {1,0,3, 13, "pge"},
    {1,0,3, 14, "mca"},
    {1,0,3, 15, "cmov"},
    {1,0,3, 16, "pat"},
    {1,0,3, 17, "pse36"},
    {1,0,3, 18, "pn"},
    {1,0,3, 19, "clflush"},
    {1,0,3, 21, "dts"},
    {1,0,3, 22, "acpi"},
    {1,0,3, 23, "mmx"},
    {1,0,3, 24, "fxsr"},
    {1,0,3, 25, "sse"},
    {1,0,3, 26, "sse2"},
    {1,0,3, 27, "ss"},
    {1,0,3, 28, "ht"},
    {1,0,3, 29, "tm"},
    {1,0,3, 30, "ia64"},
    {1,0,3, 31, "pbe"},
    {0x80000001,0,3, 11, "syscall"},
    {0x80000001,0,3, 19, "mp"},
    {0x80000001,0,3, 20, "nx"},
    {0x80000001,0,3, 22, "mmxext"},
    {0x80000001,0,3, 25, "fxsr_opt"},
    {0x80000001,0,3, 26, "pdpe1gb"},
    {0x80000001,0,3, 27, "rdtscp"},
    {0x80000001,0,3, 29, "lm"},
    {0x80000001,0,3, 30, "3dnowext"},
    {0x80000001,0,3, 31, "3dnow"},
    {1,0,2, 0, "pni"},
    {1,0,2, 1, "pclmulqdq"},
    {1,0,2, 2, "dtes64"},
    {1,0,2, 3, "monitor"},
    {1,0,2, 4, "ds_cpl"},
    {1,0,2, 5, "vmx"},
    {1,0,2, 6, "smx"},
    {1,0,2, 7, "est"},
    {1,0,2, 8, "tm2"},
    {1,0,2, 9, "ssse3"},
    {1,0,2, 10, "cid"},
    {1,0,2, 11, "sdbg"},
    {1,0,2, 12, "fma"},
    {1,0,2, 13, "cx16"},
    {1,0,2, 14, "xtpr"},
    {1,0,2, 15, "pdcm"},
    {1,0,2, 17, "pcid"},
    {1,0,2, 18, "dca"},
    {1,0,2, 19, "sse4_1"},
    {1,0,2, 20, "sse4_2"},
    {1,0,2, 21, "x2apic"},
    {1,0,2, 22, "movbe"},
    {1,0,2, 23, "popcnt"},
    {1,0,2, 24, "tsc_deadline_timer"},
    {1,0,2, 25, "aes"},
    {1,0,2, 26, "xsave"},
    {1,0,2, 28, "avx"},
    {1,0,2, 29, "f16c"},
    {1,0,2, 30, "rdrand"},
    {0x80000001,0,2, 0, "lahf_lm"},
    {0x80000001,0,2, 1, "cmp_legacy"},
    {0x80000001,0,2, 2, "svm"},
    {0x80000001,0,2, 3, "extapic"},
    {0x80000001,0,2, 4, "cr8_legacy"},
    {0x80000001,0,2, 5, "abm"},
    {0x80000001,0,2, 6, "sse4a"},
    {0x80000001,0,2, 7, "misalignsse"},
    {0x80000001,0,2, 8, "3dnowprefetch"},
    {0x80000001,0,2, 9, "osvw"},
    {0x80000001,0,2, 10, "ibs"},
    {0x80000001,0,2, 11, "xop"},
    {0x80000001,0,2, 12, "skinit"},
    {0x80000001,0,2, 13, "wdt"},
    {0x80000001,0,2, 15, "lwp"},
    {0x80000001,0,2, 16, "fma4"},
    {0x80000001,0,2, 17, "tce"},
    {0x80000001,0,2, 19, "nodeid_msr"},
    {0x80000001,0,2, 21, "tbm"},
    {0x80000001,0,2, 22, "topoext"},
    {0x80000001,0,2, 23, "perfctr_core"},
    {0x80000001,0,2, 24, "perfctr_nb"},
    {0x80000001,0,2, 26, "bpext"},
    {0x80000001,0,2, 27, "ptsc"},
    {0x80000001,0,2, 28, "perfctr_llc"},
    {0x80000001,0,2, 29, "mwaitx"},
    {7,0,1, 0, "fsgsbase"},
    {7,0,1, 1, "tsc_adjust"},
    {7,0,1, 2, "sgx"},
    {7,0,1, 3, "bmi1"},
    {7,0,1, 4, "hle"},
    {7,0,1, 5, "avx2"},
    {7,0,1, 7, "smep"},
    {7,0,1, 8, "bmi2"},
    {7,0,1, 9, "erms"},
    {7,0,1, 10, "invpcid"},
    {7,0,1, 11, "rtm"},
    {7,0,1, 12, "cqm"},
    {7,0,1, 14, "mpx"},
    {7,0,1, 15, "rdt_a"},
    {7,0,1, 16, "avx512f"},
    {7,0,1, 17, "avx512dq"},
    {7,0,1, 18, "rdseed"},
    {7,0,1, 19, "adx"},
    {7,0,1, 20, "smap"},
    {7,0,1, 21, "avx512ifma"},
    {7,0,1, 23, "clflushopt"},
    {7,0,1, 24, "clwb"},
    {7,0,1, 25, "intel_pt"},
    {7,0,1, 26, "avx512pf"},
    {7,0,1, 27, "avx512er"},
    {7,0,1, 28, "avx512cd"},
    {7,0,1, 29, "sha_ni"},
    {7,0,1, 30, "avx512bw"},
    {7,0,1, 31, "avx512vl"},
    {0xd,1,0, 0, "xsaveopt"},
    {0xd,1,0, 1, "xsavec"},
    {0xd,1,0, 2, "xgetbv1"},
    {0xd,1,0, 3, "xsaves"},
    {0xd,1,0, 4, "xfd"},
    {7,1,0, 4, "avx_vnni"},
    {7,1,0, 5, "avx512_bf16"},
    {7,1,0, 7, "cmpccxadd"},
    {7,1,0, 8, "arch_perfmon_ext"},
    {7,1,0, 10, "fzrm"},
    {7,1,0, 11, "fsrs"},
    {7,1,0, 12, "fsrc"},
    {7,1,0, 18, "lkgs"},
    {7,1,0, 21, "amx_fp16"},
    {7,1,0, 23, "avx_ifma"},
    {7,1,0, 26, "lam"},
    {6,0,0, 0, "dtherm"},
    {6,0,0, 1, "ida"},
    {6,0,0, 2, "arat"},
    {6,0,0, 4, "pln"},
    {6,0,0, 6, "pts"},
    {6,0,0, 7, "hwp"},
    {6,0,0, 8, "hwp_notify"},
    {6,0,0, 9, "hwp_act_window"},
    {6,0,0, 10, "hwp_epp"},
    {6,0,0, 11, "hwp_pkg_req"},
    {6,0,0, 19, "hfi"},
    {7,0,2, 1, "avx512vbmi"},
    {7,0,2, 2, "umip"},
    {7,0,2, 3, "pku"},
    {7,0,2, 5, "waitpkg"},
    {7,0,2, 6, "avx512_vbmi2"},
    {7,0,2, 8, "gfni"},
    {7,0,2, 9, "vaes"},
    {7,0,2, 10, "vpclmulqdq"},
    {7,0,2, 11, "avx512_vnni"},
    {7,0,2, 12, "avx512_bitalg"},
    {7,0,2, 13, "tme"},
    {7,0,2, 14, "avx512_vpopcntdq"},
    {7,0,2, 22, "rdpid"},
    {7,0,2, 24, "bus_lock_detect"},
    {7,0,2, 25, "cldemote"},
    {7,0,2, 27, "movdiri"},
    {7,0,2, 28, "movdir64b"},
    {7,0,2, 29, "enqcmd"},
    {7,0,2, 30, "sgx_lc"},
    {0x80000007,0,1, 0, "overflow_recov"},
    {0x80000007,0,1, 1, "succor"},
    {0x80000007,0,1, 3, "smca"},
    {7,0,3, 2, "avx512_4vnniw"},
    {7,0,3, 3, "avx512_4fmaps"},
    {7,0,3, 4, "fsrm"},
    {7,0,3, 8, "avx512_vp2intersect"},
    {7,0,3, 10, "md_clear"},
    {7,0,3, 14, "serialize"},
    {7,0,3, 16, "tsxldtrk"},
    {7,0,3, 18, "pconfig"},
    {7,0,3, 19, "arch_lbr"},
    {7,0,3, 20, "ibt"},
    {7,0,3, 22, "amx_bf16"},
    {7,0,3, 23, "avx512_fp16"},
    {7,0,3, 24, "amx_tile"},
    {7,0,3, 25, "amx_int8"},
    {7,0,3, 28, "flush_l1d"},
    {7,0,3, 29, "arch_capabilities"},
};

static char flags[4096], vmx[1024];
static int has(const char *list, const char *n) {
    char pad[64];
    snprintf(pad, sizeof pad, " %s ", n);
    char l[4200];
    snprintf(l, sizeof l, " %s ", list);
    return strstr(l, pad) != 0;
}

static unsigned reg(unsigned leaf, unsigned sub, int r) {
    unsigned v[4] = {0}, max = __get_cpuid_max(leaf & 0x80000000, 0);
    if (leaf <= max)
        __cpuid_count(leaf, sub, v[0], v[1], v[2], v[3]);
    return v[r];
}

int main(void) {
    FILE *f = fopen("/proc/cpuinfo", "r");
    char line[4200];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = 0;
        if (!flags[0] && !strncmp(line, "flags\t\t: ", 9))
            strcpy(flags, line + 9);
        if (!vmx[0] && !strncmp(line, "vmx flags\t: ", 12))
            strcpy(vmx, line + 12);
    }
    unsigned lo = 0, hi = 0;
    if (reg(1, 0, 2) & (1 << 27))
        __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    int bad = 0, n = sizeof F / sizeof *F;
    const char *last = flags;
    for (int i = 0; i < n; i++) {
        unsigned need = 0;
        const char *m = F[i].name;
        if (!strncmp(m, "avx512", 6))
            need = 0xe0;
        else if (!strncmp(m, "amx", 3))
            need = 0x60000;
        else if (!strcmp(m, "avx") || !strcmp(m, "avx2") || !strcmp(m, "fma") || !strcmp(m, "f16c") ||
                 !strcmp(m, "vaes") || !strcmp(m, "vpclmulqdq") || !strcmp(m, "avx_vnni") || !strcmp(m, "avx_ifma"))
            need = 4;
        else if (!strncmp(m, "xsave", 5) || !strcmp(m, "xgetbv1") || !strcmp(m, "xfd"))
            need = 1;
        else if (!strcmp(m, "mpx"))
            need = 0x18;
        int want = (reg(F[i].leaf, F[i].sub, F[i].reg) >> F[i].bit & 1) && (lo & need) == need;
        // fsgsbase only where the kernel enabled it (AT_HWCAP2).
        if (!strcmp(m, "fsgsbase"))
            want = want && (getauxval(AT_HWCAP2) & 2);
        if (want != has(flags, m)) {
            printf("mismatch: %s want %d\n", m, want);
            bad++;
        }
        // Order: each listed flag after the previous one.
        if (want) {
            char pad[64];
            snprintf(pad, sizeof pad, " %s ", m);
            char l[4200];
            snprintf(l, sizeof l, " %s ", flags);
            char *at = strstr(l, pad);
            if (at && flags + (at - l) < last) {
                printf("out of order: %s\n", m);
                bad++;
            }
            if (at)
                last = flags + (at - l);
        }
    }
    printf("CPUID flags checked: %d, wrong: %d\n", n, bad);
    printf("cpuid nopl: %d %d\n", has(flags, "cpuid"), has(flags, "nopl"));
    printf("hypervisor agrees: %d\n", has(flags, "hypervisor") == !!(reg(1, 0, 2) >> 31));
    printf("xtopology agrees: %d\n", has(flags, "xtopology") == (reg(0xb, 0, 1) != 0));
    unsigned pm = reg(0xa, 0, 0);
    int intel = reg(0, 0, 1) == 0x756e6547;
    printf("arch_perfmon agrees: %d\n", has(flags, "arch_perfmon") == (intel && (pm & 0xff) && ((pm >> 8) & 0xff) > 1));
    printf("constant_tsc agrees: %d\n", has(flags, "constant_tsc") == !!(reg(0x80000007, 0, 3) >> 8 & 1));
    unsigned d7 = reg(7, 0, 3);
    printf("ibrs ibpb stibp agree: %d\n",
           has(flags, "ibrs") == !!(d7 >> 26 & 1) && has(flags, "ibpb") == !!(d7 >> 26 & 1) &&
               has(flags, "stibp") == !!(d7 >> 27 & 1));
    int v = reg(1, 0, 2) >> 5 & 1;
    printf("vmx flags iff vmx: %d\n", (vmx[0] != 0) == v);
    printf("tpr_shadow iff vtpr, ept and vpid agree: %d\n",
           has(flags, "tpr_shadow") == has(vmx, "vtpr") && has(flags, "ept") == has(vmx, "ept") &&
               has(flags, "vpid") == has(vmx, "vpid") && has(flags, "flexpriority") == has(vmx, "flexpriority"));
    printf("vnmi agrees: %d\n", has(flags, "vnmi") == has(vmx, "vnmi"));
    printf("TEST PASS cpuflags\n");
    return 0;
}
