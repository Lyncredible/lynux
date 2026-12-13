// x86-64 [vdso] (AT_SYSINFO_EHDR): ELF structure, /proc/self/maps entry,
// DT_SONAME "linux-vdso.so.1", symbol resolution and direct vDSO calls.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)

static void *find_vdso_sym(uintptr_t base, const char *want) {
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
    CHECK(memcmp(eh->e_ident, ELFMAG, SELFMAG) == 0);
    CHECK(eh->e_type == ET_DYN && eh->e_machine == EM_X86_64);
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(base + eh->e_phoff);
    const Elf64_Dyn *dyn = NULL;
    uintptr_t load_vaddr = 0;
    int have_load = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && !have_load) {
            load_vaddr = ph[i].p_vaddr;
            have_load = 1;
        }
        if (ph[i].p_type == PT_DYNAMIC)
            dyn = (const Elf64_Dyn *)(base + ph[i].p_offset);
    }
    CHECK(have_load && dyn);
    uintptr_t bias = base - load_vaddr;
    const char *strtab = NULL;
    const Elf64_Sym *symtab = NULL;
    const uint32_t *hash = NULL;
    uint64_t soname_off = 0;
    int has_soname = 0;
    for (const Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
        if (d->d_tag == DT_STRTAB)
            strtab = (const char *)(bias + d->d_un.d_ptr);
        else if (d->d_tag == DT_SYMTAB)
            symtab = (const Elf64_Sym *)(bias + d->d_un.d_ptr);
        else if (d->d_tag == DT_HASH)
            hash = (const uint32_t *)(bias + d->d_un.d_ptr);
        else if (d->d_tag == DT_SONAME) {
            soname_off = d->d_un.d_val;
            has_soname = 1;
        }
    }
    CHECK(strtab && symtab && hash && has_soname);
    CHECK(strcmp(strtab + soname_off, "linux-vdso.so.1") == 0);

    uint32_t nchain = hash[1];
    for (uint32_t i = 1; i < nchain; i++) {
        if (strcmp(strtab + symtab[i].st_name, want) == 0)
            return (void *)(bias + symtab[i].st_value);
    }
    return NULL;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);

    unsigned long ehdr = getauxval(AT_SYSINFO_EHDR);
    CHECK(ehdr != 0 && (ehdr & 4095) == 0);

    // /proc/self/maps lists the [vdso] mapping at AT_SYSINFO_EHDR as r-xp 00:00 0.
    char maps[65536] = {0};
    int fd = open("/proc/self/maps", O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n = read(fd, maps, sizeof maps - 1);
    CHECK(n > 0);
    close(fd);
    char prefix[64];
    snprintf(prefix, sizeof prefix, "%08lx-", ehdr);
    char *line = strstr(maps, prefix);
    CHECK(line);
    char *eol = strchr(line, '\n');
    CHECK(eol);
    *eol = 0;
    CHECK(strstr(line, " r-xp 00000000 00:00 0 ") != NULL);
    CHECK(strstr(line, " [vdso]") != NULL);
    puts("maps ok");

    // Resolve and invoke standard Linux x86-64 vDSO symbols.
    int (*v_clock_gettime)(clockid_t, struct timespec *) = find_vdso_sym(ehdr, "__vdso_clock_gettime");
    int (*v_gettimeofday)(struct timeval *, void *) = find_vdso_sym(ehdr, "__vdso_gettimeofday");
    time_t (*v_time)(time_t *) = find_vdso_sym(ehdr, "__vdso_time");
    int (*v_getcpu)(unsigned *, unsigned *, void *) = find_vdso_sym(ehdr, "__vdso_getcpu");
    CHECK(v_clock_gettime && v_gettimeofday && v_time && v_getcpu);

    struct timespec ts1 = {0}, ts2 = {0};
    CHECK(v_clock_gettime(CLOCK_MONOTONIC, &ts1) == 0);
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts2) == 0);
    CHECK(ts2.tv_sec > ts1.tv_sec || (ts2.tv_sec == ts1.tv_sec && ts2.tv_nsec >= ts1.tv_nsec));
    CHECK(v_clock_gettime(999, &ts1) == -EINVAL);

    struct timeval tv = {0};
    CHECK(v_gettimeofday(&tv, NULL) == 0 && tv.tv_sec > 0);

    time_t t1 = 0, t2 = v_time(&t1);
    CHECK(t2 > 0 && t1 == t2);

    unsigned cpu = 999, node = 999;
    CHECK(v_getcpu(&cpu, &node, NULL) == 0 && cpu < 256 && node == 0);
    puts("calls ok");

    puts("TEST PASS vdso");
    return 0;
}
