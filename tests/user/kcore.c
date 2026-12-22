// /proc/kcore: the kernel's memory as an ELF core file. Layout checks
// common to Linux and Lynux, and a page this process wrote read back
// through its physical address.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

static char notes[65536];
static Elf64_Phdr ph[256];

// _stext from /proc/kallsyms, or 0.
static uint64_t stext(void) {
    FILE *f = fopen("/proc/kallsyms", "r");
    char l[512], n[256], t;
    unsigned long long a;
    while (f && fgets(l, sizeof l, f))
        if (sscanf(l, "%llx %c %255s", &a, &t, n) == 3 && !strcmp(n, "_stext")) {
            fclose(f);
            return a;
        }
    if (f)
        fclose(f);
    return 0;
}

int main(void) {
    struct stat st;
    stat("/proc/kcore", &st);
    printf("mode %o, size over 2^46 %d\n", st.st_mode, st.st_size > (1ll << 46));
    int fd = open("/proc/kcore", O_RDONLY);
    if (fd < 0) {
        printf("open: errno %d\n", errno);
        return 1;
    }
    Elf64_Ehdr e;
    if (pread(fd, &e, sizeof e, 0) != sizeof e) {
        printf("header: errno %d\n", errno);
        return 1;
    }
    printf("ident %d class %d data %d version %d osabi %d type %d machine %d entry %llx phoff %llu shoff %llu "
           "ehsize %d phentsize %d shnum %d\n",
           !memcmp(e.e_ident, ELFMAG, 4), e.e_ident[EI_CLASS], e.e_ident[EI_DATA], e.e_ident[EI_VERSION],
           e.e_ident[EI_OSABI], e.e_type, e.e_machine, (unsigned long long)e.e_entry, (unsigned long long)e.e_phoff,
           (unsigned long long)e.e_shoff, e.e_ehsize, e.e_phentsize, e.e_shnum);
    if (e.e_phnum < 2 || e.e_phnum > 256 ||
        pread(fd, ph, e.e_phnum * sizeof *ph, e.e_phoff) != (ssize_t)(e.e_phnum * sizeof *ph)) {
        printf("program headers: %d\n", e.e_phnum);
        return 1;
    }
    printf("first PT_NOTE %d, memsz 0 %d\n", ph[0].p_type == PT_NOTE, ph[0].p_memsz == 0);

    // Notes: names and types in order, PRPSINFO's file name, VMCOREINFO.
    int len = ph[0].p_filesz < sizeof notes ? ph[0].p_filesz : sizeof notes;
    if (pread(fd, notes, len, ph[0].p_offset) != len) {
        printf("notes: errno %d\n", errno);
        return 1;
    }
    struct utsname u;
    uname(&u);
    unsigned long long s = stext();
    for (int o = 0; o + 12 <= len;) {
        Elf64_Nhdr *h = (void *)(notes + o);
        char *name = notes + o + 12, *d = name + ((h->n_namesz + 3) & ~3);
        printf("note %.*s %u", h->n_namesz ? h->n_namesz - 1 : 0, name, h->n_type);
        if (h->n_type == NT_PRSTATUS && !strcmp(name, "CORE"))
            printf(" size %u", h->n_descsz);
        if (h->n_type == NT_PRPSINFO && !strcmp(name, "CORE"))
            printf(" size %u fname %.16s", h->n_descsz, d + 40);
        if (!strcmp(name, "VMCOREINFO")) {
            char want[128], st[64];
            snprintf(want, sizeof want, "OSRELEASE=%s\n", u.release);
            snprintf(st, sizeof st, "SYMBOL(_stext)=%llx\n", s);
            printf(" release %d pagesize %d _stext %d", !strncmp(d, want, strlen(want)),
                   memmem(d, h->n_descsz, "PAGESIZE=4096\n", 14) != 0, memmem(d, h->n_descsz, st, strlen(st)) != 0);
        }
        printf("\n");
        o += 12 + ((h->n_namesz + 3) & ~3) + ((h->n_descsz + 3) & ~3);
    }

    // Loads: RWX, page aligned, offset = address - 0xffff800000000000 + a
    // common data offset past the headers; one covers _stext.
    long long delta = 0;
    int loads = 0, same = 1, flags = 1, text = -1;
    for (int i = 1; i < e.e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD)
            continue;
        long long d = ph[i].p_offset - (ph[i].p_vaddr - 0xffff800000000000ull);
        if (!loads)
            delta = d;
        same &= d == delta;
        flags &= ph[i].p_flags == 7 && ph[i].p_align == 4096 && ph[i].p_filesz == ph[i].p_memsz;
        if (ph[i].p_vaddr <= s && s < ph[i].p_vaddr + ph[i].p_memsz)
            text = i;
        loads++;
    }
    printf("loads %d, offsets consistent %d, data offset page aligned and past notes %d, flags %d\n", loads > 1,
           same, delta % 4096 == 0 && (uint64_t)delta >= ph[0].p_offset + ph[0].p_filesz, flags);
    unsigned char a[64], b[64], z[64] = {0};
    if (text > 0) {
        uint64_t o = ph[text].p_offset + (s - ph[text].p_vaddr);
        int r = pread(fd, a, 64, o) == 64 && pread(fd, b, 64, o) == 64;
        printf("_stext readable %d, stable %d, nonzero %d\n", r, !memcmp(a, b, 64), memcmp(a, z, 64) != 0);
    } else {
        printf("_stext in no load\n");
    }

    // A page of ours, through its physical address.
    char *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < 4096; i++)
        m[i] = (char)(i * 7 + 3);
    int pm = open("/proc/self/pagemap", O_RDONLY);
    uint64_t pe = 0;
    if (pread(pm, &pe, 8, (uintptr_t)m / 4096 * 8) != 8)
        printf("pagemap: errno %d\n", errno);
    close(pm);
    uint64_t phys = (pe & ((1ull << 55) - 1)) * 4096;
    int found = 0;
    for (int i = 1; i < e.e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_paddr == ~0ull || phys < ph[i].p_paddr ||
            phys >= ph[i].p_paddr + ph[i].p_memsz)
            continue;
        char got[4096];
        found = pread(fd, got, 4096, ph[i].p_offset + (phys - ph[i].p_paddr)) == 4096 && !memcmp(got, m, 4096);
        break;
    }
    printf("own page read back %d\n", found);
    printf("SEEK_END is size %d\n", lseek(fd, 0, SEEK_END) == st.st_size);
    close(fd);

    // Without CAP_SYS_RAWIO, then as nobody.
    struct __user_cap_header_struct hd = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct cd[2];
    syscall(SYS_capget, &hd, cd);
    cd[0].effective &= ~(1u << CAP_SYS_RAWIO);
    syscall(SYS_capset, &hd, cd);
    fd = open("/proc/kcore", O_RDONLY);
    printf("without CAP_SYS_RAWIO: %d errno %d\n", fd, fd < 0 ? errno : 0);
    if (setresuid(65534, 65534, 65534)) {
        printf("setresuid: errno %d\n", errno);
        return 1;
    }
    fd = open("/proc/kcore", O_RDONLY);
    printf("nobody: %d errno %d\n", fd, fd < 0 ? errno : 0);
    printf("TEST PASS kcore\n");
    return 0;
}
