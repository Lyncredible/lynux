// Crafted programs: what an exec of each says, or how it ends.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define V 0x10000000ul
typedef unsigned long ul;
static struct file { Elf64_Ehdr h; Elf64_Phdr p[4]; char interp[32]; unsigned char code[16]; char pad[8192]; } x;
static char ld[8192];
static void base(void) {
    memset(&x, 0, sizeof x); memcpy(x.h.e_ident, ELFMAG, 4), x.h.e_ident[4] = 2, x.h.e_ident[5] = 1, x.h.e_ident[6] = 1, x.h.e_type = ET_EXEC, x.h.e_machine = EM_X86_64, x.h.e_version = 1;
    x.h.e_entry = V + (ul)((char *)x.code - (char *)&x), x.h.e_phoff = sizeof x.h, x.h.e_ehsize = sizeof x.h, x.h.e_phentsize = sizeof x.p[0], x.h.e_phnum = 1;
    x.p[0] = (Elf64_Phdr){PT_LOAD, 5, 0, V, V, 4096, 4096, 4096}; memcpy(x.code, "\xbf\x07\0\0\0\xb8\x3c\0\0\0\x0f\x05", 12);
}
static void run(const char *what) {
    printf("  %s: ", what), fflush(stdout); int f = open("/tmp/x", O_CREAT | O_TRUNC | O_WRONLY, 0755), st; write(f, &x, sizeof x), close(f);
    int k = fork(); if (!k) { execl("/tmp/x", "x", NULL); printf("%s ", strerrorname_np(errno)), fflush(stdout), _exit(99); }
    waitpid(k, &st, 0); if (WIFSIGNALED(st)) printf("signal %d\n", WTERMSIG(st)); else if (WEXITSTATUS(st) == 99) puts(""); else printf("exit %d\n", WEXITSTATUS(st));
    base();
}
#define T(what, ...) do { __VA_ARGS__; run(what); } while (0)
#define SEG(t, fl, off, va, fs, ms, al) (x.h.e_phnum = 2, x.p[1] = (Elf64_Phdr){t, fl, off, va, va, fs, ms, al})
#define INT(n) (strcpy(x.interp, "/tmp/ld"), x.h.e_phnum = 2, x.p[1] = x.p[0], x.p[0] = (Elf64_Phdr){PT_INTERP, 4, (char *)x.interp - (char *)&x, 0, 0, n, n, 1})
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/proc", 0755), mount("p", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0); base();
    // The interpreter: exits with 8, wherever it is.
    x.h.e_type = ET_DYN, x.h.e_entry -= V, x.p[0].p_vaddr = 0, x.code[1] = 8; int f = open("/tmp/ld", O_CREAT | O_WRONLY, 0755); write(f, &x, sizeof x), close(f); base();
    puts("case: whole"); run("as it is"); T("position independent", x.h.e_type = ET_DYN, x.h.e_entry -= V, x.p[0].p_vaddr = 0);
    puts("case: size of the interpreter's name"); T("8", INT(8)); T("7, no zero", INT(7)); T("0", INT(0)); T("1", INT(1)); T("32", INT(32)); T("4096", INT(4096)); T("4097", INT(4097)); T("2^31", INT(1ul << 31)); T("2^40", INT(1ul << 40)); T("2^62", INT(1ul << 62)); T("2^63", INT(1ul << 63)); T("-1", INT(-1ul));
    T("past the end", INT(8), x.p[0].p_offset = 1 << 20); T("far past the end", INT(8), x.p[0].p_offset = -8ul); T("none there", INT(8), strcpy(x.interp, "/tmp/no"));
    puts("case: a second segment, of zeros"); T("above", SEG(PT_LOAD, 6, 0, V + 65536, 0, 4096, 4096)); T("odd", SEG(PT_LOAD, 6, 0, V + 65537, 0, 1, 4096)); T("read-only, odd", SEG(PT_LOAD, 4, 0, V + 65537, 0, 1, 4096)); T("top page", SEG(PT_LOAD, 6, 0, -4096ul, 0, 4096, 4096)); T("top page, odd", SEG(PT_LOAD, 4, 0, -4095ul, 0, 1, 4096)); T("top page, writable, odd", SEG(PT_LOAD, 6, 0, -4095ul, 0, 1, 4096)); T("top page, empty", SEG(PT_LOAD, 6, 0, -4096ul, 0, 0, 4096)); T("kernel's half", SEG(PT_LOAD, 6, 0, 0xffff800000000000, 0, 4096, 4096)); T("kernel's half, odd", SEG(PT_LOAD, 4, 0, 0xffff800000000001, 0, 1, 4096)); T("kernel's half, empty", SEG(PT_LOAD, 6, 0, 0xffff800000000000, 0, 0, 4096)); T("at 2^47", SEG(PT_LOAD, 6, 0, 1ul << 47, 0, 4096, 4096)); T("last page", SEG(PT_LOAD, 6, 0, (1ul << 47) - 4096, 0, 4096, 4096)); T("the one before", SEG(PT_LOAD, 6, 0, (1ul << 47) - 8192, 0, 4096, 4096)); T("size 2^47", SEG(PT_LOAD, 6, 0, V + 65536, 0, 1ul << 47, 4096)); T("size 2^63", SEG(PT_LOAD, 6, 0, V + 65536, 0, 1ul << 63, 4096)); T("size -1", SEG(PT_LOAD, 6, 0, V + 65536, 0, -1ul, 4096)); T("size wraps", SEG(PT_LOAD, 6, 0, V + 65536, 0, -V, 4096)); T("at 0", SEG(PT_LOAD, 6, 0, 0, 0, 4096, 4096));
    puts("case: a second segment, of the file"); T("above", SEG(PT_LOAD, 6, 0, V + 65536, 4096, 4096, 4096)); T("with zeros", SEG(PT_LOAD, 6, 0, V + 65536, 100, 9000, 4096)); T("with zeros, read-only", SEG(PT_LOAD, 4, 0, V + 65536, 100, 9000, 4096)); T("with zeros, no access", SEG(PT_LOAD, 0, 0, V + 65536, 100, 200, 4096)); T("more in the file", SEG(PT_LOAD, 6, 0, V + 65536, 4096, 100, 4096)); T("empty in memory", SEG(PT_LOAD, 6, 0, V + 65536, 4096, 0, 4096)); T("top page", SEG(PT_LOAD, 6, 0, -4096ul, 4096, 4096, 4096)); T("kernel's half", SEG(PT_LOAD, 6, 0, 0xffff800000000000, 4096, 4096, 4096)); T("size -1", SEG(PT_LOAD, 6, 0, V + 65536, -1ul, -1ul, 4096)); T("size 2^62", SEG(PT_LOAD, 6, 0, V + 65536, 1ul << 62, 1ul << 62, 4096)); T("place and offset differ", SEG(PT_LOAD, 6, 100, V + 65536, 4096, 4096, 4096)); T("past the end", SEG(PT_LOAD, 6, 1 << 20, V + 65536, 4096, 4096, 4096)); T("past the end, with zeros", SEG(PT_LOAD, 6, 1 << 20, V + 65536, 100, 200, 4096)); T("offset wraps", SEG(PT_LOAD, 6, -4096ul, V + 65536, 8192, 8192, 4096)); T("offset 2^62", SEG(PT_LOAD, 6, 1ul << 62, V + 65536, 4096, 4096, 4096)); T("over the first", SEG(PT_LOAD, 5, 0, V, 4096, 4096, 4096)); T("over the first, zeros", SEG(PT_LOAD, 6, 0, V, 0, 4096, 4096)); T("below the first", SEG(PT_LOAD, 6, 0, V - 65536, 4096, 4096, 4096));
    puts("case: alignment"); T("3", x.p[0].p_align = 3); T("0", x.p[0].p_align = 0); T("2^63", x.p[0].p_align = 1ul << 63); T("2^63, position independent", x.h.e_type = ET_DYN, x.h.e_entry -= V, x.p[0].p_vaddr = 0, x.p[0].p_align = 1ul << 63); T("2^30, position independent", x.h.e_type = ET_DYN, x.h.e_entry -= V, x.p[0].p_vaddr = 0, x.p[0].p_align = 1ul << 30);
    puts("case: position independent"); 
#define PIE (x.h.e_type = ET_DYN, x.h.e_entry -= V, x.p[0].p_vaddr = 0)
    T("second far above", PIE, SEG(PT_LOAD, 6, 0, 1ul << 46, 0, 4096, 4096)); T("second at 2^47", PIE, SEG(PT_LOAD, 6, 0, 1ul << 47, 0, 4096, 4096)); T("second at the top", PIE, SEG(PT_LOAD, 6, 0, -4096ul, 0, 4096, 4096)); T("second at the top, odd", PIE, SEG(PT_LOAD, 4, 0, -4095ul, 0, 1, 4096)); T("first at 2^46", PIE, x.p[0].p_vaddr = 1ul << 46, x.h.e_entry += 1ul << 46); T("first at the top", PIE, x.p[0].p_vaddr = -4096ul, x.h.e_entry -= 4096); T("with an interpreter, far", PIE, INT(8), x.p[1].p_vaddr = 1ul << 46); T("with an interpreter, at the top", PIE, INT(8), x.p[1].p_vaddr = -4096ul);
    puts("case: entry"); T("0", x.h.e_entry = 0); T("not mapped", x.h.e_entry = V + 65536); T("last byte", x.h.e_entry = (1ul << 47) - 1); T("last page", x.h.e_entry = (1ul << 47) - 4096); T("2^47", x.h.e_entry = 1ul << 47); T("2^63", x.h.e_entry = 1ul << 63); T("kernel's half", x.h.e_entry = 0xffff800000000000); T("-1", x.h.e_entry = -1ul); T("2^63, with an interpreter", INT(8), x.h.e_entry = 1ul << 63);
    puts("case: headers"); T("none", x.h.e_phnum = 0); T("too many", x.h.e_phnum = 65535); T("1000", x.h.e_phnum = 1000); T("offset -56", x.h.e_phoff = -56ul); T("offset 2^63", x.h.e_phoff = 1ul << 63); T("offset past the end", x.h.e_phoff = 1 << 20); T("odd size", x.h.e_phentsize = 57); T("no segment", x.p[0].p_type = PT_NOTE); T("the first empty", x.p[0].p_filesz = x.p[0].p_memsz = 0); T("the first unreadable", x.p[0].p_flags = 0); T("two interpreters", INT(8), x.h.e_phnum = 3, x.p[2] = x.p[1], x.p[1] = x.p[0]); T("headers' place at the top", SEG(PT_PHDR, 4, 64, -8ul, 56, 56, 8)); T("stack of -1", SEG(PT_GNU_STACK, 7, 0, 0, 0, -1ul, 16)); T("type", x.h.e_type = 4); T("machine", x.h.e_machine = 3); T("class", x.h.e_ident[4] = 1); T("version", x.h.e_version = 9);
    puts("case: the interpreter"); 
#define LD(what, ...) do { struct file s; PIE; x.code[1] = 8; __VA_ARGS__; f = open("/tmp/ld", O_TRUNC | O_WRONLY); write(f, &x, sizeof x), close(f); base(); INT(8); run(what); } while (0)
    LD("as it is", 0); LD("entry 2^63", x.h.e_entry = 1ul << 63); LD("entry past its end", x.h.e_entry = 1 << 20); LD("second at the top", SEG(PT_LOAD, 4, 0, -4095ul, 0, 1, 4096)); LD("second of 2^63", SEG(PT_LOAD, 4, 0, 65536, 0, 1ul << 63, 4096)); LD("second at 2^47", SEG(PT_LOAD, 6, 0, 1ul << 47, 0, 4096, 4096)); LD("second at 2^46", SEG(PT_LOAD, 6, 0, 1ul << 46, 0, 4096, 4096)); LD("more in the file", SEG(PT_LOAD, 6, 0, 65536, 4096, 100, 4096)); LD("no segment", x.p[0].p_type = PT_NOTE); LD("no headers", x.h.e_phnum = 0); LD("not a program", x.h.e_ident[0] = 0); LD("fixed place", x.h.e_type = ET_EXEC, x.p[0].p_vaddr = 0x30000000, x.h.e_entry += 0x30000000); LD("fixed, over the program", x.h.e_type = ET_EXEC, x.p[0].p_vaddr = V, x.h.e_entry += V); LD("type", x.h.e_type = 4); LD("has one too", INT(8));
    puts("TEST PASS badelf"); return 0;
}
