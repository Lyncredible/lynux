// Where a hint for mmap leads.
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(void) { static const unsigned long h[] = {1, 4095, 4096, 65535, 65536, 0x20001, 0x20fff, 0x7ffffffff000, 0xfffffffffffff001, 0xffffffffffffffff}; for (int f = 0; f < 2; f++) for (int i = 0; i < 10; i++) { long r = syscall(SYS_mmap, h[i], 4096, 1, MAP_PRIVATE | MAP_ANONYMOUS | (f ? MAP_32BIT : 0), -1, 0); printf("  %s%lx: ", f ? "low, " : "", h[i]); if (r < 0 && r > -4096) puts("error"); else if (r < 0x100000) printf("%lx\n", r); else puts("elsewhere"); munmap((void *)r, 4096); } puts("TEST PASS hints"); return 0; }
