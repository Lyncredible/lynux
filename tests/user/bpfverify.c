// bpf(2) programs: socket-filter loading, verification and execution, as on Linux.
// bpf(2) programs: socket-filter loading and verification (errnos), and
// what programs compute under BPF_PROG_TEST_RUN and SO_ATTACH_BPF.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define I(c, d, s, o, i) ((struct bpf_insn){.code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i)})
#define MOV64_IMM(d, i) I(BPF_ALU64 | BPF_MOV | BPF_K, d, 0, 0, i)
#define MOV64_REG(d, s) I(BPF_ALU64 | BPF_MOV | BPF_X, d, s, 0, 0)
#define MOV32_IMM(d, i) I(BPF_ALU | BPF_MOV | BPF_K, d, 0, 0, i)
#define ALU64_IMM(op, d, i) I(BPF_ALU64 | (op) | BPF_K, d, 0, 0, i)
#define ALU64_REG(op, d, s) I(BPF_ALU64 | (op) | BPF_X, d, s, 0, 0)
#define ALU32_IMM(op, d, i) I(BPF_ALU | (op) | BPF_K, d, 0, 0, i)
#define ALU32_REG(op, d, s) I(BPF_ALU | (op) | BPF_X, d, s, 0, 0)
#define LD_IMM64(d, v) I(BPF_LD | BPF_DW | BPF_IMM, d, 0, 0, (unsigned)(v)), I(0, 0, 0, 0, (unsigned long long)(v) >> 32)
#define LD_MAP_FD(d, fd) I(BPF_LD | BPF_DW | BPF_IMM, d, BPF_PSEUDO_MAP_FD, 0, fd), I(0, 0, 0, 0, 0)
#define LDX(sz, d, s, o) I(BPF_LDX | BPF_MEM | (sz), d, s, o, 0)
#define STX(sz, d, s, o) I(BPF_STX | BPF_MEM | (sz), d, s, o, 0)
#define ST(sz, d, o, i) I(BPF_ST | BPF_MEM | (sz), d, 0, o, i)
#define JMP_IMM(op, d, i, o) I(BPF_JMP | (op) | BPF_K, d, 0, o, i)
#define JMP_REG(op, d, s, o) I(BPF_JMP | (op) | BPF_X, d, s, o, 0)
#define JA(o) I(BPF_JMP | BPF_JA, 0, 0, o, 0)
#define CALL(f) I(BPF_JMP | BPF_CALL, 0, 0, 0, f)
#define EXIT I(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
#define LD_ABS(sz, i) I(BPF_LD | BPF_ABS | (sz), 0, 0, 0, i)
#define LD_IND(sz, s, i) I(BPF_LD | BPF_IND | (sz), 0, s, 0, i)

static long bpf(int cmd, union bpf_attr *a) { return syscall(SYS_bpf, cmd, a, sizeof *a); }
static char log_buf[65536];
static int load_t(int type, struct bpf_insn *p, int n, const char *lic) {
    union bpf_attr a = {0};
    a.prog_type = type;
    a.insns = (unsigned long)p;
    a.insn_cnt = n;
    a.license = (unsigned long)lic;
    if (getenv("BPFLOG")) {
        a.log_buf = (unsigned long)log_buf;
        a.log_size = sizeof log_buf;
        a.log_level = 1;
    }
    strcpy(a.prog_name, "probe");
    log_buf[0] = 0;
    return bpf(BPF_PROG_LOAD, &a);
}
#define LOAD(p) load_t(BPF_PROG_TYPE_SOCKET_FILTER, p, sizeof(p) / sizeof(p[0]), "GPL")
static unsigned char pkt[64];
static void prep_pkt(void) {
    memset(pkt, 0, sizeof pkt);
    memset(pkt, 0xff, 6);
    memcpy(pkt + 6, "\x52\x54\x00\x12\x34\x56", 6);
    pkt[12] = 0x08;
    pkt[13] = 0x00;
    pkt[14] = 0x45;
    pkt[16] = 0;
    pkt[17] = 50;
    for (int i = 18; i < 64; i++)
        pkt[i] = i;
}
static long run(int fd, unsigned *ret, unsigned size) {
    union bpf_attr a = {0};
    a.test.prog_fd = fd;
    a.test.data_in = (unsigned long)pkt;
    a.test.data_size_in = size;
    a.test.repeat = 1;
    long r = bpf(BPF_PROG_TEST_RUN, &a);
    *ret = a.test.retval;
    return r;
}
static void check(const char *what, int fd) {
    if (fd < 0) {
        const char *e = strerrorname_np(errno);
        if (getenv("BPFLOG"))
            printf("%s: load %s | %s\n", what, e, log_buf);
        else
            printf("%s: load %s\n", what, e);
        return;
    }
    unsigned ret = 0;
    long r = run(fd, &ret, 64);
    if (r)
        printf("%s: loaded, run %s\n", what, strerrorname_np(errno));
    else
        printf("%s: retval %u (%#x)\n", what, ret, ret);
    close(fd);
}
#define T(name, ...)                                                                                                                   \
    do {                                                                                                                               \
        struct bpf_insn p_[] = {__VA_ARGS__};                                                                                          \
        check(name, LOAD(p_));                                                                                                         \
    } while (0)


int main(void) {
    printf("first\n");
    prep_pkt();
    union bpf_attr m = {0};
    m.map_type = BPF_MAP_TYPE_ARRAY;
    m.key_size = 4;
    m.value_size = 16;
    m.max_entries = 1;
    int am = bpf(BPF_MAP_CREATE, &m);
#define LOOKUP LD_MAP_FD(1, am), MOV64_REG(2, 10), ALU64_IMM(BPF_ADD, 2, -4), ST(BPF_W, 10, -4, 0), CALL(BPF_FUNC_map_lookup_elem)
    T("var off unbounded", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 5), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32), ALU64_REG(BPF_ADD, 6, 0),
      LDX(BPF_B, 0, 6, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("var off bounded", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 7), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32), JMP_IMM(BPF_JGT, 0, 15, 3),
      ALU64_REG(BPF_ADD, 6, 0), LDX(BPF_B, 0, 6, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("var off bound off by one", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 7), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32), JMP_IMM(BPF_JGT, 0, 16, 3),
      ALU64_REG(BPF_ADD, 6, 0), LDX(BPF_B, 0, 6, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("var off and mask", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 6), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32), ALU64_IMM(BPF_AND, 0, 7),
      ALU64_REG(BPF_ADD, 6, 0), LDX(BPF_DW, 0, 6, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("var off and mask too big", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 6), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32), ALU64_IMM(BPF_AND, 0, 15),
      ALU64_REG(BPF_ADD, 6, 0), LDX(BPF_DW, 0, 6, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("negative var off", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 6), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32), ALU64_IMM(BPF_AND, 0, 7),
      ALU64_REG(BPF_SUB, 6, 0), LDX(BPF_B, 0, 6, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("copy null check", LOOKUP, MOV64_REG(6, 0), JMP_IMM(BPF_JEQ, 0, 0, 2), LDX(BPF_DW, 0, 6, 8), EXIT, MOV64_IMM(0, 4), EXIT);
    T("null check wrong reg", LOOKUP, MOV64_REG(6, 0), MOV64_IMM(7, 1), JMP_IMM(BPF_JEQ, 7, 0, 2), LDX(BPF_DW, 0, 6, 8), EXIT, MOV64_IMM(0, 4), EXIT);
    T("spill fill ptr", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 4), STX(BPF_DW, 10, 0, -16), LDX(BPF_DW, 1, 10, -16), LDX(BPF_DW, 0, 1, 0), EXIT,
      MOV64_IMM(0, 0), EXIT);
    T("spill partial overwrite", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 5), STX(BPF_DW, 10, 0, -16), ST(BPF_B, 10, -16, 0), LDX(BPF_DW, 1, 10, -16),
      LDX(BPF_DW, 0, 1, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("unknown loop", CALL(BPF_FUNC_get_prandom_u32), ALU64_IMM(BPF_SUB, 0, 1), JMP_IMM(BPF_JNE, 0, 0, -2), EXIT);
    T("loop 1000", MOV64_IMM(0, 0), MOV64_IMM(1, 0), ALU64_IMM(BPF_ADD, 0, 2), ALU64_IMM(BPF_ADD, 1, 1), JMP_IMM(BPF_JLT, 1, 1000, -3), EXIT);
    T("loop no progress", MOV64_IMM(0, 0), MOV64_IMM(1, 5), ALU64_IMM(BPF_ADD, 0, 0), JMP_IMM(BPF_JNE, 1, 0, -2), EXIT);
    T("jmp32 bound", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 7), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32), I(BPF_JMP32 | BPF_JGT | BPF_K, 0, 0, 3, 15),
      ALU64_REG(BPF_ADD, 6, 0), LDX(BPF_B, 0, 6, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("signed bound only", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 7), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32), JMP_IMM(BPF_JSGT, 0, 15, 3),
      ALU64_REG(BPF_ADD, 6, 0), LDX(BPF_B, 0, 6, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("subprog stack ptr arg", ST(BPF_DW, 10, -8, 11), MOV64_REG(1, 10), ALU64_IMM(BPF_ADD, 1, -8), I(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_CALL, 0, 1), EXIT,
      LDX(BPF_DW, 0, 1, 0), EXIT);
    T("subprog returns its fp", I(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_CALL, 0, 2), LDX(BPF_DW, 0, 0, -8), EXIT, ST(BPF_DW, 10, -8, 1),
      MOV64_REG(0, 10), EXIT);
    T("subprog r6 kept", MOV64_IMM(6, 9), I(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_CALL, 0, 2), MOV64_REG(0, 6), EXIT, MOV64_IMM(6, 1), MOV64_IMM(0, 0),
      EXIT);
    T("subprog recursion", I(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_CALL, 0, -1), MOV64_IMM(0, 0), EXIT);
    T("ld_abs in subprog", MOV64_REG(6, 1), I(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_CALL, 0, 1), EXIT, LD_ABS(BPF_B, 0), EXIT);
    T("map value direct", I(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_VALUE, 0, am), I(0, 0, 0, 0, 4), ST(BPF_W, 1, 0, 77),
      LDX(BPF_W, 0, 1, 0), EXIT);
    T("map value direct oob", I(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_VALUE, 0, am), I(0, 0, 0, 0, 12), LDX(BPF_DW, 0, 1, 0), EXIT);
    T("map value direct bad off", I(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_VALUE, 0, am), I(0, 0, 0, 0, 16), MOV64_IMM(0, 0), EXIT);
    T("atomic on ctx", MOV64_IMM(2, 1), I(BPF_STX | BPF_ATOMIC | BPF_W, 1, 2, 48, BPF_ADD), MOV64_IMM(0, 0), EXIT);
    T("atomic bad op", ST(BPF_DW, 10, -8, 5), MOV64_IMM(1, 3), I(BPF_STX | BPF_ATOMIC | BPF_DW, 10, 1, -8, 0x20), MOV64_IMM(0, 0), EXIT);
    T("atomic byte", ST(BPF_DW, 10, -8, 5), MOV64_IMM(1, 3), I(BPF_STX | BPF_ATOMIC | BPF_B, 10, 1, -8, BPF_ADD), MOV64_IMM(0, 0), EXIT);
    T("store ptr to ctx cb", MOV64_REG(2, 10), STX(BPF_W, 1, 2, 48), MOV64_IMM(0, 0), EXIT);
    T("ld_imm64 last", MOV64_IMM(0, 0), I(BPF_LD | BPF_DW | BPF_IMM, 0, 0, 0, 0));
    T("ja into exit", JA(0), MOV64_IMM(0, 3), EXIT);
    T("alu reserved", I(BPF_ALU64 | BPF_ADD | BPF_K, 0, 1, 0, 0), EXIT);
    T("jmp reserved", MOV64_IMM(0, 0), I(BPF_JMP | BPF_JEQ | BPF_K, 0, 3, 0, 0), EXIT);
    T("exit reserved", MOV64_IMM(0, 0), I(BPF_JMP | BPF_EXIT, 1, 0, 0, 0));
    T("ldx reserved", I(BPF_LDX | BPF_MEM | BPF_DW, 0, 10, -8, 1), EXIT);
    T("helper key not ptr", LD_MAP_FD(1, am), MOV64_IMM(2, 0), CALL(BPF_FUNC_map_lookup_elem), MOV64_IMM(0, 0), EXIT);
    T("helper map not map", MOV64_IMM(1, 0), MOV64_REG(2, 10), ALU64_IMM(BPF_ADD, 2, -4), CALL(BPF_FUNC_map_lookup_elem), MOV64_IMM(0, 0), EXIT);
    T("helper key oob", LD_MAP_FD(1, am), MOV64_REG(2, 10), ALU64_IMM(BPF_ADD, 2, -2), CALL(BPF_FUNC_map_lookup_elem), MOV64_IMM(0, 0), EXIT);
    T("load_bytes size 0", MOV64_IMM(2, 0), MOV64_REG(3, 10), ALU64_IMM(BPF_ADD, 3, -8), MOV64_IMM(4, 0), CALL(BPF_FUNC_skb_load_bytes), EXIT);
    T("load_bytes size unknown", MOV64_REG(6, 1), CALL(BPF_FUNC_get_prandom_u32), MOV64_REG(4, 0), MOV64_REG(1, 6), MOV64_IMM(2, 0),
      MOV64_REG(3, 10), ALU64_IMM(BPF_ADD, 3, -8), CALL(BPF_FUNC_skb_load_bytes), EXIT);
    T("load_bytes into map value", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 7), MOV64_REG(3, 0), MOV64_REG(1, 6), MOV64_IMM(2, 0), MOV64_IMM(4, 16),
      MOV64_REG(6, 3), MOV64_IMM(0, 0), EXIT, MOV64_IMM(0, 1), EXIT);
    T("queue lookup", LD_MAP_FD(1, am), MOV64_REG(2, 10), ALU64_IMM(BPF_ADD, 2, -16), CALL(BPF_FUNC_map_pop_elem), MOV64_IMM(0, 0), EXIT);
    T("pkt big frame", MOV64_REG(6, 1), LD_ABS(BPF_W, 46), EXIT);
    // Range tracking must match what the interpreter computes.
    T("jmp32 signed refine", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 8), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32),
      I(BPF_JMP32 | BPF_JSLT | BPF_K, 0, 0, 2, 0), MOV64_IMM(0, 0), EXIT, ALU64_REG(BPF_ADD, 6, 0), LDX(BPF_B, 0, 6, 0), EXIT,
      MOV64_IMM(0, 0), EXIT);
    T("alu32 shift masked", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 8), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32),
      ALU64_IMM(BPF_AND, 0, 0x1000), MOV64_IMM(2, 40), ALU32_REG(BPF_RSH, 0, 2), ALU64_REG(BPF_ADD, 6, 0), LDX(BPF_B, 0, 6, 0), EXIT,
      MOV64_IMM(0, 0), EXIT);
    T("alu32 shift masked ok", LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 9), MOV64_REG(6, 0), CALL(BPF_FUNC_get_prandom_u32),
      ALU64_IMM(BPF_AND, 0, 0x0f00), MOV64_IMM(2, 40), ALU32_REG(BPF_RSH, 0, 2), ALU64_REG(BPF_ADD, 6, 0), LDX(BPF_B, 1, 6, 0),
      MOV64_IMM(0, 0), EXIT,
      MOV64_IMM(0, 0), EXIT);
    T("ctx cb dw is 64 bits", MOV64_REG(7, 1), LOOKUP, JMP_IMM(BPF_JEQ, 0, 0, 5), LDX(BPF_DW, 2, 7, 48), ALU64_IMM(BPF_RSH, 2, 32),
      ALU64_REG(BPF_ADD, 0, 2), LDX(BPF_B, 0, 0, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("jmp32 null check", CALL(BPF_FUNC_get_prandom_u32), STX(BPF_W, 10, 0, -4), LD_MAP_FD(1, am), MOV64_REG(2, 10), ALU64_IMM(BPF_ADD, 2, -4),
      CALL(BPF_FUNC_map_lookup_elem), I(BPF_JMP32 | BPF_JEQ | BPF_K, 0, 0, 2, 0), LDX(BPF_B, 0, 0, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    T("jmp64 null check", CALL(BPF_FUNC_get_prandom_u32), STX(BPF_W, 10, 0, -4), LD_MAP_FD(1, am), MOV64_REG(2, 10), ALU64_IMM(BPF_ADD, 2, -4),
      CALL(BPF_FUNC_map_lookup_elem), JMP_IMM(BPF_JEQ, 0, 0, 2), LDX(BPF_B, 0, 0, 0), EXIT, MOV64_IMM(0, 0), EXIT);
    printf("TEST PASS bpfverify\n");
    return 0;
}
