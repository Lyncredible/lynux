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
    a.log_buf = (unsigned long)log_buf;
    a.log_size = sizeof log_buf;
    a.log_level = 1;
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
static void loadonly(const char *what, int fd) {
    printf("%s: load %s\n", what, fd >= 0 ? "ok" : strerrorname_np(errno));
    if (fd >= 0)
        close(fd);
}
static void check(const char *what, int fd) {
    if (fd < 0) {
        const char *e = strerrorname_np(errno);
        char *l = log_buf + strlen(log_buf);
        while (l > log_buf && l[-1] == '\n')
            *--l = 0;
        char *nl = strrchr(log_buf, '\n');
        if (getenv("BPFLOG"))
            printf("%s: load %s | %s\n", what, e, nl ? nl + 1 : log_buf);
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
    // Load errors.
    T("empty ret", MOV64_IMM(0, 7), EXIT);
    T("no exit", MOV64_IMM(0, 0));
    T("r0 unset", EXIT);
    T("uninit read", MOV64_REG(0, 5), EXIT);
    T("jump out", JA(5), MOV64_IMM(0, 0), EXIT);
    T("jump into ld64", JA(1), LD_IMM64(0, 1), EXIT);
    T("infinite loop", MOV64_IMM(0, 0), JA(-1), EXIT);
    T("unreachable", MOV64_IMM(0, 0), EXIT, MOV64_IMM(0, 1), EXIT);
    T("bad opcode", I(0xff, 0, 0, 0, 0), MOV64_IMM(0, 0), EXIT);
    T("bad reg", MOV64_IMM(11, 0), MOV64_IMM(0, 0), EXIT);
    T("write r10", MOV64_IMM(10, 0), MOV64_IMM(0, 0), EXIT);
    T("stack oob", ST(BPF_DW, 10, -520, 1), MOV64_IMM(0, 0), EXIT);
    T("stack above fp", ST(BPF_DW, 10, 0, 1), MOV64_IMM(0, 0), EXIT);
    T("stack unaligned ok", ST(BPF_W, 10, -6, 1), MOV64_IMM(0, 0), EXIT);
    {
        struct bpf_insn p[] = {LDX(BPF_DW, 0, 10, -8), EXIT};
        loadonly("stack uninit read", LOAD(p));
        struct bpf_insn q[] = {MOV64_REG(0, 10), EXIT};
        loadonly("ret pointer", LOAD(q));
    }
    T("stack read", ST(BPF_DW, 10, -8, 42), LDX(BPF_DW, 0, 10, -8), EXIT);
    T("deref scalar", MOV64_IMM(1, 0), LDX(BPF_DW, 0, 1, 0), EXIT);
    T("unknown helper", CALL(99999), MOV64_IMM(0, 0), EXIT);
    T("helper not for socket filter", MOV64_IMM(2, 0), MOV64_IMM(3, 0), MOV64_IMM(4, 0), MOV64_IMM(5, 0), CALL(BPF_FUNC_skb_store_bytes),
      MOV64_IMM(0, 0), EXIT);
    T("r1-r5 clobbered", MOV64_IMM(2, 5), CALL(BPF_FUNC_ktime_get_ns), MOV64_REG(0, 2), EXIT);
    T("ctx write len", MOV64_IMM(2, 1), STX(BPF_W, 1, 2, 0), MOV64_IMM(0, 0), EXIT);
    T("ctx bad offset", LDX(BPF_W, 0, 1, 3), EXIT);
    T("ctx data", LDX(BPF_W, 0, 1, offsetof(struct __sk_buff, data)), EXIT);
    T("ld_imm64 bad src", I(BPF_LD | BPF_DW | BPF_IMM, 0, 7, 0, 0), I(0, 0, 0, 0, 0), EXIT);
    T("ld_imm64 bad map fd", LD_MAP_FD(1, 0), MOV64_IMM(0, 0), EXIT);
    T("ptr arith ok", MOV64_REG(1, 10), ALU64_IMM(BPF_ADD, 1, -8), ST(BPF_DW, 1, 0, 9), LDX(BPF_DW, 0, 1, 0), EXIT);
    T("ptr mul", MOV64_REG(1, 10), ALU64_IMM(BPF_MUL, 1, 2), MOV64_IMM(0, 0), EXIT);
    T("bounded loop", MOV64_IMM(0, 0), MOV64_IMM(1, 0), ALU64_IMM(BPF_ADD, 0, 3), ALU64_IMM(BPF_ADD, 1, 1), JMP_IMM(BPF_JLT, 1, 10, -3),
      EXIT);
    T("div by zero", MOV64_IMM(0, 100), MOV64_IMM(1, 0), ALU64_REG(BPF_DIV, 0, 1), EXIT);
    T("mod by zero", MOV64_IMM(0, 100), MOV64_IMM(1, 0), ALU64_REG(BPF_MOD, 0, 1), EXIT);
    T("div imm zero", MOV64_IMM(0, 100), ALU64_IMM(BPF_DIV, 0, 0), EXIT);
    T("alu32 zext", LD_IMM64(0, 0xffffffffffffffffULL), ALU32_IMM(BPF_ADD, 0, 1), ALU64_IMM(BPF_ADD, 0, 5), EXIT);
    T("arsh", MOV64_IMM(0, -64), ALU64_IMM(BPF_ARSH, 0, 4), ALU64_IMM(BPF_AND, 0, 0xffff), EXIT);
    T("arsh32", MOV32_IMM(0, -64), ALU32_IMM(BPF_ARSH, 0, 4), EXIT);
    T("neg", MOV64_IMM(0, 5), I(BPF_ALU64 | BPF_NEG, 0, 0, 0, 0), ALU64_IMM(BPF_AND, 0, 0xffff), EXIT);
    T("be16", MOV64_IMM(0, 0x1234), I(BPF_ALU | BPF_END | BPF_TO_BE, 0, 0, 0, 16), EXIT);
    T("be32", MOV64_IMM(0, 0x12345678), I(BPF_ALU | BPF_END | BPF_TO_BE, 0, 0, 0, 32), EXIT);
    T("le16 truncates", MOV64_IMM(0, 0x12345678), I(BPF_ALU | BPF_END | BPF_TO_LE, 0, 0, 0, 16), EXIT);
    T("bswap64", LD_IMM64(0, 0x0102030405060708ULL), I(BPF_ALU64 | BPF_END, 0, 0, 0, 64), ALU64_IMM(BPF_RSH, 0, 32), EXIT);
    T("sdiv", MOV64_IMM(0, -100), I(BPF_ALU64 | BPF_DIV | BPF_K, 0, 0, 1, 7), ALU64_IMM(BPF_AND, 0, 0xffff), EXIT);
    T("smod", MOV64_IMM(0, -100), I(BPF_ALU64 | BPF_MOD | BPF_K, 0, 0, 1, 7), ALU64_IMM(BPF_AND, 0, 0xffff), EXIT);
    T("sdiv min/-1", LD_IMM64(0, 0x8000000000000000ULL), I(BPF_ALU64 | BPF_DIV | BPF_K, 0, 0, 1, -1), ALU64_IMM(BPF_RSH, 0, 32), EXIT);
    T("movsx8", MOV64_IMM(1, 0x80), I(BPF_ALU64 | BPF_MOV | BPF_X, 0, 1, 8, 0), ALU64_IMM(BPF_AND, 0, 0xffff), EXIT);
    T("ldsx", ST(BPF_B, 10, -1, 0xfe), I(BPF_LDX | BPF_MEMSX | BPF_B, 0, 10, -1, 0), ALU64_IMM(BPF_AND, 0, 0xffff), EXIT);
    T("shift 64", MOV64_IMM(0, 1), ALU64_IMM(BPF_LSH, 0, 64), EXIT);
    T("shift 63", MOV64_IMM(0, 1), ALU64_IMM(BPF_LSH, 0, 63), ALU64_IMM(BPF_RSH, 0, 60), EXIT);
    T("jset", MOV64_IMM(1, 6), MOV64_IMM(0, 1), JMP_IMM(BPF_JSET, 1, 4, 1), MOV64_IMM(0, 2), EXIT);
    T("jslt", MOV64_IMM(1, -5), MOV64_IMM(0, 1), JMP_IMM(BPF_JSLT, 1, 0, 1), MOV64_IMM(0, 2), EXIT);
    T("jmp32", LD_IMM64(1, 0x100000005ULL), MOV64_IMM(0, 1), I(BPF_JMP32 | BPF_JEQ | BPF_K, 1, 0, 1, 5), MOV64_IMM(0, 2), EXIT);
    T("gotol", MOV64_IMM(0, 1), I(BPF_JMP32 | BPF_JA, 0, 0, 0, 0), ALU64_IMM(BPF_ADD, 0, 2), EXIT);
    T("gotol skips", MOV64_IMM(0, 1), I(BPF_JMP32 | BPF_JA, 0, 0, 0, 1), MOV64_IMM(0, 2), EXIT);
    T("atomic add", ST(BPF_DW, 10, -8, 5), MOV64_IMM(1, 3), I(BPF_STX | BPF_ATOMIC | BPF_DW, 10, 1, -8, BPF_ADD),
      LDX(BPF_DW, 0, 10, -8), EXIT);
    T("atomic fetch_add", ST(BPF_DW, 10, -8, 5), MOV64_IMM(1, 3), I(BPF_STX | BPF_ATOMIC | BPF_DW, 10, 1, -8, BPF_ADD | BPF_FETCH),
      MOV64_REG(0, 1), EXIT);
    T("atomic xchg", ST(BPF_DW, 10, -8, 5), MOV64_IMM(1, 3), I(BPF_STX | BPF_ATOMIC | BPF_DW, 10, 1, -8, BPF_XCHG), LDX(BPF_DW, 0, 10, -8),
      ALU64_IMM(BPF_LSH, 0, 4), ALU64_REG(BPF_OR, 0, 1), EXIT);
    T("atomic cmpxchg", ST(BPF_DW, 10, -8, 5), MOV64_IMM(0, 5), MOV64_IMM(1, 9), I(BPF_STX | BPF_ATOMIC | BPF_DW, 10, 1, -8, BPF_CMPXCHG),
      LDX(BPF_DW, 1, 10, -8), ALU64_IMM(BPF_LSH, 0, 4), ALU64_REG(BPF_OR, 0, 1), EXIT);
    T("subprog", MOV64_IMM(1, 20), I(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_CALL, 0, 2), ALU64_IMM(BPF_ADD, 0, 1), EXIT, MOV64_REG(0, 1),
      ALU64_IMM(BPF_MUL, 0, 2), EXIT);
    // Packet access.
    T("ld_abs ethertype", LD_ABS(BPF_H, 12), EXIT);
    T("ld_abs word", LD_ABS(BPF_W, 20), EXIT);
    T("ld_abs byte", LD_ABS(BPF_B, 14), EXIT);
    T("ld_abs past end", LD_ABS(BPF_W, 62), MOV64_IMM(0, 77), EXIT);
    T("ld_ind", MOV64_IMM(6, 10), LD_IND(BPF_B, 6, 10), EXIT);
    T("ld_abs r6 unset", MOV64_IMM(0, 0), LD_ABS(BPF_B, 14), EXIT);
    T("ld_abs r6 ctx", MOV64_REG(6, 1), LD_ABS(BPF_H, 12), EXIT);
    T("ld_abs r6 ctx word", MOV64_REG(6, 1), LD_ABS(BPF_W, 0), EXIT);
    T("ld_abs r6 past end", MOV64_REG(6, 1), LD_ABS(BPF_W, 48), MOV64_IMM(0, 77), EXIT);
    T("ld_ind r6 ctx", MOV64_REG(6, 1), MOV64_IMM(7, 10), LD_IND(BPF_B, 7, 2), EXIT);
    T("ld_ind negative", MOV64_REG(6, 1), MOV64_IMM(7, -20), LD_IND(BPF_B, 7, 2), MOV64_IMM(0, 5), EXIT);
    T("ld_abs needs ctx r6", MOV64_IMM(6, 0), LD_ABS(BPF_B, 14), EXIT);
    T("ld_abs r6 is ctx", MOV64_REG(6, 1), LD_ABS(BPF_B, 14), EXIT);
    T("ld_abs clobbers r1", MOV64_REG(6, 1), LD_ABS(BPF_B, 14), MOV64_REG(0, 1), EXIT);
    T("skb_load_bytes", MOV64_IMM(2, 12), MOV64_REG(3, 10), ALU64_IMM(BPF_ADD, 3, -8), MOV64_IMM(4, 4), CALL(BPF_FUNC_skb_load_bytes),
      JMP_IMM(BPF_JNE, 0, 0, 2), LDX(BPF_W, 0, 10, -8), EXIT, MOV64_IMM(0, 1), EXIT);
    T("skb_load_bytes oob", MOV64_IMM(2, 60), MOV64_REG(3, 10), ALU64_IMM(BPF_ADD, 3, -8), MOV64_IMM(4, 8), CALL(BPF_FUNC_skb_load_bytes),
      ALU64_IMM(BPF_AND, 0, 0xffff), EXIT);
    T("skb_load_bytes bad len", MOV64_IMM(2, 12), MOV64_REG(3, 10), ALU64_IMM(BPF_ADD, 3, -8), MOV64_IMM(4, 16), CALL(BPF_FUNC_skb_load_bytes),
      EXIT);
    // Context.
    T("ctx len", LDX(BPF_W, 0, 1, offsetof(struct __sk_buff, len)), EXIT);
    T("ctx protocol", LDX(BPF_W, 0, 1, offsetof(struct __sk_buff, protocol)), EXIT);
    T("ctx pkt_type", LDX(BPF_W, 0, 1, offsetof(struct __sk_buff, pkt_type)), EXIT);
    T("ctx ifindex", LDX(BPF_W, 0, 1, offsetof(struct __sk_buff, ifindex)), EXIT);
    T("ctx cb rw", MOV64_IMM(2, 33), STX(BPF_W, 1, 2, offsetof(struct __sk_buff, cb[2])), LDX(BPF_W, 0, 1, offsetof(struct __sk_buff, cb[2])),
      EXIT);
    T("ctx cb init 0", LDX(BPF_W, 0, 1, offsetof(struct __sk_buff, cb[0])), EXIT);
    T("ctx mark", LDX(BPF_W, 0, 1, offsetof(struct __sk_buff, mark)), EXIT);
    T("ctx dw read", LDX(BPF_DW, 0, 1, offsetof(struct __sk_buff, len)), EXIT);
    T("ctx byte read len", LDX(BPF_B, 0, 1, offsetof(struct __sk_buff, len)), EXIT);
    T("ctx past end", LDX(BPF_W, 0, 1, sizeof(struct __sk_buff)), EXIT);
    T("ctx modified ptr", ALU64_IMM(BPF_ADD, 1, 4), LDX(BPF_W, 0, 1, 0), EXIT);
    // Helpers.
    T("prandom", CALL(BPF_FUNC_get_prandom_u32), MOV64_IMM(0, 3), EXIT);
    T("ktime", CALL(BPF_FUNC_ktime_get_ns), JMP_IMM(BPF_JEQ, 0, 0, 2), MOV64_IMM(0, 1), EXIT, MOV64_IMM(0, 0), EXIT);
    T("smp id", CALL(BPF_FUNC_get_smp_processor_id), JMP_IMM(BPF_JGT, 0, 64, 2), MOV64_IMM(0, 1), EXIT, MOV64_IMM(0, 0), EXIT);
    T("socket uid", CALL(BPF_FUNC_get_socket_uid), EXIT);
    T("socket cookie", CALL(BPF_FUNC_get_socket_cookie), JMP_IMM(BPF_JEQ, 0, 0, 2), MOV64_IMM(0, 1), EXIT, MOV64_IMM(0, 0), EXIT);
    // License: trace_printk is GPL-only.
    {
        struct bpf_insn p[] = {MOV64_REG(1, 10), ALU64_IMM(BPF_ADD, 1, -8), ST(BPF_DW, 10, -8, 0x6968), MOV64_IMM(2, 8), CALL(6),
                               MOV64_IMM(0, 0), EXIT};
        int fd = load_t(BPF_PROG_TYPE_SOCKET_FILTER, p, 7, "MIT");
        printf("gpl helper non-gpl: %d %s\n", fd, fd < 0 ? strerrorname_np(errno) : "");
        fd = load_t(BPF_PROG_TYPE_SOCKET_FILTER, p, 7, "Dual BSD/GPL");
        printf("gpl helper dual: %d\n", fd >= 0);
    }
    // Attr checks.
    {
        struct bpf_insn p[] = {MOV64_IMM(0, 0), EXIT};
        loadonly("bad type", load_t(9999, p, 2, "GPL"));
        loadonly("cnt 0", load_t(BPF_PROG_TYPE_SOCKET_FILTER, p, 0, "GPL"));
        loadonly("cnt huge", load_t(BPF_PROG_TYPE_SOCKET_FILTER, p, 2000000, "GPL"));
        loadonly("no license", load_t(BPF_PROG_TYPE_SOCKET_FILTER, p, 2, 0));
        loadonly("bad license ptr", load_t(BPF_PROG_TYPE_SOCKET_FILTER, p, 2, (const char *)8));
        union bpf_attr a = {0};
        a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
        a.insns = (unsigned long)p;
        a.insn_cnt = 2;
        a.license = (unsigned long)"GPL";
        a.log_level = 1;
        a.log_size = 10;
        loadonly("log level no buf", bpf(BPF_PROG_LOAD, &a));
        a.log_buf = (unsigned long)log_buf;
        a.log_size = 10;
        long lr = bpf(BPF_PROG_LOAD, &a);
        printf("log tiny buffer ok: %s\n", lr >= 0 ? "ok" : strerrorname_np(errno));
        if (lr >= 0)
            close(lr);
        a.log_level = 0;
        a.log_buf = 0;
        a.log_size = 0;
        a.insns = 8;
        loadonly("bad insns ptr", bpf(BPF_PROG_LOAD, &a));
    }
    // Maps from programs: count runs in an array map, sum into a hash.
    {
        union bpf_attr m = {0};
        m.map_type = BPF_MAP_TYPE_ARRAY;
        m.key_size = 4;
        m.value_size = 8;
        m.max_entries = 2;
        int am = bpf(BPF_MAP_CREATE, &m);
        struct bpf_insn nonull[] = {LD_MAP_FD(1, am), MOV64_REG(2, 10), ALU64_IMM(BPF_ADD, 2, -4), ST(BPF_W, 10, -4, 1),
                                    CALL(BPF_FUNC_map_lookup_elem), LDX(BPF_DW, 0, 0, 0), EXIT};
        check("map value no null check", LOAD(nonull));
        struct bpf_insn oob[] = {LD_MAP_FD(1, am), MOV64_REG(2, 10), ALU64_IMM(BPF_ADD, 2, -4), ST(BPF_W, 10, -4, 1),
                                 CALL(BPF_FUNC_map_lookup_elem), JMP_IMM(BPF_JEQ, 0, 0, 2), LDX(BPF_DW, 0, 0, 8), EXIT, MOV64_IMM(0, 0), EXIT};
        check("map value oob", LOAD(oob));
        struct bpf_insn key_uninit[] = {LD_MAP_FD(1, am), MOV64_REG(2, 10), ALU64_IMM(BPF_ADD, 2, -4), CALL(BPF_FUNC_map_lookup_elem),
                                        MOV64_IMM(0, 0), EXIT};
        check("map key uninit", LOAD(key_uninit));
        struct bpf_insn count[] = {LD_MAP_FD(1, am),
                                   MOV64_REG(2, 10),
                                   ALU64_IMM(BPF_ADD, 2, -4),
                                   ST(BPF_W, 10, -4, 1),
                                   CALL(BPF_FUNC_map_lookup_elem),
                                   JMP_IMM(BPF_JEQ, 0, 0, 4),
                                   MOV64_IMM(1, 1),
                                   I(BPF_STX | BPF_ATOMIC | BPF_DW, 0, 1, 0, BPF_ADD),
                                   LDX(BPF_DW, 0, 0, 0),
                                   EXIT,
                                   MOV64_IMM(0, 99),
                                   EXIT};
        int cf = LOAD(count);
        printf("count load %d\n", cf >= 0);
        unsigned ret;
        for (int i = 0; i < 3; i++) {
            run(cf, &ret, 64);
            printf("count run %d -> %u\n", i, ret);
        }
        unsigned k = 1;
        unsigned long v;
        union bpf_attr la = {0};
        la.map_fd = am;
        la.key = (unsigned long)&k;
        la.value = (unsigned long)&v;
        bpf(BPF_MAP_LOOKUP_ELEM, &la);
        printf("map says %lu\n", v);
        // Update from a program: hash[len] = ethertype.
        union bpf_attr hm = {0};
        hm.map_type = BPF_MAP_TYPE_HASH;
        hm.key_size = 4;
        hm.value_size = 4;
        hm.max_entries = 4;
        int h = bpf(BPF_MAP_CREATE, &hm);
        struct bpf_insn upd[] = {MOV64_REG(6, 1),
                                 LDX(BPF_W, 7, 1, offsetof(struct __sk_buff, len)),
                                 STX(BPF_W, 10, 7, -4),
                                 LD_ABS(BPF_H, 12),
                                 STX(BPF_W, 10, 0, -8),
                                 LD_MAP_FD(1, h),
                                 MOV64_REG(2, 10),
                                 ALU64_IMM(BPF_ADD, 2, -4),
                                 MOV64_REG(3, 10),
                                 ALU64_IMM(BPF_ADD, 3, -8),
                                 MOV64_IMM(4, BPF_ANY),
                                 CALL(BPF_FUNC_map_update_elem),
                                 EXIT};
        int uf = LOAD(upd);
        printf("update prog %d\n", uf >= 0);
        run(uf, &ret, 64);
        printf("update ret %u\n", ret);
        run(uf, &ret, 40);
        k = 50;
        unsigned hv = 0;
        la.map_fd = h;
        la.key = (unsigned long)&k;
        la.value = (unsigned long)&hv;
        long lr = bpf(BPF_MAP_LOOKUP_ELEM, &la);
        printf("hash[50] %ld %x\n", lr, hv);
        k = 26;
        lr = bpf(BPF_MAP_LOOKUP_ELEM, &la);
        printf("hash[26] %ld %x\n", lr, hv);

        // Object info and fdinfo.
        // Room past this header's struct: the kernel reports its own size.
        union { struct bpf_prog_info s; char pad[512]; } pi_u;
        struct bpf_prog_info *pip = &pi_u.s;
        memset(&pi_u, 0, sizeof pi_u);
        union bpf_attr ia = {0};
        ia.info.bpf_fd = cf;
        ia.info.info_len = sizeof pi_u;
        ia.info.info = (unsigned long)pip;
        long ir = bpf(BPF_OBJ_GET_INFO_BY_FD, &ia);
        printf("prog info %ld type %u id>0 %d name %s nr_map_ids %u xlated>0 %d tag %02x%02x%02x%02x%02x%02x%02x%02x\n",
               ir, pip->type, pip->id > 0, pip->name, pip->nr_map_ids, pip->xlated_prog_len > 0, pip->tag[0], pip->tag[1],
               pip->tag[2], pip->tag[3], pip->tag[4], pip->tag[5], pip->tag[6], pip->tag[7]);
        char p[64], b[1024];
        snprintf(p, sizeof p, "/proc/self/fdinfo/%d", cf);
        int f = open(p, O_RDONLY);
        int n = read(f, b, sizeof b - 1);
        b[n > 0 ? n : 0] = 0;
        for (char *l = strtok(b, "\n"); l; l = strtok(0, "\n"))
            if (!strncmp(l, "prog_type", 9) || !strncmp(l, "prog_tag", 8))
                printf("fdinfo %s\n", l);
        snprintf(p, sizeof p, "/proc/self/fd/%d", cf);
        n = readlink(p, b, sizeof b);
        printf("link %.*s\n", n, b);

        // SO_ATTACH_BPF: a UDP socket keeps datagrams of length >= 4
        // (the skb starts at the UDP header: len counts it).
        struct bpf_insn flt[] = {LDX(BPF_W, 0, 1, offsetof(struct __sk_buff, len)), JMP_IMM(BPF_JGE, 0, 12, 2), MOV64_IMM(0, 0), EXIT,
                                 MOV64_IMM(0, 0xffff), EXIT};
        int ff = LOAD(flt);
        int u = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0);
        struct ifreq ifr = {0};
        strcpy(ifr.ifr_name, "lo");
        ioctl(u, SIOCGIFFLAGS, &ifr);
        ifr.ifr_flags |= IFF_UP;
        ioctl(u, SIOCSIFFLAGS, &ifr);
        struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        bind(u, (void *)&sa, sizeof sa);
        socklen_t sl = sizeof sa;
        getsockname(u, (void *)&sa, &sl);
        printf("attach bpf: %d\n", setsockopt(u, SOL_SOCKET, SO_ATTACH_BPF, &ff, 4));
        int ar = setsockopt(u, SOL_SOCKET, SO_ATTACH_BPF, &am, 4);
        printf("attach map fd: %d %s\n", ar, strerrorname_np(errno));
        const char *msgs[] = {"ab", "abcd", "x", "hello"};
        for (int i = 0; i < 4; i++)
            sendto(c, msgs[i], strlen(msgs[i]), 0, (void *)&sa, sizeof sa);
        for (int i = 0; i < 4; i++) {
            struct pollfd pf = {u, POLLIN, 0};
            poll(&pf, 1, 300);
            char rb[16] = {0};
            int got = recv(u, rb, sizeof rb, MSG_DONTWAIT);
            printf("recv %d %s\n", got, got > 0 ? rb : strerrorname_np(errno));
        }
        int one = 0;
        socklen_t ol = sizeof one;
        int gr = getsockopt(u, SOL_SOCKET, SO_GET_FILTER, &one, &ol);
        printf("so_get_filter with bpf: %d %s len %u\n", gr, gr ? strerrorname_np(errno) : "", ol);
        printf("detach: %d\n", setsockopt(u, SOL_SOCKET, SO_DETACH_BPF, &one, 4));
    }
    printf("TEST PASS bpfprog\n");
    return 0;
}
