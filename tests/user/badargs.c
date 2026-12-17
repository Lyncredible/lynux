// Bad syscall arguments fail the way Linux fails. Part one calls every
// syscall with all six arguments -1, each in its own child, and compares
// the errno with the table below, recorded on Linux 7.0 (x86-64). Part two
// checks behavior that the sweep found broken.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/close_range.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *linux_table[] = {
    "0:9",
    "1:9",
    "2:14",
    "3:9",
    "4:14",
    "5:9",
    "6:14",
    "7:22",
    "8:9",
    "9:22",
    "10:22",
    "11:22",
    "12:ok",
    "13:22",
    "14:22",
    "16:9",
    "17:22",
    "18:22",
    "19:9",
    "20:9",
    "21:22",
    "22:14",
    "23:14",
    "24:ok",
    "25:22",
    "26:22",
    "27:22",
    "28:22",
    "29:22",
    "30:22",
    "31:22",
    "32:9",
    "33:9",
    "34:sig14",
    "35:14",
    "36:22",
    "37:ok",
    "38:14",
    "39:ok",
    "40:14",
    "41:22",
    "42:9",
    "43:9",
    "44:14",
    "45:14",
    "46:22",
    "47:22",
    "48:9",
    "49:9",
    "50:9",
    "51:9",
    "52:9",
    "53:22",
    "54:9",
    "55:9",
    "61:22",
    "62:22",
    "63:14",
    "64:22",
    "65:7",
    "66:22",
    "67:22",
    "68:ok",
    "69:14",
    "70:22",
    "71:22",
    "72:9",
    "73:ok",
    "74:9",
    "75:9",
    "76:22",
    "77:22",
    "78:9",
    "79:14",
    "80:14",
    "81:9",
    "82:14",
    "83:14",
    "84:14",
    "85:14",
    "86:14",
    "87:14",
    "88:14",
    "89:22",
    "90:14",
    "91:9",
    "92:14",
    "93:9",
    "94:14",
    "95:ok",
    "96:14",
    "97:22",
    "98:14",
    "99:14",
    "100:14",
    "101:3",
    "102:ok",
    "103:22",
    "104:ok",
    "105:22",
    "106:22",
    "107:ok",
    "108:ok",
    "109:22",
    "110:ok",
    "111:ok",
    "112:ok",
    "113:ok",
    "114:ok",
    "115:22",
    "116:22",
    "117:ok",
    "118:14",
    "119:ok",
    "120:14",
    "121:3",
    "122:ok",
    "123:ok",
    "124:3",
    "125:14",
    "126:14",
    "127:22",
    "128:22",
    "129:14",
    "130:22",
    "131:14",
    "132:14",
    "133:22",
    "134:38",
    "135:ok",
    "136:22",
    "137:14",
    "138:9",
    "139:22",
    "140:22",
    "141:22",
    "142:22",
    "143:22",
    "144:22",
    "145:22",
    "146:22",
    "147:22",
    "148:22",
    "149:22",
    "150:22",
    "151:22",
    "152:ok",
    "153:ok",
    "154:ok",
    "155:14",
    "156:38",
    "157:22",
    "158:22",
    "159:14",
    "160:14",
    "161:14",
    "162:ok",
    "163:14",
    "164:14",
    "165:14",
    "166:22",
    "167:22",
    "168:14",
    "169:22",
    "170:22",
    "171:22",
    "172:22",
    "173:22",
    "174:38",
    "175:12",
    "176:14",
    "177:38",
    "178:38",
    "179:22",
    "180:38",
    "181:38",
    "182:38",
    "183:38",
    "184:38",
    "185:38",
    "186:ok",
    "187:9",
    "188:22",
    "189:22",
    "190:22",
    "191:14",
    "192:14",
    "193:14",
    "194:14",
    "195:14",
    "196:9",
    "197:14",
    "198:14",
    "199:14",
    "200:22",
    "201:14",
    "202:38",
    "203:14",
    "204:22",
    "205:38",
    "206:14",
    "207:22",
    "208:14",
    "209:22",
    "210:14",
    "211:38",
    "212:38",
    "213:22",
    "214:38",
    "215:38",
    "216:22",
    "217:9",
    "218:ok",
    "220:14",
    "221:9",
    "222:14",
    "223:14",
    "224:22",
    "225:22",
    "226:22",
    "227:14",
    "228:22",
    "229:22",
    "230:14",
    "232:9",
    "233:14",
    "234:22",
    "235:14",
    "236:38",
    "237:22",
    "238:22",
    "239:22",
    "240:14",
    "241:14",
    "242:14",
    "243:14",
    "244:14",
    "245:14",
    "246:22",
    "247:14",
    "248:22",
    "249:14",
    "250:95",
    "251:22",
    "252:22",
    "253:ok",
    "254:22",
    "255:9",
    "256:22",
    "257:14",
    "258:14",
    "259:22",
    "260:22",
    "261:14",
    "262:22",
    "263:22",
    "264:14",
    "265:22",
    "266:14",
    "267:22",
    "268:14",
    "269:22",
    "270:14",
    "271:14",
    "272:22",
    "273:22",
    "274:3",
    "275:22",
    "276:22",
    "277:9",
    "278:22",
    "279:22",
    "280:14",
    "281:22",
    "282:22",
    "283:22",
    "284:ok",
    "285:9",
    "286:14",
    "287:9",
    "288:9",
    "289:22",
    "290:22",
    "291:22",
    "292:22",
    "293:22",
    "294:22",
    "295:22",
    "296:22",
    "297:14",
    "298:22",
    "299:22",
    "300:22",
    "301:22",
    "302:14",
    "303:22",
    "304:14",
    "305:14",
    "306:9",
    "307:22",
    "308:9",
    "309:14",
    "310:22",
    "311:22",
    "312:3",
    "313:22",
    "314:22",
    "315:22",
    "316:22",
    "317:22",
    "318:22",
    "319:22",
    "320:22",
    "321:7",
    "323:22",
    "324:22",
    "325:22",
    "326:9",
    "327:9",
    "328:9",
    "329:22",
    "330:22",
    "331:22",
    "332:22",
    "333:14",
    "334:22",
    "336:71",
    "337:38",
    "338:38",
    "339:38",
    "340:38",
    "341:38",
    "342:38",
    "343:38",
    "344:38",
    "345:38",
    "346:38",
    "347:38",
    "348:38",
    "349:38",
    "350:38",
    "351:38",
    "352:38",
    "353:38",
    "354:38",
    "355:38",
    "356:38",
    "357:38",
    "358:38",
    "359:38",
    "360:38",
    "361:38",
    "362:38",
    "363:38",
    "364:38",
    "365:38",
    "366:38",
    "367:38",
    "368:38",
    "369:38",
    "370:38",
    "371:38",
    "372:38",
    "373:38",
    "374:38",
    "375:38",
    "376:38",
    "377:38",
    "378:38",
    "379:38",
    "380:38",
    "381:38",
    "382:38",
    "383:38",
    "384:38",
    "385:38",
    "386:38",
    "387:38",
    "388:38",
    "389:38",
    "390:38",
    "391:38",
    "392:38",
    "393:38",
    "394:38",
    "395:38",
    "396:38",
    "397:38",
    "398:38",
    "399:38",
    "400:38",
    "401:38",
    "402:38",
    "403:38",
    "404:38",
    "405:38",
    "406:38",
    "407:38",
    "408:38",
    "409:38",
    "410:38",
    "411:38",
    "412:38",
    "413:38",
    "414:38",
    "415:38",
    "416:38",
    "417:38",
    "418:38",
    "419:38",
    "420:38",
    "421:38",
    "422:38",
    "423:38",
    "424:22",
    "425:14",
    "426:22",
    "427:22",
    "428:22",
    "429:22",
    "430:22",
    "431:22",
    "432:22",
    "433:22",
    "434:22",
    "436:22",
    "437:7",
    "438:22",
    "439:22",
    "440:22",
    "441:14",
    "442:22",
    "443:9",
    "444:22",
    "445:22",
    "446:22",
    "447:22",
    "448:22",
    "449:22",
    "450:22",
    "451:9",
    "452:22",
    "453:95",
    "454:22",
    "455:22",
    "456:22",
    "457:22",
    "458:22",
    "459:14",
    "460:22",
    "461:22",
    "462:22",
    "463:7",
    "464:7",
    "465:22",
    "466:22",
    "467:22",
    "468:22",
    "469:22",
    "470:22",
};

static int fails;
#define CHECK(c)                                                       \
    do {                                                               \
        if (!(c)) {                                                    \
            printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); \
            fails++;                                                   \
        }                                                              \
    } while (0)
#define ERR(call, e) CHECK((call) == -1 && errno == (e))

// One syscall with every argument -1, in a child; "n:errno", "n:ok" or
// "n:sigN", as the table records it.
static void run_one(long n, char *out, size_t len) {
    int p[2];
    if (pipe(p) < 0)
        abort();
    pid_t c = fork();
    if (c == 0) {
        close(p[0]);
        alarm(2);
        long r = syscall(n, -1L, -1L, -1L, -1L, -1L, -1L);
        char b[32];
        int l = snprintf(b, sizeof b, "%d", r == -1 ? errno : -1);
        if (write(p[1], b, l) < 0)
            _exit(1);
        _exit(0);
    }
    close(p[1]);
    char b[32] = {0};
    if (read(p[0], b, 31) < 0)
        b[0] = 0;
    close(p[0]);
    int st;
    waitpid(c, &st, 0);
    if (b[0])
        snprintf(out, len, "%ld:%s", n, atoi(b) == -1 ? "ok" : b);
    else if (WIFSIGNALED(st))
        snprintf(out, len, "%ld:sig%d", n, WTERMSIG(st));
    else
        snprintf(out, len, "%ld:exit%d", n, WEXITSTATUS(st));
}

static void all_minus_one(void) {
    int bad = 0;
    for (size_t i = 0; i < sizeof linux_table / sizeof *linux_table; i++) {
        long n = atol(linux_table[i]);
        char got[48];
        run_one(n, got, sizeof got);
        if (strcmp(got, linux_table[i])) {
            printf("syscall %ld: linux %s, lynux %s\n", n,
                   strchr(linux_table[i], ':') + 1, strchr(got, ':') + 1);
            bad++;
        }
    }
    fails += bad;
    printf("all -1: %d differ\n", bad);
}

static void behavior(void) {
    // timer_*(-1) is EINVAL and leaves alarm() alone.
    alarm(100);
    struct itimerspec its;
    ERR(syscall(SYS_timer_gettime, -1, &its), EINVAL);
    ERR(syscall(SYS_timer_delete, -1), EINVAL);
    CHECK(alarm(0) > 90);

    // close_range: unknown flags and first > last are EINVAL; UNSHARE works.
    ERR(syscall(SYS_close_range, 3, 4, 8), EINVAL);
    ERR(syscall(SYS_close_range, 5, 4, 0), EINVAL);
    int fd = dup(1);
    CHECK(syscall(SYS_close_range, fd, fd, CLOSE_RANGE_UNSHARE) == 0);
    CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);

    // pwritev with offset -1 is EINVAL (only pwritev2 means "current").
    int t = open("/tmp/badargs.dat", O_RDWR | O_CREAT | O_TRUNC, 0644);
    struct iovec iov = {(void *)"x", 1};
    ERR(syscall(SYS_pwritev, t, &iov, 1, -1L, 0L), EINVAL);
    ERR(syscall(SYS_preadv, t, &iov, 1, -1L, 0L), EINVAL);
    CHECK(syscall(SYS_pwritev2, t, &iov, 1, -1L, 0L, 0) == 1);

    // LOCK_MAND is ignored (returns 0) before the fd is looked at.
    CHECK(syscall(SYS_flock, -1, LOCK_MAND | LOCK_READ) == 0);

    // getrandom flags.
    char rb[16];
    ERR(getrandom(rb, sizeof rb, 8), EINVAL);
    ERR(getrandom(rb, sizeof rb, GRND_RANDOM | GRND_INSECURE), EINVAL);
    CHECK(getrandom(rb, sizeof rb, GRND_INSECURE) == sizeof rb);

    // epoll_pwait with a mask needs sigsetsize 8.
    int ep = epoll_create1(0);
    struct epoll_event ev;
    sigset_t m;
    sigemptyset(&m);
    ERR(syscall(SYS_epoll_pwait, ep, &ev, 1, 0, &m, 4), EINVAL);
    CHECK(syscall(SYS_epoll_pwait, ep, &ev, 1, 0, &m, 8) == 0);
    ERR(syscall(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, ep, &ev), EINVAL);

    // RENAME_WHITEOUT leaves a 0:0 character device behind.
    CHECK(mkdir("/tmp/wo", 0755) == 0);
    close(open("/tmp/wo/a", O_CREAT | O_WRONLY, 0644));
    ERR(renameat2(AT_FDCWD, "/tmp/wo/a", AT_FDCWD, "/tmp/wo/b",
                  RENAME_WHITEOUT | RENAME_EXCHANGE),
        EINVAL);
    CHECK(renameat2(AT_FDCWD, "/tmp/wo/a", AT_FDCWD, "/tmp/wo/b", RENAME_WHITEOUT) == 0);
    struct stat st;
    CHECK(stat("/tmp/wo/a", &st) == 0 && S_ISCHR(st.st_mode) && st.st_rdev == makedev(0, 0));
    CHECK(stat("/tmp/wo/b", &st) == 0 && S_ISREG(st.st_mode));
    puts("behavior done");
}

int main(void) {
    behavior();
    all_minus_one();
    if (fails) {
        printf("TEST FAIL badargs (%d)\n", fails);
        return 1;
    }
    puts("TEST PASS badargs");
    return 0;
}
