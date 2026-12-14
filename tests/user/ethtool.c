// SIOCETHTOOL on lo: the commands libpcap and ethtool(8) use.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int s;
static int et(const char *dev, void *data) {
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, dev);
    ifr.ifr_data = data;
    return ioctl(s, SIOCETHTOOL, &ifr);
}
static void val(const char *n, unsigned cmd) {
    struct ethtool_value v = {cmd, 0x5a5a};
    int r = et("lo", &v);
    printf("%s: %d %s data %x\n", n, r, r ? strerrorname_np(errno) : "", v.data);
}
int main(void) {
    printf("first\n");
    s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq up = {0};
    strcpy(up.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &up);
    up.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &up);
    struct ethtool_ts_info ts;
    memset(&ts, 0x5a, sizeof ts);
    ts.cmd = ETHTOOL_GET_TS_INFO;
    int r = et("lo", &ts);
    printf("ts_info: %d %s so_ts %x phc %d tx %x rx %x res %x %x\n", r, r ? strerrorname_np(errno) : "", ts.so_timestamping, ts.phc_index,
           ts.tx_types, ts.rx_filters, ts.tx_reserved[0], ts.rx_reserved[0]);
    struct ethtool_drvinfo di;
    memset(&di, 0x5a, sizeof di);
    di.cmd = ETHTOOL_GDRVINFO;
    r = et("lo", &di);
    printf("drvinfo: %d %s driver [%.32s] ver [%.32s] fw [%.32s] bus [%.32s] nstats %u testinfo %u eedump %u regdump %u privflags %u\n",
           r, r ? strerrorname_np(errno) : "", di.driver, di.version, di.fw_version, di.bus_info, di.n_stats, di.testinfo_len,
           di.eedump_len, di.regdump_len, di.n_priv_flags);
    val("glink", ETHTOOL_GLINK);
    val("gtso", ETHTOOL_GTSO);
    val("gufo", ETHTOOL_GUFO);
    val("ggso", ETHTOOL_GGSO);
    val("ggro", ETHTOOL_GGRO);
    val("gflags", ETHTOOL_GFLAGS);
    val("gsg", ETHTOOL_GSG);
    val("gtxcsum", ETHTOOL_GTXCSUM);
    val("grxcsum", ETHTOOL_GRXCSUM);
    val("gmsglvl", ETHTOOL_GMSGLVL);
    val("unknown 0x99", 0x99);
    val("stso (set)", ETHTOOL_STSO);
    struct ethtool_value v = {ETHTOOL_GLINK};
    r = et("nosuch0", &v);
    printf("no dev: %d %s\n", r, r ? strerrorname_np(errno) : "");
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ifr.ifr_data = (void *)8;
    r = ioctl(s, SIOCETHTOOL, &ifr);
    printf("bad ptr: %d %s\n", r, r ? strerrorname_np(errno) : "");
    struct ethtool_cmd ec;
    memset(&ec, 0x5a, sizeof ec);
    ec.cmd = ETHTOOL_GSET;
    r = et("lo", &ec);
    printf("gset: %d %s\n", r, r ? strerrorname_np(errno) : "");
    printf("TEST PASS ethtool\n");
    return 0;
}
