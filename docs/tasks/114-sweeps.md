# 114: Option and ioctl sweeps against Linux

`tools/sweep/run.sh` runs a program that tries every number of an
interface on Linux 7.0 and on Lynux, and diffs the output:

    tools/sweep/run.sh tools/sweep/getopt-ioctl.c '^(opt|ioctl) '
    tools/sweep/run.sh tools/sweep/setopt.c '^set '

Baseline (main at 1cf8fed; cells are socket type x level x name, or file
type x command):

| Sweep | Linux answers | Lynux succeeds, Linux: no such option | Missing | Other differences |
|---|---|---|---|---|
| getsockopt | 4450 | 1885 | 872 | 2694 |
| setsockopt | 1533 | 1180 | 6 | 1219 |
| ioctl | 196 | 1 | 150 | 5 |

- [x] getsockopt and setsockopt of an unknown name or level succeeded (value
  0) on TCP, UDP and unix sockets. They fail now: ENOPROTOOPT, or
  EOPNOTSUPP for a level of another protocol (net/optnames.rs; test
  `optnames`, Linux output).
- [ ] Options that exist but Lynux ignores are still accepted, and read
  back as 0.
- [ ] SOL_SOCKET options kept for TCP and UDP only: raw, packet and netlink
  sockets accept them and forget them (SO_REUSEADDR, SO_KEEPALIVE,
  SO_PRIORITY, SO_MARK, SO_BINDTODEVICE, ...). IP and IPv6 options on raw
  sockets likewise.
- [ ] Wrong values: SO_PEERCRED on non-unix sockets, SO_BINDTODEVICE (empty),
  SO_PEERNAME, SO_TIMESTAMPING (8 bytes), SO_INCOMING_NAPI_ID,
  SO_MAX_PACING_RATE (~0), SO_MEMINFO (36 bytes), SO_COOKIE, SO_TXTIME,
  SO_NETNS_COOKIE, SO_BUF_LOCK, default SO_SNDBUF and SO_RCVBUF.
- [ ] TCP_INFO returns 4 zero bytes; also TCP_CC_INFO, TCP_ULP,
  TCP_FASTOPEN_KEY, TCP_RTO_MAX_MS and TCP_WINDOW_CLAMP's neighbours.
- [ ] ioctls: FIGETBSZ, FIOQSIZE, FS_IOC_GETVERSION, FS_IOC_FIEMAP's
  EOPNOTSUPP, the filesystem UUID; every ioctl on an O_PATH descriptor is
  EBADF (FIOCLEX too); epoll and urandom give EINVAL for unknown ones;
  RNDGETENTCNT; ttys lack TCGETA, TIOCGPKT's family and TIOCGSERIAL-style
  queries (see the diff).

Socket queue ioctls (FIONREAD, SIOCOUTQ, ...) are in task 100.
