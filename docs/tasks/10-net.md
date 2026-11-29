# 10 Networking

- [x] PCI config scan; legacy virtio-net (polled from the 1 kHz tick).
- [x] smoltcp TCP/IP; static slirp config 10.0.2.15/24, gw 10.0.2.2, DNS 10.0.2.3.
- [x] AF_INET TCP (blocking/nonblocking connect, listen/accept, SO_ERROR, shutdown) and UDP (connect, sendto/recvfrom).
- [x] socket syscalls incl. sendmsg/recvmsg/sendmmsg/recvmmsg, get/setsockopt.
- [x] AF_UNIX socketpair; named AF_UNIX connect fails cleanly (ENOENT/ECONNREFUSED).
- [x] Test `net`: socketpair, glibc DNS, HTTP HEAD, ECONNREFUSED.
- [ ] IPv6, loopback interface, named AF_UNIX listeners (not needed yet).
