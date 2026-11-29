# 13 Loopback networking

- [x] Loopback in the virtio driver: frames to our own MAC and ARP requests for our addresses (127.0.0.0/8, 10.0.2.15) are fed back to smoltcp.
- [x] bind address honored (listen/UDP endpoint, getsockname); UDP sockets receive from bind; connect/sendto 0.0.0.0 → 127.0.0.1.
- [x] Tests: `net` (C: bulk TCP both ways on 127.0.0.1 and own IP, ECONNREFUSED, UDP), `loopback` (python server, http.server + curl).
