# 13 Loopback networking

- [ ] `lo` interface: 127.0.0.0/8 (and connections to own address) looped back in-kernel.
- [ ] TCP listen/accept on 0.0.0.0 reachable via loopback and virtio.
- [ ] Verify: python3 socket server + client; `python3 -m http.server` + curl.
