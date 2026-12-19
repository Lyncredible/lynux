#!/bin/sh
# Loopback servers with real tools: python socket server, http.server + curl.
set -e
export HOME=/root LANG=C.UTF-8
cd /tmp
python3 -c '
import socket, threading
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen()
p = s.getsockname()[1]
def srv():
    c, a = s.accept(); c.sendall(c.recv(100).upper()); c.close()
threading.Thread(target=srv).start()
c = socket.create_connection(("localhost", p)); c.sendall(b"lo-ok")
# No IP options on a plain connection (sshd drops ones that have any).
assert c.getsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, 40) == b"", "IP_OPTIONS"
print("py", c.recv(100).decode())'
mkdir -p www && echo served-ok > www/x.txt
python3 -m http.server 8000 -b 127.0.0.1 -d www >/dev/null 2>&1 &
pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do curl -sf http://127.0.0.1:8000/x.txt && break; sleep 0.5; done
[ "$(curl -s http://localhost:8000/x.txt)" = served-ok ]
kill $pid
# IPv6: http.server on [::] (dual stack), curl over ::1 and IPv4.
python3 -m http.server 8001 -b :: -d www >/dev/null 2>&1 &
pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do curl -sf -g 'http://[::1]:8001/x.txt' && break; sleep 0.5; done
[ "$(curl -s -6 http://localhost:8001/x.txt)" = served-ok ]
[ "$(curl -s -4 http://localhost:8001/x.txt)" = served-ok ]
kill $pid
python3 -c '
import socket
s = socket.create_server(("::1", 0), family=socket.AF_INET6)
c = socket.create_connection(("::1", s.getsockname()[1])); a, peer = s.accept()
c.sendall(b"v6"); print("py6", a.recv(10).decode(), peer[0])'
# ping (ICMP datagram sockets): loopback, the host, IPv6, and as uid 1000.
# Distributions open ping sockets to every group (systemd's sysctl.d).
echo 0 2147483647 > /proc/sys/net/ipv4/ping_group_range
ping -c2 -i0.2 -W2 127.0.0.1 | grep -q "2 received"
ping -c1 -W2 10.0.2.2 | grep -q "1 received"
ping -6 -c1 -W2 ::1 | grep -q "1 received"
setpriv --reuid=1000 --regid=1000 --clear-groups ping -c1 -W2 localhost | grep -q "1 received"
echo "ping ok"
echo "TEST PASS loopback"
