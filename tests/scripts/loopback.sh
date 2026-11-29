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
print("py", c.recv(100).decode())'
mkdir -p www && echo served-ok > www/x.txt
python3 -m http.server 8000 -b 127.0.0.1 -d www >/dev/null 2>&1 &
pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do curl -sf http://127.0.0.1:8000/x.txt && break; sleep 0.5; done
[ "$(curl -s http://localhost:8000/x.txt)" = served-ok ]
kill $pid
echo "TEST PASS loopback"
