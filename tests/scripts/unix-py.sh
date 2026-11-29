#!/bin/sh
# AF_UNIX consumers: python multiprocessing (forkserver: SCM_RIGHTS), socketserver, asyncio.
set -e
export HOME=/root LANG=C.UTF-8
cd /tmp
cat > /tmp/unixpy.py <<'PY'
import multiprocessing as mp, os, socket, socketserver, threading, asyncio, array

def sq(x):
    return x * x

if __name__ == "__main__":
    for method in ("forkserver", "spawn", "fork"):
        ctx = mp.get_context(method)
        with ctx.Pool(3) as p:
            assert p.map(sq, range(20)) == [i * i for i in range(20)], method
        q = ctx.Queue()
        pr = ctx.Process(target=q.put, args=(method,))
        pr.start(); pr.join()
        assert q.get(timeout=10) == method
        print("mp", method, "ok")
    # fd passing with socket.send_fds / recv_fds
    a, b = socket.socketpair()
    r, w = os.pipe()
    os.write(w, b"passed")
    socket.send_fds(a, [b"m"], [r])
    msg, fds, _, _ = socket.recv_fds(b, 10, 4)
    assert msg == b"m" and os.read(fds[0], 10) == b"passed"
    # threaded UnixStreamServer
    path = "/tmp/srv.sock"
    class H(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(self.rfile.readline().upper())
    srv = socketserver.ThreadingUnixStreamServer(path, H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    for i in range(5):
        c = socket.socket(socket.AF_UNIX); c.connect(path)
        c.sendall(b"hello %d\n" % i)
        assert c.makefile().readline() == "HELLO %d\n" % i
        c.close()
    srv.shutdown(); srv.server_close()
    # asyncio unix server
    async def main():
        async def cb(r, w):
            w.write((await r.readline())[::-1]); await w.drain(); w.close()
        s = await asyncio.start_unix_server(cb, path="/tmp/aio.sock")
        r, w = await asyncio.open_unix_connection("/tmp/aio.sock")
        w.write(b"abc\n"); await w.drain()
        assert await r.read() == b"\ncba"
        s.close(); await s.wait_closed()
    asyncio.run(main())
    print("py-unix ok")
PY
python3 /tmp/unixpy.py
echo "TEST PASS unix-py"
