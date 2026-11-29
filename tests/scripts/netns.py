"""Inside a new network namespace: nothing is reachable and lo is down;
bring lo up (SIOCSIFFLAGS), serve HTTP on 127.0.0.1:8000 (free here even if
taken outside) and fetch it with curl."""
import errno, fcntl, http.server, os, socket, struct, subprocess, sys, threading

try:
    socket.create_connection(("10.0.2.2", 80), 3)
    sys.exit("reached the host")
except OSError as e:
    assert e.errno == errno.ENETUNREACH, e

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
flags = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, struct.pack("16sH22x", b"lo", 0))[:18])[1]
assert not flags & 1, "lo up already"
fcntl.ioctl(s, 0x8914, struct.pack("16sH22x", b"lo", flags | 1))
assert socket.if_nametoindex("lo") == 1

os.chdir(sys.argv[1])
srv = http.server.HTTPServer(("127.0.0.1", 8000), http.server.SimpleHTTPRequestHandler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
out = subprocess.run(["curl", "-sS", "http://127.0.0.1:8000/who"], capture_output=True, text=True)
assert out.stdout.strip() == "inner", (out.stdout, out.stderr)
print("netns http ok")
