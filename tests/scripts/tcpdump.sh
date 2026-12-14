#!/bin/sh
# tcpdump(8) on lo: libpcap's TPACKET_V3 ring, a BPF filter, link headers
# (-e), a pcap file written and read back, kernel statistics.
export HOME=/root LANG=C
command -v tcpdump >/dev/null || { echo "no tcpdump: skipped"; echo "TEST PASS tcpdump"; exit 0; }
ip link set lo up
cd /tmp
send() {
    python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 40003))
for p, m in ((40009, b"skip"), (40002, b"one"), (40002, b"two!"), (40009, b"skip"), (40002, b"x" * 100)):
    s.sendto(m, ("127.0.0.1", p))
'
}
capture() {
    tcpdump -i lo -n -l -c 3 -Z root "$@" 'udp port 40002' > td.out 2> td.err &
    pid=$!
    i=0
    until grep -q listening td.err || [ $i -ge 100 ]; do sleep 0.1; i=$((i + 1)); done
    send
    wait $pid
    echo "status $?"
}
capture
sed 's/^[0-9:.]* //' td.out
grep -v "^listening\|^tcpdump: verbose" td.err
capture -e
sed 's/^[0-9:.]* //' td.out
capture -w cap.pcap
tcpdump -Z root -n -r cap.pcap 2>&1 | sed 's/^[0-9:.]* //'
echo "TEST PASS tcpdump"
