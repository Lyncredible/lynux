#!/bin/sh
# iproute2's `ip neigh` and net-tools' arp on the neighbour table.
mkdir -p /proc
mount -t proc proc /proc 2>/dev/null
ip link set lo up
ip link set eth0 up
ip addr replace 10.0.2.15/24 dev eth0
ip -color=never neigh flush all
ip -color=never neigh add 10.0.2.50 lladdr 02:00:00:00:00:01 dev eth0
ip -color=never neigh add 10.0.2.51 lladdr 02:00:00:00:00:02 nud reachable dev eth0
ip -color=never neigh add 10.0.2.50 lladdr 02:00:00:00:00:03 dev eth0
echo "again rc $?"
ip -color=never neigh replace 10.0.2.50 lladdr 02:00:00:00:00:03 dev eth0
ip -color=never neigh show 10.0.2.50
ip -color=never neigh get 10.0.2.51 dev eth0
ip -color=never neigh del 10.0.2.51 dev eth0
echo "del rc $?"
ip -color=never neigh show 10.0.2.51
arp -s 10.0.2.52 02:00:00:00:00:04
arp -n 10.0.2.52
arp -an | grep -e 2.50 -e 2.52 | sort
arp -d 10.0.2.52
arp -n 10.0.2.52
ping -c 1 -W 5 10.0.2.2 >/dev/null && ip -color=never neigh show 10.0.2.2
ip -color=never neigh flush dev eth0
echo "flush rc $?"
ip -color=never neigh show nud permanent
ip ntable change name arp_cache dev eth0 retrans 1500 queue 7
echo "ntable rc $?"
# How long one is reachable is random.
ip ntable show name arp_cache | sed 's/ reachable [0-9]*//; s/^ */ntable /'
echo "TEST PASS iptools"
