#!/bin/sh
# /proc/net files compared with Linux (compare-tools.sh): counter names,
# fixed headers and layouts. Values that depend on traffic are left out.
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc 2>/dev/null
n=/proc/self/net
one() { tr '\n' ' '; }
for p in TcpExt IpExt MPTcpExt; do
    echo "ABI netstat $p $(grep "^$p: [A-Z]" $n/netstat | md5sum | cut -c1-12) $(grep -c "^$p:" $n/netstat)"
done
echo "ABI netstat-values $(awk 'NR%2==0 {print NF}' $n/netstat | one)"
echo "ABI snmp6 $(awk '{print $1}' $n/snmp6 | md5sum | cut -c1-12) $(sed 's/[0-9]*$//' $n/snmp6 | sort -u | awk '{print length($0)}' | sort -u | one)"
echo "ABI psched $(cat $n/psched)"
echo "ABI softnet $(awk '{print NF}' $n/softnet_stat | sort -u) $(head -1 $n/softnet_stat | wc -c)"
for f in arp udplite udplite6 icmp icmp6 rt_cache route; do
    echo "ABI header $f $(head -1 $n/$f | md5sum | cut -c1-12)"
done
echo "ABI ptype $(grep -v mctp $n/ptype | one)"
for f in ip6_flowlabel ip6_mr_cache ip6_mr_vif ip_mr_cache ip_mr_vif mcfilter mcfilter6 wireless xfrm_stat rt_acct anycast6; do
    echo "ABI file $f $(md5sum < $n/$f | cut -c1-12) $(wc -c < $n/$f)"
done
echo "ABI connector $(head -1 $n/connector)"
# Lynux has no MPTCP, XDP, MCTP or UDP-Lite sockets.
echo "ABI protocols $(grep -Eiv '^(MPTCP|XDP|MCTP|UDP-?LITE)' $n/protocols | md5sum | cut -c1-12)"
echo "TEST PASS proc-net"
