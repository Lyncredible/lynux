#!/bin/sh
# /proc/net's dev_snmp6, netfilter and stat directories: as Linux 7.0's.
mount -t proc proc /proc 2>/dev/null
cd /proc/net
echo "net has $(ls -f | grep -cxE 'dev_snmp6|netfilter|stat') dirs"
for d in dev_snmp6 netfilter stat; do echo "$d nlink $(stat -c %h $d) mode $(stat -c %A $d)"; done
echo "dev_snmp6 has lo: $(ls dev_snmp6 | grep -cx lo)"
echo "netfilter: $(ls -f netfilter | tr '\n' ' ')"
echo "stat: $(ls -f stat | tr '\n' ' ')"
sed 's/^/lo: /;s/\t/<T>/g' dev_snmp6/lo
sed 's/^/nf_log:/' netfilter/nf_log
sed 's/^/ndisc_cache: /' stat/ndisc_cache
sed 's/^/rt_cache: /' stat/rt_cache
echo "arp_cache: $(head -1 stat/arp_cache)"
echo "arp_cache lines: $(wc -l < stat/arp_cache)"
echo "TEST PASS procnetdirs"
