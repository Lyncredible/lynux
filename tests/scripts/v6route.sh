#!/bin/sh
# /proc/net/ipv6_route and rt6_stats with only lo's ::1: as Linux 7.0's.
mount -t proc proc /proc 2>/dev/null
echo 1 2>/dev/null >/proc/sys/net/ipv6/conf/eth0/disable_ipv6
sed 's/^/ipv6_route /' /proc/net/ipv6_route
# How many eth0 lost depends on the time.
sed 's/^/rt6_stats /; s/ [^ ]*$//' /proc/net/rt6_stats
echo "TEST PASS v6route"
