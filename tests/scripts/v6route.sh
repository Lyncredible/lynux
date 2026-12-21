#!/bin/sh
# /proc/net/ipv6_route and rt6_stats with only lo's ::1: as Linux 7.0's.
mount -t proc proc /proc 2>/dev/null
sed 's/^/ipv6_route /' /proc/net/ipv6_route
sed 's/^/rt6_stats /' /proc/net/rt6_stats
echo "TEST PASS v6route"
