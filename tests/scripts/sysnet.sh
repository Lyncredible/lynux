#!/bin/sh
# /proc/sys/net as Linux 7.0 lays it out: every directory with its entries
# and modes, the values that do not depend on the machine, per-interface
# conf and neigh directories for lo, and the checks on writes. Prints ABI
# lines compared against Linux (tests/compare-tools.sh). Interfaces other
# than lo are left out: the reference machine has none.
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd /proc/sys/net
ls_dir() {
    l=$(for f in "$1"/*; do
        case "${f##*/}" in eth*) continue ;; esac
        printf '%s:%s ' "${f##*/}" "$(stat -c %a "$f")"
    done)
    echo "ABI ls $1 $l"
}
ls_dir .
for d in $(find . -mindepth 1 -type d | sed 's|^\./||' | grep -v '/eth' | sort); do
    ls_dir "$d"
done
# Values sized from RAM or set from the network device.
skip=' core/bpf_jit_limit core/netdev_rss_key ipv4/tcp_mem ipv4/tcp_rmem ipv4/udp_mem ipv4/tcp_ehash_entries ipv4/udp_hash_entries ipv4/tcp_max_orphans ipv4/tcp_max_tw_buckets ipv4/tcp_max_syn_backlog ipv4/inet_peer_threshold '
for f in $(find . -type f | sed 's|^\./||' | grep -v '/eth' | sort); do
    case "$skip" in *" $f "*) continue ;; esac
    [ -r "$f" ] || { echo "ABI noread $f"; continue; }
    echo "ABI val $f $(tr '\t\n' '| ' < "$f")"
done

# Writes.
rc() { o=$("$@" 2>&1); r=$?; echo "$o rc=$r" | tr "\n" " "; }
w() { rc sh -c "echo '$2' > $1"; }
echo "ABI range $(w ipv4/ip_local_port_range '40000 39999') $(w ipv4/ip_local_port_range '500 600') $(w ipv4/ip_local_port_range '0 600') $(w ipv4/ip_local_port_range '40000 70000') $(w ipv4/ip_local_port_range '40000 40010') $(tr '\t' '|' < ipv4/ip_local_port_range)"
echo "ABI range-one $(w ipv4/ip_local_port_range '39000') $(tr '\t' '|' < ipv4/ip_local_port_range) $(w ipv4/ip_local_port_range '1 2 3')"
echo "ABI prot $(w ipv4/ip_unprivileged_port_start 39001) $(w ipv4/ip_unprivileged_port_start 70000) $(w ipv4/ip_unprivileged_port_start 80) $(cat ipv4/ip_unprivileged_port_start)"
echo "ABI ping $(w ipv4/ping_group_range '5 3') $(tr '\t' '|' < ipv4/ping_group_range) $(w ipv4/ping_group_range '0 4294967295') $(w ipv4/ping_group_range '0 4294967294') $(tr '\t' '|' < ipv4/ping_group_range)"
echo "ABI somaxconn $(w core/somaxconn -1) $(w core/somaxconn 100) $(cat core/somaxconn)"
echo "ABI cc $(w ipv4/tcp_congestion_control bbr9) $(w ipv4/tcp_congestion_control reno) $(cat ipv4/tcp_congestion_control)"
echo "ABI text $(w ipv4/ip_forward x) $(w ipv4/ip_forward 1) $(cat ipv4/ip_forward) $(w ipv4/conf/lo/rp_filter 2) $(cat ipv4/conf/lo/rp_filter) $(cat ipv4/conf/default/rp_filter)"
echo "ABI ro $(w ipv4/tcp_available_congestion_control reno) $(w ipv4/udp_hash_entries 5) $(rc cat ipv4/route/flush) $(w ipv4/route/flush 1)"
echo "ABI secret $(w ipv6/conf/lo/stable_secret nope) $(w ipv6/conf/lo/stable_secret 2001:db8::1) $(cat ipv6/conf/lo/stable_secret)"
echo "ABI user $(rc setpriv --reuid=2000 --regid=2000 --clear-groups sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward')"
echo "TEST PASS sysnet"
