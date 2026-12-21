#!/bin/sh
# The layout of /proc files that programs parse: which keys each holds, in
# order, and how many fields; per-process files read for a fresh `sleep`.
# Values that depend on the machine, time or pids are left out. Prints ABI
# lines compared against Linux (tests/compare-tools.sh).
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
one() { tr '\n' ' '; }
keys() { [ -r "$1" ] && cut -d: -f1 "$1" | one || echo missing; }
cols() { [ -r "$1" ] && awk '{print NF}' "$1" | uniq -c | awk '{print $1"x"$2}' | one || echo missing; }

for f in meminfo vmstat; do
    echo "ABI keys $f $(awk '{print $1}' /proc/$f | sed 's/:$//' | one)"
done
echo "ABI keys stat $(awk '{print $1}' /proc/stat | grep -v '^cpu[0-9]' | one)"
echo "ABI cols stat-cpu $(grep '^cpu ' /proc/stat | awk '{print NF}')"
echo "ABI cols loadavg $(awk '{print NF}' /proc/loadavg) $(cut -d' ' -f4 /proc/loadavg | sed 's/[0-9]*/N/g')"
echo "ABI cols uptime $(awk '{print NF}' /proc/uptime)"
echo "ABI cols swaps $(head -1 /proc/swaps | tr -s ' \t' ' ')"
# vmx flags (VMX capabilities) are not reported yet (task 112).
echo "ABI keys cpuinfo $(awk -F'\t*:' '/^$/{exit} {print $1}' /proc/cpuinfo | grep -v '^vmx flags' | one)"
echo "ABI head modules $(wc -l < /proc/modules 2>/dev/null || echo missing)"
echo "ABI keys pressure $(for f in /proc/pressure/*; do echo "${f##*/}:$(cut -d' ' -f1,2 $f | sed 's/=[0-9.]*//' | one)"; done | one)"
echo "ABI head interrupts $(awk '{print $1}' /proc/interrupts | grep -v '^[0-9]' | grep -v '^CPU' | one)"
echo "ABI head softirqs $(awk 'NR>1{print $1}' /proc/softirqs | one) $(head -1 /proc/softirqs | cut -c1-20 | wc -c)"
echo "ABI buddyinfo $(awk '{print $4, NF}' /proc/buddyinfo | one) $(awk '{print $1, $2, $3, length($0)}' /proc/buddyinfo | sort -u | one)"
echo "ABI pagetypeinfo $(stat -c %a /proc/pagetypeinfo) $(sed 's/ *[0-9][0-9]*/ N/g' /proc/pagetypeinfo | md5sum | cut -c1-12) $(wc -l < /proc/pagetypeinfo)"
echo "ABI pageblocks $(awk '/^Node 0, zone/ {s = 0; for (i = 5; i <= NF; i++) s += $i; print $4, s}' /proc/pagetypeinfo | one)"
# Lynux has no PCI bus windows or BARs; the legacy ports and RAM's
# kernel sections are compared, and zeroed addresses for other users.
echo "ABI ioports $(stat -c %a /proc/ioports) $(sed 's/^ *[0-9a-f]*-[0-9a-f]* : //' /proc/ioports | grep -Ex 'dma1|pic1|timer0|timer1|keyboard|rtc0|dma page reg|pic2|dma2|fpu|vga\+|serial|PCI conf1' | sort | one)"
echo "ABI iomem $(stat -c %a /proc/iomem) $(grep -E ': (System RAM|Kernel .*)$' /proc/iomem | sed 's/^\( *\)[0-9a-f]*-[0-9a-f]* : /\1/; s/ /_/g' | uniq | one)"
for f in iomem ioports; do
    echo "ABI $f user $(setpriv --reuid=2000 --regid=2000 --clear-groups cat /proc/$f | sed 's/^ *//; s/ : .*//' | sort -u | one)"
done
echo "ABI zoneinfo $(sed 's/[0-9][0-9]*/N/g' /proc/zoneinfo | md5sum | cut -c1-12) $(grep -c '^Node' /proc/zoneinfo)"
echo "ABI slabinfo $(stat -c %a /proc/slabinfo) $(head -2 /proc/slabinfo | md5sum | cut -c1-12) $(awk 'NR>2{print NF}' /proc/slabinfo | sort -u | one)"
echo "ABI slab-caches $(grep -E '^(UDPv6|TCPv6|UDP|TCP|sock_inode_cache|shmem_inode_cache|filp|files_cache|signal_cache|sighand_cache|task_struct|pid|mm_struct|kmem_cache) ' /proc/slabinfo | awk '{print $1, $4, $5, $6, $8, $9, $10, $11, $12}' | one)"
echo "ABI slab-task $(awk '$1 == "task_struct" {print ($2 > 0), ($3 >= $2), ($3 % $5 == 0)}' /proc/slabinfo)"
echo "ABI consoles $(cat /proc/consoles)"
echo "ABI execdomains $(cat -A /proc/execdomains)"
echo "ABI tty-drivers $(grep -Ev '^(serial|unknown|dbc_serial|ttyprintk|max310x) ' /proc/tty/drivers | md5sum | cut -c1-12)"
echo "ABI tty-ldisc $(head -1 /proc/tty/ldiscs)"
echo "ABI tty-dir $(stat -c '%n %a' /proc/tty/* | one)"
echo "ABI devices-head $(head -1 /proc/devices) $(grep -c '^Block devices:' /proc/devices)"
echo "ABI keys sysvipc $(head -1 /proc/sysvipc/shm | tr -s ' ' | sed 's/^ //')"
echo "ABI keys net-dev $(head -2 /proc/net/dev | tail -1 | tr -s ' ')"
echo "ABI keys net-snmp $(awk '{print $1}' /proc/net/snmp | uniq | one)"
echo "ABI head net-tcp $(head -1 /proc/net/tcp | tr -s ' ' | sed 's/^ //')"
echo "ABI head net-unix $(head -1 /proc/net/unix)"

sleep 100 &
p=/proc/$!
sleep 0.2
echo "ABI keys status $(keys $p/status)"
echo "ABI cols stat $(awk '{print NF}' $p/stat)"
echo "ABI cols statm $(awk '{print NF}' $p/statm)"
echo "ABI keys io $(keys $p/io)"
echo "ABI keys limits $(cut -c1-26 $p/limits | sed 's/ *$//' | one)"
echo "ABI limits-units $(cut -c69- $p/limits | sed 's/ *$//' | one)"
echo "ABI keys smaps_rollup $(tail -n +2 $p/smaps_rollup | cut -d: -f1 | one)"
echo "ABI keys smaps-vma $(awk 'NR>1 && /^[0-9a-f]+-/{exit} NR>1{print $1}' $p/smaps | sed 's/:$//' | one)"
echo "ABI cols maps $(awk '{print NF}' $p/maps | sort -u | one)"
echo "ABI keys sched $(sed -n '3,$p' $p/sched | awk -F: '{print $1}' | awk '{print $1}' | one)"
echo "ABI cols schedstat $(awk '{print NF}' $p/schedstat)"
echo "ABI keys fdinfo0 $(keys $p/fdinfo/0)"
echo "ABI keys mountinfo-cols $(awk '{print NF}' $p/mountinfo | sort -u | one)"
echo "ABI keys mountstats $(head -1 $p/mountstats | awk '{print $1, $3, $5, $7}')"
echo "ABI ls pid $(ls $p | one)"
echo "ABI ls pid-task $(ls $p/task/* | one)"
kill $!
echo "TEST PASS proc-files"
