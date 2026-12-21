#!/bin/sh
# More top-level /proc files: as Linux 7.0's.
mount -t proc proc /proc 2>/dev/null
cd /proc
for f in dma fb mdstat latency_stats bootconfig schedstat sysrq-trigger kmsg; do echo "$f $(stat -c '%A %s %h' $f)"; done
for f in dma fb mdstat latency_stats bootconfig; do sed "s/^/$f: /" $f; done
echo "latency_stats write: $(echo 0 > latency_stats; echo $?)"
sed -n '1p' schedstat
echo "schedstat timestamp: $(sed -n 's/^timestamp \([0-9]*\)$/ok/p' schedstat)"
echo "schedstat cpu lines: $(grep -cE '^cpu[0-9]+( [0-9]+){9}$' schedstat)"
grep '^domain' schedstat | sed 's/^/schedstat: /'
echo "sysrq write: $(echo h > sysrq-trigger; echo $?)"
echo "sysrq read: $(cat sysrq-trigger 2>&1 >/dev/null | sed 's/.*: //')"
echo "kmsg read: $(timeout 5 head -c1 kmsg | wc -c)"
for d in acpi driver fs fs/ext4 fs/jbd2 fs/nfsd; do echo "$d $(stat -c '%A %h' $d): $(ls -f $d | tr '\n' ' ')"; done
echo "acpi/wakeup $(stat -c %A acpi/wakeup)"
sed 's/^/wakeup: /' acpi/wakeup
echo "wakeup write: $(echo LID0 > acpi/wakeup; echo $?)"
echo "driver/rtc $(stat -c %A driver/rtc)"
sed 's/^/rtc: /;s/[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/HH:MM:SS/;s/[0-9]\{4\}-[0-9][0-9]-[0-9][0-9]$/YYYY-MM-DD/' driver/rtc
echo "TEST PASS proctop2"
