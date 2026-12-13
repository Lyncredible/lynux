#!/bin/sh
# libcap's setcap/getcap/capsh: file capabilities at exec, ambient
# capabilities across setuid+exec, securebits.
set -e
fail() { echo "FAIL: $*"; exit 1; }
cp /bin/cat /tmp/pcat
echo secret > /tmp/secret
chmod 600 /tmp/secret
setcap cap_dac_read_search,cap_net_raw+ep /tmp/pcat
g=$(getcap /tmp/pcat)
[ "$g" = "/tmp/pcat cap_dac_read_search,cap_net_raw=ep" ] || fail "getcap: $g"
echo "getcap ok"
# nobody reads a root-only file through the file's capability.
out=$(capsh --user=nobody -- -c '/tmp/pcat /tmp/secret; grep CapEff /proc/self/status')
case "$out" in secret*CapEff:*0000000000000000) ;; *) fail "fcap read: $out" ;; esac
capsh --user=nobody -- -c 'cat /tmp/secret' 2>/dev/null && fail "plain cat read the secret"
echo "file caps ok"
# Ambient capability kept across setuid to nobody and exec.
amb=$(capsh --caps="cap_net_raw+eip cap_setpcap,cap_setuid,cap_setgid+ep" --keep=1 --user=nobody --addamb=cap_net_raw -- -c 'grep -E "CapAmb|CapEff" /proc/self/status | tr -d "\t" | tr "\n" " "')
[ "$amb" = "CapEff:0000000000002000 CapAmb:0000000000002000 " ] || fail "ambient: $amb"
echo "ambient ok"
# Securebits: noroot leaves root without capabilities after exec.
sb=$(capsh --secbits=0x1 -- -c 'grep CapEff /proc/self/status | tr -d "\t"')
[ "$sb" = "CapEff:0000000000000000" ] || fail "noroot: $sb"
capsh --print | grep -q "^Securebits: 00/0x0/1'b0" || fail "capsh --print: $(capsh --print | grep Securebits)"
echo "securebits ok"
# A write drops the capability; setcap -r removes it.
setcap cap_net_raw+ep /tmp/pcat
echo >> /tmp/pcat
[ -z "$(getcap /tmp/pcat)" ] || fail "write kept the capability"
setcap cap_net_raw+ep /tmp/pcat
setcap -r /tmp/pcat
[ -z "$(getcap /tmp/pcat)" ] || fail "setcap -r"
echo "TEST PASS captools"
