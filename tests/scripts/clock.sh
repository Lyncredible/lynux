#!/bin/sh
# Setting the time with standard tools: date -s, hwclock (RTC), python.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C TZ=UTC
fail() { echo "FAIL: $*"; exit 1; }
mount -t proc proc /proc 2>/dev/null
orig=$(date +%s)
date -u -s "2031-05-06 07:08:09" >/dev/null || fail "date -s"
case $(date -u "+%Y-%m-%d %H:%M") in "2031-05-06 07:08") ;; *) fail "date: $(date -u)" ;; esac
echo "date ok"
# System time to the RTC and back.
hwclock --systohc --utc || fail systohc
hwclock --show --utc | grep -q "^2031-05-06 07:0[89]" || fail "show: $(hwclock --show --utc)"
date -u -s "2032-01-01 00:00:00" >/dev/null
hwclock --hctosys --utc || fail hctosys
[ "$(date -u +%Y-%m)" = 2031-05 ] || fail "hctosys: $(date -u)"
echo "hwclock ok"
python3 -c '
import time
time.clock_settime(time.CLOCK_REALTIME, 2000000000.5)
t = time.time()
assert 2000000000 <= t < 2000000005, t
try:
    time.clock_settime(time.CLOCK_MONOTONIC, 1.0)
    raise SystemExit("monotonic settable")
except OSError as e:
    assert e.errno == 22
' || fail python
echo "python ok"
date -u -s "@$orig" >/dev/null && hwclock --systohc --utc
echo "TEST PASS clocktools"
