#!/bin/sh
# Virtual terminals and the PS/2 keyboard (booted with console=tty0
# console=ttyS0). The host types (QMP) after "vt ready": a command, Ctrl-C,
# Alt+F2; the screens are checked through /dev/vcs*.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C
fail() { echo "FAIL: $*"; exit 1; }
mount -t proc proc /proc 2>/dev/null
V=/tests/vt
screen() { dd if=/dev/vcs$1 ibs=80 cbs=80 conv=unblock 2>/dev/null; }
# Whether "sleep 31" (typed on tty1) runs.
sleeping() {
  for p in /proc/[0-9]*; do
    [ "$(tr '\0' ' ' < $p/cmdline 2>/dev/null)" = "sleep 31 " ] && return 0
  done
  return 1
}
# Wait for text on a screen (up to 10 s).
waitfor() {
  i=0
  while ! screen $1 | grep -q "$2"; do
    i=$((i + 1)); [ $i -gt 200 ] && { screen $1; fail "no '$2' on tty$1"; }
    sleep 0.05
  done
}
# Boot messages are on tty1 (console=tty0).
screen 1 | grep -q "Lynux .* booting" || { screen 1; fail "boot log"; }
[ "$($V active)" = 1 ] || fail "active $($V active)"
[ "$($V kbtype)" = 2 ] || fail kbtype
[ "$($V size)" = "25 80" ] || fail "size $($V size)"
# Escape sequences: clear, position, colour (bold red: VGA 0x0c).
printf '\033[2J\033[5;10HXY\033[1;31mR\033[0m\033[2;1Habc\033[1D\033[K' > /dev/tty3
[ "$(dd if=/dev/vcs3 bs=1 skip=329 count=3 2>/dev/null)" = XYR ] || { screen 3; fail "cup"; }
[ "$(dd if=/dev/vcsa3 bs=1 skip=$((4 + 2 * 331 + 1)) count=1 2>/dev/null | od -An -tx1 | tr -d ' ')" = 0c ] || fail "sgr"
[ "$(screen 3 | sed -n 2p | tr -d ' ')" = ab ] || fail "el: $(screen 3 | sed -n 2p)"
# Scrolling: 30 lines on a 25-line screen.
printf '\033[2J\033[H' > /dev/tty4
for i in $(seq 1 30); do echo "line $i"; done > /dev/tty4
[ "$(screen 4 | sed -n 1p | tr -d ' ')" = line7 ] || { screen 4; fail scroll; }
# UTF-8 box drawing to code page 437.
printf '\033[H\342\224\214\342\224\200\n' > /dev/tty5
[ "$(dd if=/dev/vcs5 bs=1 count=2 2>/dev/null | od -An -tx1 | tr -d ' ')" = dac4 ] || fail utf8
echo "escapes ok"
# A full-screen program (TERM=linux): vim shows this file on tty3.
if command -v vim > /dev/null; then
  setsid -f sh -c 'exec env TERM=linux HOME=/tmp vim -u NONE -i NONE -c redraw -c "sleep 1" -c "q!" /tests/vt.sh <>/dev/tty3 >&0 2>&1'
  waitfor 3 '^#!/bin/sh'
  waitfor 3 '"/tests/vt.sh"'
  echo "vim ok"
fi
# A shell on tty1 for the keyboard (setsid -f, not "&": a shell starts
# background commands with SIGINT ignored).
setsid -f sh -c 'exec env TERM=linux PS1="vt1\$ " HOME=/tmp bash --norc --noprofile -i <>/dev/tty1 >&0 2>&1'
waitfor 1 'vt1\$'
echo "vt ready"
waitfor 1 'kb42'
echo "typed ok"
# Ctrl-C (sent once the sleep runs in the foreground) interrupts it: the
# shell sees status 130.
i=0
until sleeping; do i=$((i + 1)); [ $i -gt 200 ] && fail "sleep 31 not started"; sleep 0.05; done
echo "sleeping"
i=0
while sleeping; do i=$((i + 1)); [ $i -gt 200 ] && fail "ctrl-c did not interrupt"; sleep 0.05; done
echo "interrupted"
waitfor 1 'int130'
echo "ctrl-c ok"
# Alt+F2 switched to tty2.
$V wait 2
[ "$($V active)" = 2 ] || fail "alt-f2"
[ "$(cksum < /dev/vcs)" = "$(cksum < /dev/vcs2)" ] || fail "vcs is not the active screen"
$V activate 1
[ "$($V active)" = 1 ] || fail "activate"
echo "switch ok"
echo "TEST PASS vt"
