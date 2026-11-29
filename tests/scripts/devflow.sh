#!/bin/sh
# Developer workflow: git (branch/merge/rebase), parallel make of a C project,
# python unittest, all on an ext3 disk when one is attached.
set -e
export HOME=/root LANG=C.UTF-8
fail() { echo "DEV-FAIL $*"; exit 1; }
W=/tmp/dev
if [ -b /dev/vda ]; then mkdir -p /mnt && mount -t ext3 /dev/vda /mnt && W=/mnt/dev; fi
mkdir -p $W && cd $W
git config --global user.name lynux && git config --global user.email lynux@localhost
git config --global init.defaultBranch main
git init -q repo && cd repo
for i in 1 2 3 4 5 6 7 8; do
  printf 'int f%d(int x){return x+%d;}\n' $i $i > f$i.c
done
printf '#include <stdio.h>\n' > main.c
for i in 1 2 3 4 5 6 7 8; do printf 'int f%d(int);\n' $i >> main.c; done
printf 'int main(){int s=0;' >> main.c
for i in 1 2 3 4 5 6 7 8; do printf 's=f%d(s);' $i >> main.c; done
printf 'printf("sum %%d\\n",s);}\n' >> main.c
printf 'OBJS=$(patsubst %%.c,%%.o,$(wildcard *.c))\nprog: $(OBJS)\n\tgcc -o $@ $^\n%%.o: %%.c\n\tgcc -O2 -c -o $@ $<\nclean:\n\trm -f *.o prog\n' > Makefile
printf '*.o\nprog\n' > .gitignore
git add -A && git commit -qm initial
make -s -j4
[ "$(./prog)" = "sum 36" ] || fail make "$(./prog)"
# Branch, change, merge; rebase another branch.
git checkout -qb feature
sed -i 's/x+1;/x+101;/' f1.c && git commit -qam "f1 +100"
git checkout -q main
sed -i 's/x+8;/x+1008;/' f8.c && git commit -qam "f8 +1000"
git merge -q --no-edit feature
git checkout -qb topic HEAD~1 && sed -i 's/x+2;/x+2002;/' f2.c && git commit -qam "f2"
git rebase -q main
git checkout -q main && git merge -q --ff-only topic
make -s -j4
[ "$(./prog)" = "sum 3136" ] || fail merged "$(./prog)"
[ "$(git log --oneline | wc -l)" = 5 ] || fail log "$(git log --oneline)"
git status --porcelain | grep -q . && fail dirty
git gc -q && git fsck --no-progress >/dev/null
echo "git+make ok"
# Python unittest with a temp dir and subprocesses.
cat > test_x.py <<'PY'
import unittest, subprocess, tempfile, os, json
class T(unittest.TestCase):
    def test_prog(self):
        self.assertEqual(subprocess.run(["./prog"], capture_output=True, text=True).stdout, "sum 3136\n")
    def test_files(self):
        with tempfile.TemporaryDirectory(dir=".") as d:
            p = os.path.join(d, "a.json")
            json.dump({"k": list(range(5))}, open(p, "w"))
            self.assertEqual(json.load(open(p))["k"][-1], 4)
    def test_git(self):
        out = subprocess.check_output(["git", "rev-list", "--count", "HEAD"], text=True)
        self.assertEqual(out.strip(), "5")
unittest.main()
PY
python3 test_x.py 2>&1 | tail -1 | grep -qx OK || fail unittest
echo "python unittest ok"
cd / && [ "$W" = /mnt/dev ] && umount /mnt
echo "TEST PASS devflow"
