"""Test suites needing generated artifacts (built by tests/build.sh)."""


def register(test):
    test("vfs", "test=vfs", ["TEST PASS vfs"], initrd="build/vfs.cpio")
    test("hello", "init=/bin/hello", ["TEST PASS hello"], initrd="build/user.cpio")
    test("basic", "init=/bin/basic", ["TEST PASS basic"], initrd="build/user.cpio")
    test("dynamic", "init=/bin/sh -- /tests/dyn.sh", ["TEST PASS dynamic"], initrd="build/rootfs-base.cpio")
