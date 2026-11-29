"""Test suites needing generated artifacts (built by tests/build.sh)."""


def register(test):
    test("vfs", "test=vfs", ["TEST PASS vfs"], initrd="build/vfs.cpio")
