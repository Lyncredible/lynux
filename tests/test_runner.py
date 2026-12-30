"""Check test registration, selection and exit status without booting QEMU."""
import contextlib
import io
import os
import tempfile
import unittest
from unittest.mock import patch

import run


class RunnerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        for p in (patch.object(run, "ROOT", temp.name),
                  patch.object(run, "TIMES", os.path.join(temp.name, "times")), patch.dict(run.TESTS, clear=True),
                  patch.dict(os.environ, LYNUX_LIVE="0")):
            p.start()
            self.addCleanup(p.stop)

    def invoke(self, *argv):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            try:
                code = run.main(argv)
            except SystemExit as e:
                code = e.code
        return code, output.getvalue()

    def test_duplicate(self):
        run.test("probe", "", ["first"])
        with self.assertRaisesRegex(ValueError, "duplicate test name: probe"):
            run.test("probe", "", ["second"])
        self.assertEqual(run.TESTS["probe"]["expect"], ["first"])

    def test_empty_selection(self):
        run.test("probe", "")
        code, output = self.invoke("-k", "typo")
        self.assertEqual(code, 2)
        self.assertIn("no tests ran", output)

    def test_missing_images(self):
        run.test("initrd", "", initrd="missing.cpio")
        run.test("disk", "", needs="build/missing.cpio")
        code, output = self.invoke()
        self.assertEqual(code, 1)
        self.assertIn("2 failed", output)

    @patch.object(run, "slim_initrd", side_effect=AssertionError("unexpected repack"))
    @patch.object(run, "boot_test", return_value=(True, "ok"))
    def test_exact_image(self, boot, slim):
        run.test("probe", "quiet", initrd="default.cpio", needs="default.cpio")
        run.test("another-probe", "")
        image = os.path.join(run.ROOT, "same.cpio")
        with open(image, "wb") as f:
            f.write(b"test")
        code, output = self.invoke("--image", "probe", image)
        self.assertEqual(code, 0, output)
        boot.assert_called_once()
        self.assertEqual(boot.call_args.args[0], "probe")
        self.assertEqual(boot.call_args.args[-1], image)
        self.assertEqual(run.TESTS["probe"]["initrd"], "default.cpio")
        self.assertEqual(self.invoke("--image", "unknown", image)[0], 2)
        self.assertEqual(self.invoke("--image", "probe", "missing.cpio")[0], 1)
        self.assertEqual(self.invoke("--image", "probe", image, "-k", "probe")[0], 2)

    def test_programs(self):
        # Of the test programs, only those a test names are in its image.
        run.test("one", "init=/tests/one")
        run.test("sh", "init=/bin/sh -- /tests/a.sh", script=[("$", "/tests/two x\n")])
        os.makedirs(os.path.join(run.ROOT, "tests/user"))
        with open(os.path.join(run.ROOT, "tests/user/one.c"), "w") as f:
            f.write('execl("/tests/three", 0);')
        self.assertEqual(run.programs(run.TESTS["one"]), ({"one", "three"}, False))
        self.assertEqual(run.programs(run.TESTS["sh"]), ({"a.sh", "two"}, True))

    def test_skips_alone_do_not_pass(self):
        run.test("optional", "", needs=os.path.join(run.ROOT, "tool"))
        run.test("online", "", live=True)
        code, output = self.invoke()
        self.assertEqual(code, 2)
        self.assertIn("2 skipped", output)

    @patch.object(run, "run_qemu", return_value=("ok", "", run.QEMU_PASS))
    def test_selection(self, boot):
        run.test("offline", "", ["ok"])
        run.test("online", "", ["ok"], live=True)
        code, output = self.invoke()
        self.assertEqual(code, 0)
        self.assertIn("1 passed, 1 skipped, 0 failed", output)
        self.assertEqual(boot.call_count, 1)
        code, output = self.invoke("--live")
        self.assertEqual(code, 0)
        self.assertIn("[PASS] online", output)
        self.assertNotIn("offline", output)
        self.assertEqual(boot.call_count, 2)

    @patch.object(run, "run_qemu", return_value=("wrong", "", run.QEMU_PASS))
    def test_missing_output(self, boot):
        run.test("probe", "", ["expected"])
        code, output = self.invoke()
        self.assertEqual(code, 1)
        self.assertIn("missing=['expected']", output)

    def test_exact_output(self):
        run.test("probe", "", ["one", "two"])

        def passes(output):
            with patch.object(run, "run_qemu", return_value=(output, "qemu: warning", run.QEMU_PASS)):
                return self.invoke()[0] == 0

        self.assertTrue(passes("boot\r\none\r\n\r\ntwo\r\nend\r\n"))
        between, longer = "one\nmore\ntwo\n", "one\ntwo and more\n"
        self.assertFalse(passes(between))
        self.assertFalse(passes(longer))
        self.assertFalse(passes("not one\ntwo\n"))
        with patch.object(run, "LOOSE", {"probe"}):
            self.assertTrue(passes(between))
            self.assertTrue(passes(longer))
            self.assertFalse(passes("two\none\n"))


if __name__ == "__main__":
    unittest.main()
