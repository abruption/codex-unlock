"""Linux-only, unprivileged, synthetic qualification for issue 119."""

import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from inventory import LIMITS, FixtureBoundary, components, identity  # noqa: E402

THREAD = "01a089e8-3731-7202-ba68-0f4b0a3b2711"
NAME = THREAD + ".lock"
LOCKS = "thread-writer-locks"


def fd_count():
    return len(os.listdir("/proc/self/fd"))


class InventoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(os.umask, os.umask(0o077))
        if sys.platform != "linux" or os.geteuid() == 0:
            raise RuntimeError("requires unprivileged Linux")
        caps = next(line for line in Path("/proc/self/status").read_text().splitlines()
                    if line.startswith("CapEff:"))
        if int(caps.split()[1], 16) & 6:
            raise RuntimeError("requires no DAC override or read-search capability")
        parent = os.environ.get("RESEARCH_TMP_ROOT", "/tmp")
        cls.temp = tempfile.TemporaryDirectory(prefix="codex-inventory-", dir=parent)
        cls.addClassCleanup(cls.temp.cleanup)
        cls.library = Path(cls.temp.name) / "dirfd.so"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
                        str(HERE / "dirfd.c"), "-o", str(cls.library)],
                       env={"PATH": "/usr/bin:/bin", "TMPDIR": cls.temp.name}, check=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="codex-homes-", dir=self.temp.name)
        self.addCleanup(temp.cleanup)
        self.outside = Path(temp.name) / "outside"
        self.outside.mkdir(mode=0o700)
        (self.outside / NAME).write_bytes(b"outside")
        self.canary = identity(self.outside.stat())
        self.root = Path(temp.name) / "anchor"
        self.root.mkdir(mode=0o700)
        self.anchor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.addCleanup(os.close, self.anchor)
        self.trace = []
        self.boundary = FixtureBoundary(self.library, observe=self.record)
        self.assertEqual(self.boundary.lib.qualify_directory(self.anchor, True), 0,
                         "requires qualified case-sensitive ext directory and ACL visibility")

    def record(self, op, fd, name):
        key = identity(os.fstat(fd))
        self.assertNotEqual(key, self.canary, "reached the outside directory")
        self.trace.append((op, key, name))

    def home(self, name, entry=NAME):
        directory = self.root / name / LOCKS
        directory.mkdir(parents=True, mode=0o700)
        if entry:
            (directory / entry).write_bytes(b"synthetic")
        return directory

    def collect(self, *args, **kwargs):
        count = fd_count()
        try:
            return self.boundary.inventory(self.anchor, *args, **kwargs)
        finally:
            self.assertEqual(self.boundary.fds, set())
            self.assertEqual(fd_count(), count)
            os.fstat(self.anchor)

    def test_same_uuid_is_scoped_to_verified_home_and_native_files_are_untouched(self):
        one = self.home(".codex")
        two = self.home("orca/example")
        three = self.home("custom")
        for path in [one, two, three]:
            (path / ".coordination.lock").write_bytes(b"private")
            (path.parent / "auth.json").write_bytes(b"private")
            (path.parent / "sessions").mkdir()
        files = [p for p in self.root.rglob("*") if p.is_file()]

        def snapshot():
            return [(identity(p.stat()), p.stat().st_mtime_ns, p.read_bytes()) for p in files]

        before = snapshot()
        with (one / NAME).open("rb") as holder, (one / NAME).open("rb") as probe:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.collect("/.codex", "/custom", ["/.codex/", "/orca/example"])
            with self.assertRaises(BlockingIOError):
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertTrue(result["complete"], result)
        self.assertEqual([h["sources"] for h in result["homes"]], [[0, 2], [1], [3]])
        for index, h in enumerate(result["homes"], 1):
            self.assertEqual(h["lockEntries"], [dict(homeId=index, threadId=THREAD, liveness="unverified")])
            self.assertEqual(h["examined"], 2)
        self.assertEqual(before, snapshot())
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("safeToUnlock", json.dumps(result))
        for op, _, name in self.trace:
            if op == "open":
                self.assertIn(name, (b".codex", b"custom", b"orca", b"example", LOCKS.encode()))
            if op == "stat":
                self.assertEqual(name, NAME)

    def test_invalid_usage_before_io_and_implicit_absence(self):
        for path in ("relative", "/", "/a/../b", "/a//b", "/a/.", "/a\0", "/\ud800",
                     "/\ufffd", "/" + "x" * 256, "/x" * 65, "/\u00e9" * 2048):
            with self.assertRaises(ValueError):
                self.collect("/none", explicit=[path])
        with self.assertRaises(ValueError):
            self.collect("/none", explicit=["/same"] * 32)
        self.assertFalse(self.trace)
        self.assertEqual(len(components("/x" * 64)), 64)
        self.assertEqual(len(components(("/" + "a" * 255) * 16)), 16)
        with self.assertRaises(ValueError):
            components(("/" + "a" * 255) * 16 + "/")
        self.assertTrue(self.collect("/absent", "")["complete"])
        self.assertFalse(self.collect("/absent", "/missing")["complete"])
        self.assertFalse(self.collect("/absent", "relative")["complete"])
        (self.root / "empty").mkdir()
        result = self.collect("/empty")
        self.assertTrue(result["complete"])
        self.assertEqual(result["homes"][0]["examined"], 0)

    def test_native_component_boundary_and_symlink_refusals(self):
        for value in (b"", b".", b"..", b"a/b", b"x\0y", b"a" * 256):
            self.assertEqual(self.boundary.lib.open_component(self.anchor, value, len(value)), -1)
            self.assertEqual(ctypes.get_errno(), errno.EINVAL)
        (self.root / "linked").symlink_to(self.outside)
        (self.root / "dangling").symlink_to(self.root / "absent")
        (self.root / "file").touch()
        (self.root / "inside").mkdir()
        (self.root / "inside" / LOCKS).symlink_to(self.outside)
        result = self.collect("/linked", "/dangling", ["/file", "/inside"])
        self.assertFalse(result["complete"])
        self.assertEqual([item["status"] for item in result["candidates"]],
                         ["symlink", "symlink", "not_directory", "partial"])
        self.assertEqual(result["homes"][0]["errors"], ["symlink"])
        self.assertEqual(result["homes"][0]["lockEntries"], [])
        self.assertFalse(any(op == "scan" for op, _, _ in self.trace))

    def test_uuid_variants_and_nonregular_entries_do_not_authorize_rows(self):
        one = self.home("upper", NAME.upper())
        (one / "unrelated").touch()
        self.home("symlink", None).joinpath(NAME).symlink_to(self.outside / NAME)
        self.home("directory", None).joinpath(NAME).mkdir()
        hard = self.home("linked")
        os.link(hard / NAME, hard / "alias")
        self.home("writable").joinpath(NAME).chmod(0o666)
        os.mkfifo(self.home("pipe", None) / NAME)
        result = self.collect("/upper", "/symlink", ["/directory", "/linked", "/writable", "/pipe"])
        self.assertFalse(result["complete"])
        self.assertEqual(result["homes"][0]["errors"], ["name_conflict"])
        self.assertEqual(result["homes"][0]["examined"], 2)
        for item in result["homes"][1:]:
            self.assertEqual(item["errors"], ["unsafe_entry"])
            self.assertEqual(item["lockEntries"], [])

    def test_invalid_bytes_stop_the_home_without_disclosing_the_name(self):
        directory = self.home("bad", None)
        with open(os.fsencode(directory) + b"/private-\xff", "xb"):
            pass
        result = self.collect("/bad")
        self.assertFalse(result["complete"])
        self.assertEqual(result["homes"][0]["errors"], ["unsupported_name"])
        self.assertNotIn("private", json.dumps(result))

    def test_entry_cap_includes_unrelated_names_and_allows_later_homes(self):
        full = self.home("full", None)
        for i in range(1024):
            (full / str(i)).touch()
        self.home("later")
        for count in (1024, 1025):
            result = self.collect("/full", "/later")
            a, b = result["homes"]
            self.assertEqual(a["examined"], 1024, count)
            self.assertIn("budget", a["errors"])
            self.assertEqual(b["status"], "complete")
            self.assertFalse(result["complete"])
            (full / str(count)).touch()

    def test_permission_loss_and_invalid_acl_profile(self):
        self.home("denied")
        (self.root / "denied").chmod(0)
        self.addCleanup((self.root / "denied").chmod, 0o700)
        self.assertEqual(self.collect("/denied")["candidates"][0]["status"], "denied")
        writable = self.home("writable")
        writable.chmod(0o777)
        self.assertIn("unsafe_directory", self.collect("/writable")["homes"][0]["errors"])
        acl_dir = self.home("acl")
        # A restrictive, nontrivial ACL on a newly created scratch directory.
        entries = [(1, 7, -1), (2, 0, 65534), (4, 0, -1), (16, 0, -1), (32, 0, -1)]
        acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHi", *entry) for entry in entries)
        os.setxattr(acl_dir, "system.posix_acl_access", acl)
        self.assertIn("unsupported", self.collect("/acl")["homes"][0]["errors"])

    def test_replacement_and_permission_change_discard_rows(self):
        for phase in ("open", "entry", "revalidate"):
            directory = self.home(phase)
            fired = False

            def observe(op, fd, name):
                nonlocal fired
                self.record(op, fd, name)
                if not fired and op == phase and (op != "open" or name == LOCKS.encode()):
                    fired = True
                    if phase == "revalidate":
                        directory.chmod(0o777)
                    else:
                        directory.rename(self.outside / phase)
                        directory.symlink_to(self.outside)

            self.boundary.observe = observe
            result = self.collect("/" + phase)
            self.assertTrue(fired)
            self.assertFalse(result["complete"])
            self.assertEqual(result["homes"][0]["lockEntries"], [])
            if phase != "open":
                self.assertIn("raced", result["homes"][0]["errors"])

    def test_duplicate_after_rename_fails_revalidation_of_the_original(self):
        self.home("first")
        moved = False

        def observe(op, fd, name):
            nonlocal moved
            self.record(op, fd, name)
            if not moved and op == "open" and name == b"second":
                (self.root / "first").rename(self.root / "second")
                moved = True

        self.boundary.observe = observe
        result = self.collect("/first", "/second")
        self.assertEqual(len(result["homes"]), 1)
        self.assertEqual(result["candidates"][0]["validationError"], "absent")
        self.assertEqual(result["homes"][0]["sources"], [0, 1])
        self.assertEqual(result["homes"][0]["errors"], ["raced"])
        self.assertEqual(result["homes"][0]["lockEntries"], [])

    def test_low_fd_faults_are_bounded_and_close_owned_descriptors(self):
        self.home("one")
        self.home("two")
        for code in (errno.EMFILE, errno.ENFILE):
            for target in ("os.scandir", "inventory.FixtureBoundary.child"):
                with mock.patch(target, side_effect=OSError(code, "private-marker")):
                    result = self.collect("/one", "/two")
                self.assertFalse(result["complete"])
                self.assertEqual(result["candidates"][1]["status"], "not_scanned")
                self.assertIn("resource_limit", json.dumps(result))
                self.assertNotIn("private-marker", json.dumps(result))

    def test_clock_caps_are_cooperative(self):
        self.home("first")
        self.home("second")
        for elapsed in (0.25, 5.0):
            now = 0.0

            def observe(op, fd, name):
                nonlocal now
                self.record(op, fd, name)
                if op == "entry":
                    now = elapsed

            self.boundary.clock = lambda: now
            self.boundary.observe = observe
            result = self.collect("/first", "/second")
            self.assertFalse(result["complete"])
            self.assertIn("budget", result["homes"][0]["errors"])
            self.assertEqual(result["candidates"][1]["status"], "observed" if elapsed < 5 else "not_scanned")

    def test_case_sensitive_profile_and_descriptor_ceiling(self):
        names = ["Mixed", "mixed"] + [f"nested/{i}" for i in range(30)]
        for name in names:
            self.home(name)
        count = fd_count()
        peaks = []

        def measure(op, fd, name):
            self.record(op, fd, name)
            peaks.append(fd_count() - count)

        self.boundary.observe = measure
        result = self.collect("/Mixed", "/mixed", ["/" + name for name in names[2:]])
        self.assertTrue(result["complete"])
        self.assertEqual(len(result["homes"]), 32)
        self.assertLessEqual(max(peaks), 40)
        self.assertGreaterEqual(max(peaks), 33)

    def test_detach_restore_never_redirects_enumeration(self):
        directory = self.home("aba")
        original = identity(directory.stat())
        moved = self.outside / "moved"
        fired = False

        def swap(op, fd, name):
            nonlocal fired
            self.record(op, fd, name)
            if op == "entry" and not fired:
                fired = True
                directory.rename(moved)
                directory.symlink_to(self.outside)
            if op == "stat":
                self.assertEqual(identity(os.fstat(fd)), original)
                directory.unlink()
                moved.rename(directory)

        self.boundary.observe = swap
        result = self.collect("/aba")
        self.assertTrue(fired)
        self.assertTrue(directory.is_dir())
        self.assertFalse(directory.is_symlink())
        self.assertIn(("stat", original, NAME), self.trace)
        # Observation of changed timestamps depends on filesystem granularity.
        # Either way the metadata read used the original directory descriptor.
        if not result["complete"]:
            self.assertIn("raced", result["homes"][0]["errors"])
            self.assertEqual(result["homes"][0]["lockEntries"], [])

    def test_effective_foreign_file_owner_and_lossless_inode_with_injected_stat(self):
        self.home("one")
        real_stat = os.stat

        def foreign(path, **kwargs):
            st = real_stat(path, **kwargs)
            if path == NAME:
                values = list(st)
                values[4] = os.geteuid() + 1
                return os.stat_result(values)
            return st

        with mock.patch("os.stat", side_effect=foreign):
            result = self.collect("/one")
        self.assertEqual(result["homes"][0]["errors"], ["unsafe_entry"])
        self.assertEqual(result["homes"][0]["lockEntries"], [])
        large = 2 ** 53 + 13
        with mock.patch("inventory.identity", side_effect=lambda st: (st.st_dev, large)):
            result = self.collect("/one")
        self.assertEqual(result["homes"][0]["inode"], str(large))

    def test_home_time_limit_includes_final_revalidation(self):
        self.home("one")
        now = 0.0

        def timed(op, fd, name):
            nonlocal now
            self.record(op, fd, name)
            if op in ("entry", "revalidate"):
                now += 0.15

        self.boundary.clock = lambda: now
        self.boundary.observe = timed
        result = self.collect("/one")
        self.assertFalse(result["complete"])
        self.assertIn("budget", result["homes"][0]["errors"])
        self.assertEqual(result["homes"][0]["lockEntries"], [])

    def test_a_later_deadline_does_not_change_an_earlier_terminal_error(self):
        self.home("unsafe").chmod(0o777)
        self.home("later")
        now = 0.0

        def delayed(op, fd, name):
            nonlocal now
            self.record(op, fd, name)
            if op == "entry":
                now = 6.0

        self.boundary.clock = lambda: now
        self.boundary.observe = delayed
        earlier, later = self.collect("/unsafe", "/later")["homes"]
        self.assertEqual(earlier["errors"], ["unsafe_directory"])
        self.assertEqual(later["errors"], ["budget"])

    def test_aliases_share_the_home_time_limit(self):
        self.home("same")
        self.home("independent")
        now = 0.0

        def delayed(op, fd, name):
            nonlocal now
            self.record(op, fd, name)
            if op == "open" and name == b"same":
                now += 0.15

        self.boundary.clock = lambda: now
        self.boundary.observe = delayed
        home, later = self.collect("/same", "/same", ["/same/"] * 18 + ["/independent"])["homes"]
        self.assertEqual(home["sources"], list(range(20)))
        self.assertEqual(sum(op == "open" and name == b"same" for op, _, name in self.trace), 2)
        self.assertEqual(later["status"], "complete")
        self.assertEqual(home["errors"], ["budget"])
        self.assertEqual(home["lockEntries"], [])

    def test_fd_exhaustion_after_pinning_refuses_provisional_results(self):
        self.home("first")
        self.home("second")

        def exhaust(op, fd, name):
            self.record(op, fd, name)
            if op == "open" and name == b"second":
                raise OSError(errno.EMFILE, "synthetic")

        self.boundary.observe = exhaust
        result = self.collect("/first", "/second", ["/third"])
        self.assertEqual([c["status"] for c in result["candidates"]], ["partial", "resource_limit", "not_scanned"])
        self.assertEqual(result["homes"][0]["lockEntries"], [])

    def test_ancestor_ownership_and_write_boundaries(self):
        allowed = self.boundary.lib.directory_owner_allowed
        allowed.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_int]
        allowed.restype = ctypes.c_int
        self.assertEqual(allowed(0, 1000, 0), 1)
        self.assertEqual(allowed(0, 1000, 1), 0)
        for final in (0, 1):
            self.assertEqual(allowed(1001, 1000, final), 0)
            self.assertEqual(allowed(1000, 1000, final), 1)
            self.assertEqual(allowed(0, 0, final), 0)
        self.home("public/child")
        (self.root / "public").chmod(0o775)
        self.assertEqual(self.collect("/public/child")["candidates"][0]["status"], "unsafe_directory")
        self.home("direct")
        (self.root / "direct").chmod(0o775)
        self.assertEqual(self.collect("/direct")["candidates"][0]["status"], "unsafe_directory")

    def test_late_default_appearance_cannot_be_a_complete_absence(self):
        self.home("later")

        def create(op, fd, name):
            self.record(op, fd, name)
            if op == "entry":
                self.home("default")

        self.boundary.observe = create
        result = self.collect("/default", "/later")
        self.assertFalse(result["complete"])
        self.assertEqual(result["candidates"][0]["status"], "raced")

    def test_rechecking_absence_cannot_outlive_the_home_budget(self):
        original = self.boundary.lib.open_component
        now = 0.0

        def delayed(*args):
            nonlocal now
            result = original(*args)
            now += 0.15
            return result

        self.boundary.clock = lambda: now
        with mock.patch.object(self.boundary.lib, "open_component", side_effect=delayed):
            result = self.collect("/missing")
        self.assertFalse(result["complete"])
        self.assertEqual(result["candidates"][0]["status"], "budget")

    def test_scandir_must_reserve_its_duplicate_descriptor(self):
        self.home("one")
        with mock.patch.dict(LIMITS, descriptors=3):
            item, = self.collect("/one")["homes"]
        self.assertIn("budget", item["errors"])
        self.assertEqual(item["lockEntries"], [])
        self.assertFalse(any(op == "scan" for op, _, _ in self.trace))

    def test_failed_close_drops_rows_and_attempts_all_other_descriptors(self):
        self.home("one")
        real_close = os.close
        for fail_at in (1, 4):
            calls = 0

            def fail_once(fd):
                nonlocal calls
                calls += 1
                real_close(fd)
                if calls == fail_at:
                    raise OSError(errno.EIO, "private-marker")

            with mock.patch("os.close", side_effect=fail_once):
                result = self.collect("/one")
            self.assertGreater(calls, fail_at)
            self.assertFalse(result["complete"])
            self.assertIn("close_failed", result["errors"])
            self.assertEqual(result["homes"][0]["lockEntries"], [])
            self.assertNotIn("private-marker", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
