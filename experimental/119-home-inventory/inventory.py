"""Fixture-only implementation of the bounded lock-name experiment.

All absolute-looking inputs start at a borrowed, private synthetic root FD.
There is no entry point for discovering or acting on real user homes.
"""

import ctypes
import errno
from itertools import islice
import os
import re
import stat
import sys
import time


LIMITS = dict(candidates=32, depth=64, path_bytes=4096, descriptors=40,
              entries=1024, total_entries=32768, home_ms=250, total_ms=5000)
LOCK_DIR = b"thread-writer-locks"
UNOBSERVED = object()
LOCK = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.lock", re.I | re.ASCII)


class Refusal(Exception):
    """Only fixed reason codes cross the fixture boundary."""


def components(value):
    if not isinstance(value, str) or not value.startswith("/") or len(value) > LIMITS["path_bytes"]:
        raise ValueError("invalid_path")
    if "\0" in value or "\ufffd" in value:
        raise ValueError("invalid_path")
    try:
        raw = value.encode("utf-8", "strict")
    except UnicodeError:
        raise ValueError("invalid_path") from None
    parts = raw[1:].removesuffix(b"/").split(b"/")
    if len(raw) > LIMITS["path_bytes"] or len(parts) > LIMITS["depth"] or any(
            item in (b"", b".", b"..") or len(item) > 255 for item in parts):
        raise ValueError("invalid_path")
    return parts


def identity(st):
    return st.st_dev, st.st_ino


def stamp(st):
    return (*identity(st), st.st_uid, st.st_mode, st.st_mtime_ns, st.st_ctime_ns)


def error_code(error):
    if isinstance(error, Refusal):
        return error.args[0]
    return {
        errno.ENOENT: "absent", errno.ELOOP: "symlink", errno.ENOTDIR: "not_directory",
        errno.EMFILE: "resource_limit", errno.ENFILE: "resource_limit",
        errno.EACCES: "denied", errno.EPERM: "denied", errno.ENOSYS: "unsupported",
        errno.EINVAL: "unsupported", errno.EXDEV: "unsupported", errno.EAGAIN: "raced",
    }.get(error.errno, "io_error")


class FixtureBoundary:
    def __init__(self, library, *, clock=time.monotonic, observe=lambda *args: None):
        self.lib = ctypes.CDLL(str(library), use_errno=True)
        self.lib.qualify_directory.argtypes = [ctypes.c_int, ctypes.c_int]
        self.lib.qualify_directory.restype = ctypes.c_int
        self.lib.open_component.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t]
        self.lib.open_component.restype = ctypes.c_int
        self.clock = clock
        self.observe = observe
        self.fds = set()

    def qualify(self, fd, owned):
        verdict = self.lib.qualify_directory(fd, owned)
        if verdict:
            raise Refusal("unsafe_directory" if verdict == 1 else "unsupported")

    def check(self):
        now = self.clock()
        if now >= self.end or now >= self.deadline:
            raise Refusal("budget")

    def reserve(self):
        self.check()
        # os.scandir(fd) owns one additional descriptor while iterating.
        if len(self.fds) >= LIMITS["descriptors"]:
            raise Refusal("budget")

    def close(self, fd):
        # Never retry a failed close on Linux. The number can be reused.
        self.fds.remove(fd)
        try:
            os.close(fd)
        except OSError:
            self.close_failed = True
            raise Refusal("close_failed") from None

    def child(self, parent, component, owned):
        self.reserve()
        self.qualify(parent, False)
        before = stamp(os.fstat(parent))
        self.observe("open", parent, component)
        self.check()
        fd = self.lib.open_component(parent, component, len(component))
        if fd < 0:
            code = ctypes.get_errno()
            if code in (errno.ENOENT, errno.ENOTDIR):
                current = os.fstat(parent)
                if not current.st_nlink or stamp(current) != before:
                    raise Refusal("raced")
                self.check()
            if code == errno.ENOTDIR:
                try:
                    mode = os.stat(component, dir_fd=parent, follow_symlinks=False).st_mode
                except FileNotFoundError:
                    raise Refusal("raced") from None
                if stat.S_ISLNK(mode):
                    raise Refusal("symlink")
                if stat.S_ISDIR(mode):
                    raise Refusal("raced")
            raise OSError(code, "component")
        self.fds.add(fd)
        try:
            self.qualify(fd, owned)
            self.observe("opened", fd, component)
            self.check()
            return fd
        except BaseException:
            self.close(fd)
            raise

    def walk(self, parts):
        current = self.root
        try:
            for index, name in enumerate(parts):
                child = self.child(current, name, index == len(parts) - 1)
                previous, current = current, child
                if previous != self.root:
                    self.close(previous)
            return current
        except BaseException:
            if current != self.root:
                self.close(current)
            raise

    def locks(self, home):
        self.qualify(home, True)
        try:
            return self.child(home, LOCK_DIR, True)
        except FileNotFoundError:
            return None

    def scan(self, fd, result):
        self.reserve()
        self.observe("scan", fd, None)
        device = os.fstat(fd).st_dev
        seen = set()
        with os.scandir(fd) as entries:
            while True:
                self.check()
                if result["examined"] >= LIMITS["entries"] or self.total >= LIMITS["total_entries"]:
                    raise Refusal("budget")
                entry = next(entries, None)
                if entry is None:
                    return
                result["examined"] += 1
                self.total += 1
                self.observe("entry", fd, None)
                try:
                    name = os.fsencode(entry.name).decode("utf-8", "strict")
                except UnicodeError:
                    raise Refusal("unsupported_name") from None
                if not LOCK.fullmatch(name):
                    continue
                if name != name.lower():
                    result["errors"].add("name_conflict")
                    continue
                if name in seen:
                    raise Refusal("raced")
                seen.add(name)
                self.check()
                self.observe("stat", fd, name)
                try:
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    raise Refusal("raced") from None
                if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1
                        or st.st_mode & 0o022 or st.st_dev != device):
                    result["errors"].add("unsafe_entry")
                    continue
                result["lockEntries"].append(dict(homeId=result["homeId"],
                                                   threadId=name[:-5], liveness="unverified"))

    def inspect(self, fd, result):
        locks = self.locks(fd)
        if locks is None:
            return None
        try:
            before = stamp(os.fstat(locks))
            try:
                self.scan(locks, result)
            except (Refusal, OSError) as error:
                result["errors"].add(error_code(error))
            return before
        finally:
            self.close(locks)

    def revalidate(self, parts, original, before, lock_stamp):
        self.check()
        self.observe("revalidate", original, None)
        fresh = self.walk(parts)
        try:
            if stamp(os.fstat(original)) != before or stamp(os.fstat(fresh)) != before:
                raise Refusal("raced")
            locks = self.locks(fresh)
            try:
                after = None if locks is None else stamp(os.fstat(locks))
                if after != lock_stamp:
                    raise Refusal("raced")
            finally:
                if locks is not None:
                    self.close(locks)
            self.check()
        finally:
            self.close(fresh)

    def inventory(self, anchor, default, environment=None, explicit=()):
        candidates = [("default", default)]
        if environment not in (None, ""):
            candidates.append(("environment", environment))
        candidates.extend(("explicit", value) for value in islice(explicit, LIMITS["candidates"] + 1))
        if len(candidates) > LIMITS["candidates"]:
            raise ValueError("candidate_limit")
        inputs = []
        for source, value in candidates:
            try:
                inputs.append((source, components(value)))
            except ValueError:
                if source == "explicit":
                    raise
                inputs.append((source, None))
        output = dict(complete=True, observationMode="lock_names_only", candidates=[], homes=[], errors=[])
        self.close_failed = False
        self.end = self.clock() + LIMITS["total_ms"] / 1000
        self.total = 0
        pins = {}
        remaining = {}
        by_path = {}
        absent_default = None
        try:
            if (sys.platform != "linux" or sys.getfilesystemencoding() != "utf-8" or
                    sys.getfilesystemencodeerrors() != "surrogateescape"):
                raise Refusal("unsupported")
            self.root = os.dup(anchor)
            self.fds.add(self.root)
            self.qualify(self.root, True)
            stopped = False
            for index, (source, parts) in enumerate(inputs):
                row = dict(index=index, source=source, status="not_scanned")
                output["candidates"].append(row)
                if stopped or self.clock() >= self.end:
                    output["complete"] = False
                    continue
                start = self.clock()
                self.deadline = start + LIMITS["home_ms"] / 1000
                try:
                    if parts is None:
                        raise Refusal("invalid_path")
                    spelling = tuple(parts)
                    if spelling in by_path:
                        home = pins[by_path[spelling]][0]
                        home["sources"].append(index)
                        row.update(status="observed", homeId=home["homeId"])
                        continue
                    fd = self.walk(parts)
                    try:
                        current = os.fstat(fd)
                    except OSError:
                        self.close(fd)
                        raise
                    key = identity(current)
                    if key in pins:
                        self.close(fd)
                        home = pins[key][0]
                    else:
                        home = dict(homeId=len(pins) + 1, sources=[], device=str(key[0]), inode=str(key[1]),
                                    examined=0, lockEntries=[], errors=set())
                        output["homes"].append(home)
                        pins[key] = (home, fd, stamp(current), UNOBSERVED)
                        try:
                            observed = self.inspect(fd, home)
                            pins[key] = (home, fd, stamp(current), observed)
                        except (Refusal, OSError) as error:
                            home["errors"].add(error_code(error))
                        if "resource_limit" in home["errors"]:
                            stopped = True
                    remaining[key] = remaining.get(key, LIMITS["home_ms"] / 1000) - (self.clock() - start)
                    by_path[spelling] = key
                    if remaining[key] <= 0:
                        home["errors"].add("budget")
                        home["lockEntries"].clear()
                    home["sources"].append(index)
                    row.update(status="observed", homeId=home["homeId"])
                except (Refusal, OSError) as error:
                    code = error_code(error)
                    if code == "absent" and self.clock() >= min(self.deadline, self.end):
                        code = "budget"
                    row["status"] = code
                    if code != "absent" or source != "default":
                        output["complete"] = False
                    else:
                        absent_default = parts, self.deadline - self.clock()
                    if code == "resource_limit":
                        stopped = True
            # Only default absence is allowed to contribute to completeness.
            if absent_default and not stopped:
                parts, allowance = absent_default
                self.deadline = self.clock() + allowance
                try:
                    self.close(self.walk(parts))
                    raise Refusal("raced")
                except FileNotFoundError:
                    pass
                except (Refusal, OSError) as error:
                    code = error_code(error)
                    stopped = code == "resource_limit"
                    output["complete"] = False
                    output["candidates"][0]["status"] = code if code in ("resource_limit", "budget") else "raced"
            for key, (home, fd, before, lock_stamp) in pins.items():
                validated = set()
                for index in home["sources"]:
                    if lock_stamp is UNOBSERVED:
                        home["lockEntries"].clear()
                        break
                    spelling = tuple(inputs[index][1])
                    if spelling in validated:
                        continue
                    start = self.clock()
                    self.deadline = start + remaining[key]
                    try:
                        if stopped:
                            raise Refusal("resource_limit")
                        self.revalidate(inputs[index][1], fd, before, lock_stamp)
                        validated.add(spelling)
                        remaining[key] -= self.clock() - start
                    except (Refusal, OSError) as error:
                        code = error_code(error)
                        output["candidates"][index]["validationError"] = code
                        if code == "resource_limit":
                            stopped = True
                        home["errors"].add(code if code in ("resource_limit", "budget") else "raced")
                        # Even a time limit here leaves path stability unproved.
                        home["lockEntries"].clear()
                        break
                if home["errors"] & {"raced", "resource_limit"}:
                    home["lockEntries"].clear()
                home["errors"] = sorted(home["errors"])
                home["lockEntries"].sort(key=lambda item: item["threadId"])
                home["status"] = "partial" if home["errors"] else "complete"
                if home["errors"]:
                    output["complete"] = False
                    for index in home["sources"]:
                        output["candidates"][index]["status"] = "partial"
        except (Refusal, OSError) as error:
            output.update(complete=False, candidates=[
                dict(index=i, source=source, status=error_code(error))
                for i, (source, _) in enumerate(inputs)], homes=[])
        finally:
            for fd in list(self.fds):
                try:
                    self.close(fd)
                except Refusal:
                    continue
        if self.close_failed:
            output["complete"] = False
            output["errors"].append("close_failed")
            for home in output["homes"]:
                home.update(status="partial", lockEntries=[])
                for index in home["sources"]:
                    output["candidates"][index]["status"] = "partial"
        return output
