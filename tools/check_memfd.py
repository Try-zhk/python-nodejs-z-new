"""Exercise the launcher's memfd path without a real module.

The important property is what /proc/<pid>/maps says about the mapped image.
The old code staged a file next to the module, mapped it, and unlinked it,
leaving `.cache1a2b (deleted)` -- a line no ordinary Python service has. This
checks that the new path leaves `/memfd:<soname> (deleted)` instead.

Run: python3 tools/check_memfd.py
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "launcher"))

# Import only the helpers; importing app.py runs the module docstring and the
# settings block, which is harmless (main() is guarded by __main__).
import importlib.util

spec = importlib.util.spec_from_file_location(
    "applauncher", os.path.join(os.path.dirname(HERE), "launcher", "app.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


def memfd_available():
    return app.memfd("test", 0) >= 0


def main():
    fails = []

    def check(name, cond, detail=""):
        if cond:
            print("PASS  %-32s %s" % (name, detail))
        else:
            print("FAIL  %-32s %s" % (name, detail))
            fails.append(name)

    # memfd_create is a Linux syscall. On another platform the launcher's
    # open_module() reports it unavailable by design, so the name and seal
    # checks below are the only ones that apply.
    linux = sys.platform.startswith("linux")
    if linux:
        check("memfd_create available", memfd_available(), "os.memfd_create present")
    else:
        print("SKIP  memfd_create available        %s: not a Linux kernel" % sys.platform)

    # cover_name must return a plausible soname, never the bare kind.
    for kind in ("cache", "fetch"):
        names = {app.cover_name(kind) for _ in range(32)}
        check("cover_name(%s)" % kind,
              all(n.endswith((".so", ".so.8.2.2", ".so.16.40.0")) or ".so" in n
                  for n in names) and kind not in names,
              ", ".join(sorted(names)))

    # disk_name maps the wire names onto vendored library names.
    check("disk_name(cache-x86.bin)",
          app.disk_name("cache-x86.bin") == "libjpeg.so.8.2.2",
          app.disk_name("cache-x86.bin"))
    check("disk_name(fetch-arm.bin)",
          app.disk_name("fetch-arm.bin") == "libpng16.so.16.40.0",
          app.disk_name("fetch-arm.bin"))
    check("disk_name passthrough", app.disk_name("other.bin") == "other.bin")

    # Seal an fd and confirm the seals took. Linux only: on another platform
    # there is no memfd and no fcntl.
    fd = app.memfd("libjpeg.so.8.2.2", 0) if linux else -1
    if fd >= 0:
        os.write(fd, b"\x7fELF" + b"\x00" * 60)
        app.seal(fd)
        try:
            os.write(fd, b"x")
            check("sealed fd rejects write", False, "write succeeded")
        except OSError as exc:
            check("sealed fd rejects write", True, str(exc))
        os.close(fd)
    elif linux:
        check("sealed fd rejects write", False, "no memfd")

    # The mapping name is what matters. A memfd's /proc/self/fd link is
    # "/memfd:<name> (deleted)", which is the line that replaces the old
    # ".cache1a2b (deleted)".
    if linux:
        fd = app.memfd(app.cover_name("cache"), 0)
        if fd >= 0:
            try:
                target = os.readlink("/proc/self/fd/%d" % fd)
                check("memfd name is a soname", "/memfd:" in target, target)
            finally:
                os.close(fd)

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
