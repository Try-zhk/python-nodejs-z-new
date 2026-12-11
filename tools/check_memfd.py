"""Exercise the launcher's memfd path without a real module.

Rewritten for the Dec-10 launcher: the old version tested ``app.memfd()``,
``app.cover_name()`` and ``app.seal()``, none of which exist any more. What
the launcher does now lives in ``stage_module()`` (unseal, ELF check, memfd
with seals, temp-file fallback) plus the two small helpers ``_memfd_name()``
and ``_seal()`` -- those are what this checks:

  * the memfd names are the fixed vendored sonames (``librt.so.1`` /
    ``libnss_files.so.2``), not random cover names: fixed is the design
    (launcher/app.py:459-466, "名字用真的库名，和磁盘上那份对得上"), so
    this asserts the mapping instead of sampling for randomness;
  * ``disk_name()`` maps the wire names onto the same sonames;
  * a sealed memfd rejects further writes and shows up in /proc/self/fd as
    ``/memfd:<soname> (deleted)`` -- the line that replaces the old
    ``.cache1a2b (deleted)`` staging file;
  * ``stage_module()`` end to end on a self-made sealed fixture (built here
    with tools/seal_module.seal, so no built product is needed): memfd path
    seals, temp-file fallback path (memfd unavailable) writes next to the
    fixture and is removed by ``release_module()``;
  * a blob that does not unseal to an ELF is refused, not mapped.

Run: python3 tools/check_memfd.py
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "launcher"))
sys.path.insert(0, HERE)

# Import only the helpers; importing app.py runs the module docstring and the
# settings block, which is harmless (main() is guarded by __main__).
import importlib.util

spec = importlib.util.spec_from_file_location(
    "applauncher", os.path.join(ROOT, "launcher", "app.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

import seal_module  # noqa: E402  (tools/, for the self-made fixture)

FAKE_ELF = b"\x7fELF" + b"\x00" * 4096
MASTER = bytes(range(32))


def main():
    fails = []

    def check(name, cond, detail=""):
        if cond:
            print("PASS  %-32s %s" % (name, detail))
        else:
            print("FAIL  %-32s %s" % (name, detail))
            fails.append(name)

    # Fixed sonames, by design (see the module docstring): the name has to
    # match the file on disk, so there is nothing to randomise.
    for kind, want in (("cache", "librt.so.1"),
                       ("fetch", "libnss_files.so.2"),
                       ("lib", "librt.so.1"),
                       ("unknown-kind", "librt.so.1")):
        check("_memfd_name(%s)" % kind,
              app._memfd_name(kind) == want, app._memfd_name(kind))

    # disk_name maps the wire names onto vendored library names.
    for wire, want in (("cache-x86.bin", "librt.so.1"),
                       ("cache-arm.bin", "librt.so.1"),
                       ("fetch-x86.bin", "libnss_files.so.2"),
                       ("fetch-arm.bin", "libnss_files.so.2"),
                       ("other.bin", "other.bin")):
        check("disk_name(%s)" % wire,
              app.disk_name(wire) == want, app.disk_name(wire))

    linux = sys.platform.startswith("linux")
    if not linux:
        print("SKIP  memfd checks: not a Linux kernel (%s)" % sys.platform)
        print("\n%d failed" % len(fails))
        return 0 if not fails else 1

    check("memfd_create available",
          getattr(os, "memfd_create", None) is not None,
          "os.memfd_create present")

    # Seal an fd and confirm the seals took. Direct _seal() call, no module.
    fd = os.memfd_create(app._memfd_name("cache"),
                         os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        os.write(fd, FAKE_ELF)
        app._seal(fd)
        try:
            os.write(fd, b"x")
            check("sealed fd rejects write", False, "write succeeded")
        except OSError as exc:
            check("sealed fd rejects write", True, str(exc))
        target = os.readlink("/proc/self/fd/%d" % fd)
        check("memfd name is a soname", target == "/memfd:librt.so.1 (deleted)",
              target)
    finally:
        os.close(fd)

    # stage_module() end to end on a self-made sealed fixture.
    os.environ["MODULE_KEY"] = MASTER.hex()
    tmp = tempfile.mkdtemp(prefix="memfdcheck-")
    try:
        blob, _, _ = seal_module.seal(FAKE_ELF, MASTER, level=3)
        fixture = os.path.join(tmp, "cache-x86.bin")
        with open(fixture, "wb") as fh:
            fh.write(blob)

        staged = app.stage_module(fixture, "cache")
        try:
            check("stage_module uses a memfd", "fd" in staged,
                  "keys: %s" % sorted(staged))
            if "fd" in staged:
                fd = staged["fd"]
                check("staged plain is the ELF", staged.get("plain") == FAKE_ELF,
                      "%d bytes" % len(staged.get("plain") or b""))
                target = os.readlink("/proc/self/fd/%d" % fd)
                check("staged memfd name is a soname",
                      target == "/memfd:librt.so.1 (deleted)", target)
                try:
                    os.write(fd, b"x")
                    check("staged fd is sealed", False, "write succeeded")
                except OSError as exc:
                    check("staged fd is sealed", True, str(exc))
                app.release_module(staged)
                try:
                    os.fstat(fd)
                    check("release_module closes the fd", False, "fd still open")
                except OSError:
                    check("release_module closes the fd", True, "closed")
        except Exception:
            app.release_module(staged)
            raise

        # A blob that does not unseal to an ELF is refused, not mapped.
        bad, _, _ = seal_module.seal(b"not an elf at all", MASTER, level=3)
        bad_path = os.path.join(tmp, "bad.bin")
        with open(bad_path, "wb") as fh:
            fh.write(bad)
        try:
            app.stage_module(bad_path, "cache")
            check("non-ELF blob is refused", False, "no error raised")
        except ValueError as exc:
            check("non-ELF blob is refused", True, str(exc))

        # Fallback path: no memfd_create, so a temp file next to the fixture.
        real_memfd_create = getattr(os, "memfd_create", None)
        try:
            os.memfd_create = None
            staged = app.stage_module(fixture, "cache")
            try:
                path = staged.get("path", "")
                check("fallback stages a temp file", bool(path), path)
                if path:
                    check("fallback name is a dotfile",
                          os.path.basename(path).startswith("."),
                          os.path.basename(path))
                    check("fallback file holds the ELF",
                          open(path, "rb").read() == FAKE_ELF, "")
                    app.release_module(staged)
                    check("release_module removes the temp file",
                          not os.path.exists(path), path)
            except Exception:
                app.release_module(staged)
                raise
        finally:
            if real_memfd_create is None:
                del os.memfd_create
            else:
                os.memfd_create = real_memfd_create
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
        os.environ.pop("MODULE_KEY", None)

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
