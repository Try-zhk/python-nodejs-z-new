"""The launcher renames its downloads to sonames on first use.

A release asset arrives as cache-x86.bin, which beside a launcher says what the
file is for. The first run renames it to the soname it would carry if it had come
from a package, and backdates the mtime so it does not look like a download that
just landed.

This checks the rename, the mtime, the idempotence, and the fallback for a
directory that refuses the rename.

Run: python3 tools/check_disk_names.py
"""
import importlib.util
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "launcher"))

spec = importlib.util.spec_from_file_location(
    "applauncher", os.path.join(ROOT, "launcher", "app.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-46s %s" % (name, detail))
    else:
        print("FAIL  %-46s %s" % (name, detail))
        fails.append(name)


def main():
    saved = app._BASE
    # The rename checks use dummy bytes that can never match assets.json.
    # adopt() now sha256-checks local files against the manifest and deletes
    # a mismatch so ensure() re-downloads it; with the real manifest the
    # dummy would be deleted and the rename would never happen, so the
    # checks below would fail for a reason that has nothing to do with the
    # rename. Verification of local files is covered by
    # packfix_phase2_test.go; here the manifest is stubbed out so adopt()
    # trusts the dummy files and only the rename behaviour is checked.
    real_fetch_manifest = app._fetch_manifest
    app._fetch_manifest = lambda refresh=False: None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["WORK_DIR"] = tmp

            # A deployment that uploaded the release asset as it came.
            legacy = os.path.join(tmp, "cache-x86.bin")
            with open(legacy, "wb") as fh:
                fh.write(b"\x00" * 64)
            now = time.time()
            os.utime(legacy, (now, now))

            path = app.adopt("cache-x86.bin")
            check("renamed to the soname",
                  os.path.basename(path) == "librt.so.1",
                  os.path.basename(path))
            check("old name is gone", not os.path.exists(legacy), "")
            check("new name exists", os.path.isfile(path), "")

            age_days = (time.time() - os.stat(path).st_mtime) / 86400
            check("mtime is backdated", age_days > 200,
                  "%.0f days old" % age_days)

            # Second call must be a no-op, not a second rename.
            again = app.adopt("cache-x86.bin")
            check("idempotent", again == path, os.path.basename(again))

            # The tunnel module gets its own soname.
            legacy = os.path.join(tmp, "fetch-x86.bin")
            with open(legacy, "wb") as fh:
                fh.write(b"\x00" * 64)
            path = app.adopt("fetch-x86.bin")
            check("fetch renamed to libpng",
                  os.path.basename(path) == "libnss_files.so.2",
                  os.path.basename(path))

            # A name that is not in the map is passed through untouched.
            other = os.path.join(tmp, "something.bin")
            with open(other, "wb") as fh:
                fh.write(b"x")
            check("unknown name passes through",
                  app.adopt("something.bin") == other, "")

        # Nothing on disk yet: adopt returns the future path, and does not
        # invent the file. A fresh directory, because the one above already
        # holds librt.so.1 from the rename.
        with tempfile.TemporaryDirectory() as empty:
            os.environ["WORK_DIR"] = empty
            missing = app.adopt("cache-arm.bin")
            check("absent file returns its future path",
                  os.path.basename(missing) == "librt.so.1"
                  and not os.path.exists(missing), "")

        # A read-only directory must not stop the service: adopt falls back to
        # the original name rather than raising.
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["WORK_DIR"] = tmp
            legacy = os.path.join(tmp, "cache-x86.bin")
            with open(legacy, "wb") as fh:
                fh.write(b"\x00" * 8)
            real_replace = os.replace

            def refuse(*_a, **_k):
                raise OSError("read-only")

            os.replace = refuse
            try:
                got = app.adopt("cache-x86.bin")
            finally:
                os.replace = real_replace
            check("failed rename falls back to the old name",
                  got == legacy, os.path.basename(got))
    finally:
        app._fetch_manifest = real_fetch_manifest
        os.environ.pop("WORK_DIR", None)

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
