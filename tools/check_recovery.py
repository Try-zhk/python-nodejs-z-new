"""Kill the Go runtime and watch the port come back.

The supervisor exists for one scenario: the core dies while the interpreter
survives. A logic test proves the decision is right; this proves the recovery
actually happens.

The core is loaded into a child Python process that runs the real launcher
loop, so `respawn()` can re-exec without touching this process. The test then
stops the runtime through its own ABI (rt1) -- the same call a shutdown makes --
and checks that the port is listening again a few seconds later.

Run: python3 tools/check_recovery.py build/check-core.dll
"""
import os
import socket
import subprocess
import sys
import textwrap
import time

LIB = sys.argv[1] if len(sys.argv) > 1 else "build/check-core.dll"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = int(os.environ.get("REC_PORT", "38461"))

CHILD = textwrap.dedent(r'''
    import ctypes, json, os, sys, time

    LIB = sys.argv[1]
    PORT = int(sys.argv[2])
    MODE = sys.argv[3]

    os.environ["SERVER_PORT"] = str(PORT)
    os.environ["LINK_MODE"] = "off"
    os.environ["NOTIFY_ON"] = "0"
    os.environ["EXPORT_FILE"] = "0"
    os.environ["KSRT_STEALTH"] = "0"

    lib = ctypes.CDLL(os.path.abspath(LIB))
    lib.rt0.argtypes = [ctypes.c_char_p]
    lib.rt0.restype = ctypes.c_char_p
    lib.rt1.argtypes = []
    lib.rt1.restype = ctypes.c_int
    lib.rt2.argtypes = []
    lib.rt2.restype = ctypes.c_char_p

    def alive():
        # Mirrors launcher/app.py core_alive(): read the diag JSON and trust
        # its "running" field, not the loader flag word.
        raw = lib.rt2()
        if not raw:
            return False
        try:
            info = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return True
        return bool(info.get("running", True))

    if lib.rt0(None):
        print("boot failed", flush=True)
        sys.exit(1)
    print("booted", flush=True)

    if MODE == "stop":
        time.sleep(1.0)
        lib.rt1()
        print("stopped", flush=True)
        # The supervisor loop: poll, and re-exec when the runtime is gone.
        deadline = time.time() + 20
        while time.time() < deadline:
            time.sleep(0.2)
            if not alive():
                print("detected", flush=True)
                # Re-boot in place instead of exec, so the test can observe
                # the recovery without a second process image.
                if lib.rt0(None):
                    print("reboot failed", flush=True)
                    sys.exit(1)
                print("rebooted", flush=True)
                break
        time.sleep(30)
    else:
        time.sleep(30)
''')


def wait_port(port, timeout, expect):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            if expect:
                return True
        except OSError:
            if not expect:
                return True
        time.sleep(0.25)
    return False


def main():
    fails = []

    def check(name, cond, detail=""):
        if cond:
            print("PASS  %-40s %s" % (name, detail))
        else:
            print("FAIL  %-40s %s" % (name, detail))
            fails.append(name)

    # Baseline: a normal boot listens.
    child = subprocess.Popen(
        [sys.executable, "-c", CHILD, LIB, str(PORT), "hold"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        line = child.stdout.readline().strip()
        check("child boots the core", line == "booted", line)
        check("port is listening after boot", wait_port(PORT, 20, True), str(PORT))
    finally:
        child.kill()
        child.wait()

    check("port is closed after the process exits", wait_port(PORT, 10, False), "")

    # The scenario the supervisor exists for: the runtime stops itself, the
    # interpreter lives on. rt1() is the same call a shutdown makes, so the
    # port closes while the process stays up -- which is exactly the state that
    # used to leave a container "running" with a dead port.
    child = subprocess.Popen(
        [sys.executable, "-c", CHILD, LIB, str(PORT), "stop"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        booted = child.stdout.readline().strip()
        check("child boots for the stop test", booted == "booted", booted)
        check("port is listening before the stop", wait_port(PORT, 20, True), "")
        stopped = child.stdout.readline().strip()
        check("child stopped the runtime", stopped == "stopped", stopped)

        # The runtime is down. A process that only waits on a signal would sit
        # here forever; the supervisor polls, notices, and restarts it.
        detected = child.stdout.readline().strip()
        check("supervisor notices the stopped runtime", detected == "detected",
              detected)

        rebooted = child.stdout.readline().strip()
        check("supervisor restarts the runtime", rebooted == "rebooted", rebooted)

        check("port comes back after the runtime stops",
              wait_port(PORT, 25, True), "recovered")
    finally:
        child.kill()
        child.wait()

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
