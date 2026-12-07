"""Does the launcher notice a dead core and bring the port back?

The core is a Go runtime inside the Python process. When it dies on its own --
a panic, a fatal runtime error, an OOM kill of the process -- the interpreter is
still there but nothing is listening. The panel then shows a container that is
"running" with a port that refuses connections, which is a worse state than a
clean crash because it looks like a broken deployment rather than a restarting
one.

`respawn()` re-execs the launcher so the port comes back. This checks the
decision logic without needing to kill a real Go runtime:

  * core_alive() must report True while the shim answers;
  * respawn() must be suppressed when KSRT_SUPERVISE=0;
  * the supervisor loop must be reachable (no signal.pause() that never
    returns).

Run: python3 tools/check_supervisor.py
"""
import json
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "launcher"))

import importlib.util

spec = importlib.util.spec_from_file_location(
    "applauncher", os.path.join(ROOT, "launcher", "app.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-44s %s" % (name, detail))
    else:
        print("FAIL  %-44s %s" % (name, detail))
        fails.append(name)


class FakeProbe:
    """Mimics a ctypes function: settable prototype, callable, may raise."""

    def __init__(self, payload):
        self.payload = payload
        self.calls = 0
        self.restype = None
        self.argtypes = None

    def __call__(self):
        self.calls += 1
        if self.payload is _RAISES:
            raise RuntimeError("library torn down")
        return self.payload


_RAISES = object()


class FakeShim:
    """Stands in for the loaded core: rt2 returns the diag JSON."""

    def __init__(self, running=True):
        doc = json.dumps({"running": running, "port": 3000})
        self.probe = FakeProbe(doc.encode())
        self.rt2 = self.probe

    @property
    def calls(self):
        return self.probe.calls


class BrokenShim:
    """rt2 raises: the library has been unloaded."""

    def __init__(self):
        self.rt2 = FakeProbe(_RAISES)


class EmptyShim:
    """rt2 returns nothing: the runtime never started or has stopped."""

    def __init__(self):
        self.rt2 = FakeProbe(None)


def main():
    # 1. A running runtime is reported alive, through the diag JSON.
    shim = FakeShim(running=True)
    check("core_alive() when running=true", app.core_alive(shim) is True,
          "%d probe(s)" % shim.calls)

    # 2. A stopped runtime is reported dead. This is the case the old
    #    jpeg_std_error probe got wrong: the loader flag stays non-zero after
    #    rt1(), so it could not tell "serving" from "not serving".
    shim = FakeShim(running=False)
    check("core_alive() when running=false", app.core_alive(shim) is False, "")

    # 3. A shim whose probe raises means the library is gone.
    check("core_alive() when the probe raises",
          app.core_alive(BrokenShim()) is False, "")

    # 4. A shim that returns no document means nothing is serving.
    check("core_alive() when the probe returns nothing",
          app.core_alive(EmptyShim()) is False, "")

    # 5. A shim without either name is treated as alive: absence of the symbol
    #    is not evidence of death, and respawning on it would loop.
    check("core_alive() without a probe symbol",
          app.core_alive(types.SimpleNamespace()) is True, "")

    # 4. respawn() honours KSRT_SUPERVISE=0 by doing nothing.
    calls = []
    real_execv = os.execv
    os.execv = lambda *a, **k: calls.append(a)
    try:
        os.environ["KSRT_SUPERVISE"] = "0"
        app.respawn(["app.py"], ROOT)
        check("respawn() suppressed by KSRT_SUPERVISE=0", not calls,
              "%d exec(s)" % len(calls))

        # 5. And execs when supervision is on.
        del os.environ["KSRT_SUPERVISE"]
        app.respawn(["app.py"], ROOT)
        check("respawn() execs when enabled", len(calls) == 1,
              "%d exec(s)" % len(calls))
        if calls:
            argv = calls[0][1]
            check("respawn() keeps the interpreter", argv[0] == sys.executable,
                  argv[0])
            check("respawn() keeps the original argv", argv[1:] == ["app.py"],
                  str(argv[1:]))
    finally:
        os.execv = real_execv
        os.environ.pop("KSRT_SUPERVISE", None)

    # 6. The main loop must poll, not block forever on a signal.
    src = open(os.path.join(ROOT, "launcher", "app.py"), encoding="utf-8").read()
    check("main loop does not end in signal.pause()",
          "signal.pause()" not in src.replace("signal.pause() returns", ""),
          "no bare pause" if "signal.pause()" not in src else "pause still present")
    check("main loop calls core_alive", "core_alive(core)" in src, "")
    check("main loop calls respawn", "respawn(sys.argv" in src, "")

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
