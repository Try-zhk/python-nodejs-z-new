"""The launcher and the core must agree on whether the tunnel is on.

Two decisions are made from the same variables: the core decides whether to
start the connector, the launcher decides whether to fetch it at all. If they
disagree, the launcher spends 17 MB downloading a module the core will ignore,
and -- worse -- opens an outbound connection to Cloudflare that nothing asked
for.

This drives the launcher side over the same table the Go test uses, so a change
to one without the other shows up here.

Run: python3 tools/check_tunnel_default.py
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "launcher"))

spec = importlib.util.spec_from_file_location(
    "applauncher", os.path.join(ROOT, "launcher", "app.py"))
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

KEYS = ("TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST", "ARGO_DOMAIN",
        "OFFLINE_MODE", "LINK_MODE", "PYKIT_NO_EGRESS")

fails = []


def check(name, cond, detail=""):
    if cond:
        print("PASS  %-52s %s" % (name, detail))
    else:
        print("FAIL  %-52s %s" % (name, detail))
        fails.append(name)


def with_env(values):
    for k in KEYS:
        os.environ.pop(k, None)
    for k, v in values.items():
        os.environ[k] = v


# (env, tunnel_requested, no_egress)
CASES = [
    ("nothing set (the default)", {}, False, True),
    ("TUNNEL_ENABLE=1", {"TUNNEL_ENABLE": "1"}, True, False),
    ("TUNNEL_ENABLE=0", {"TUNNEL_ENABLE": "0"}, False, True),
    ("TUNNEL_SECRET set", {"TUNNEL_SECRET": "tok"}, True, False),
    ("PUBLIC_HOST set", {"PUBLIC_HOST": "a.example"}, True, False),
    ("ARGO_DOMAIN set", {"ARGO_DOMAIN": "a.example"}, True, False),
    ("OFFLINE_MODE wins over enable",
     {"OFFLINE_MODE": "true", "TUNNEL_ENABLE": "1"}, False, True),
    ("LINK_MODE=off forces off", {"LINK_MODE": "off", "TUNNEL_ENABLE": "1"}, True, True),
    ("LINK_MODE=on forces on", {"LINK_MODE": "on"}, False, False),
]


def main():
    for label, env, want_tunnel, want_no_egress in CASES:
        with_env(env)
        got_tunnel = app.tunnel_requested()
        got_no_egress = app.no_egress()
        check("%s -> tunnel=%s" % (label, want_tunnel),
              got_tunnel is want_tunnel, "got %s" % got_tunnel)
        check("%s -> no_egress=%s" % (label, want_no_egress),
              got_no_egress is want_no_egress, "got %s" % got_no_egress)

    # The invariant that matters: fetching the module and starting it are the
    # same decision, except when LINK_MODE overrides the fetch.
    with_env({})
    check("default downloads nothing",
          app.no_egress() is True and app.tunnel_requested() is False,
          "tunnel off, module skipped")

    for k in KEYS:
        os.environ.pop(k, None)

    print("\n%d failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
