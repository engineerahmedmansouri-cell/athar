# CVE-2024-22195: keys with spaces break out of the attribute context in |xmlattr.
import json, os, sys

root = os.environ["ATHAR_TARGET"]
sys.path.insert(0, root)
sys.path.insert(0, os.path.join(root, "src"))
from jinja2 import Environment  # noqa: E402

env = Environment(autoescape=True)
tpl = env.from_string("<div {{ attrs|xmlattr }}></div>")
rendered = None
error = None
try:
    rendered = tpl.render(attrs={"a b": "c"})
except Exception as e:  # the hardened filter refuses the key
    error = f"{type(e).__name__}: {e}"

injected = rendered is not None and " a b=" in rendered
print(json.dumps({
    "triggered": injected,
    "detail": (f"attribute injection possible: {rendered!r}" if injected
               else f"key with a space rejected ({error})" if error else f"rendered safely: {rendered!r}"),
}))
