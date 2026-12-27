# CVE-2023-23934: a __Host-/__Secure- prefixed cookie name was returned with the
# prefix intact, so applications stripping it could be confused about the cookie's
# real name and origin.
import json, os, sys

root = os.environ["ATHAR_TARGET"]
sys.path.insert(0, root)
sys.path.insert(0, os.path.join(root, "src"))
from werkzeug.http import parse_cookie  # noqa: E402

parsed = parse_cookie("__Host-session=attacker; a=b")
kept_prefix = "__Host-session" in parsed
print(json.dumps({
    "triggered": kept_prefix,
    "detail": (f"prefixed name returned intact: {dict(parsed)}" if kept_prefix
               else f"prefix handled: {dict(parsed)}"),
}))
