# CVE-2023-32681: Proxy-Authorization was attached to HTTPS requests, leaking the
# proxy credentials to the origin server through the TLS tunnel.
import json, os, sys

root = os.environ["ATHAR_TARGET"]
sys.path.insert(0, root)
sys.path.insert(0, os.path.join(root, "src"))
import requests  # noqa: E402

session = requests.Session()
prepared = requests.Request("GET", "https://example.com/private").prepare()
proxies = {"https": "http://user:secret@localhost:8090"}
session.rebuild_proxies(prepared, proxies)
leaked = "Proxy-Authorization" in prepared.headers

print(json.dumps({
    "triggered": leaked,
    "detail": ("Proxy-Authorization was added to an HTTPS request (credentials would travel to the origin)"
               if leaked else "Proxy-Authorization was not added to the HTTPS request"),
}))
